package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"k666s/internal/diag"
	"k666s/internal/diag/explain"
	diagfmt "k666s/internal/diag/format"
	"k666s/internal/k8s"
)

// ExitError signals main() to exit with a specific non-zero exit code (e.g. 2 for --fail-on, 3 for --min-score).
type ExitError struct {
	Code    int
	Message string
	Err     error
}

func (e *ExitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

type doctorFlags struct {
	contexts       []string
	allContexts    bool
	fast           bool
	timeout        time.Duration
	configPath     string
	profile        string
	pillars        []string
	includeRules   []string
	excludeRules   []string
	minSeverity    string
	showSuppressed bool
	listRules      bool
	initConfig     bool
	format         string
	output         string
	failOn         string
	minScore       int
	noColor        bool

	// Optional AI Explain flags (Phase 6)
	explain         bool
	explainProvider string
	explainEndpoint string
	explainModel    string
	explainAPIEnv   string
	anonymize       bool
	explainDryRun   bool
	explainMax      int
}

func newDoctorCommand(kubeconfig, ctxName, namespace *string) *cobra.Command {
	f := &doctorFlags{}

	cmd := &cobra.Command{
		Use:          "doctor",
		Short:        "Run non-interactive cluster health, reliability, efficiency, network & security diagnostics",
		Long:         "Runs pluggable multi-pillar Kubernetes diagnostics with cross-resource root-cause correlation, weighted A-F scoring, Spinach YAML exclusions, multi-format reports (table/json/md/sarif/junit/html), and CI/CD exit gates.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctorCommand(cmd, f, *kubeconfig, *ctxName, *namespace)
		},
	}

	// Scope
	cmd.Flags().StringSliceVar(&f.contexts, "contexts", nil, "Comma-separated kubeconfig contexts to inspect")
	cmd.Flags().BoolVar(&f.allContexts, "all-contexts", false, "Run diagnostics across all contexts in kubeconfig")
	cmd.Flags().BoolVar(&f.fast, "fast", false, "Fetch only Tier 1 core resources (skip Tier 2 extended APIs)")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 30*time.Second, "Per-cluster diagnostic timeout")

	// Rules & Config
	cmd.Flags().StringVar(&f.configPath, "config", "", "Path to Spinach-style diag YAML config (default: ./.k666s-diag.yaml or ~/.config/k666s/diag.yaml)")
	cmd.Flags().StringVar(&f.profile, "profile", string(diag.ProfileAudit), "Diagnostic profile: triage, audit, strict (CLI default: audit)")
	cmd.Flags().StringSliceVar(&f.pillars, "pillars", nil, "Filter pillars (Availability,Reliability,Efficiency,Network,Security)")
	cmd.Flags().StringSliceVar(&f.includeRules, "include-rules", nil, "Explicitly run only these comma-separated rule IDs")
	cmd.Flags().StringSliceVar(&f.excludeRules, "exclude-rules", nil, "Exclude these comma-separated rule IDs")
	cmd.Flags().StringVar(&f.minSeverity, "min-severity", "", "Minimum severity to report: critical, warning, info")
	cmd.Flags().BoolVar(&f.showSuppressed, "show-suppressed", false, "Include suppressed findings in report output")
	cmd.Flags().BoolVar(&f.listRules, "list-rules", false, "List all built-in diagnostic rules and exit")
	cmd.Flags().BoolVar(&f.initConfig, "init-config", false, "Print a commented default .k666s-diag.yaml template and exit")

	// Output & CI/CD Gate
	cmd.Flags().StringVar(&f.format, "format", "table", "Output format: table, json, md, sarif, junit, html")
	cmd.Flags().StringVarP(&f.output, "output", "o", "", "Write report to file path")
	cmd.Flags().StringVar(&f.failOn, "fail-on", "critical", "Exit code 2 if active findings meet severity: critical, warning, info, none")
	cmd.Flags().IntVar(&f.minScore, "min-score", 0, "Exit code 3 if overall health score is below this threshold (0-100)")
	cmd.Flags().BoolVar(&f.noColor, "no-color", false, "Disable ANSI color formatting in table output")

	// Optional AI Root-Cause Explain (disabled by default; zero external calls unless --explain is passed)
	cmd.Flags().BoolVar(&f.explain, "explain", false, "Opt-in: enrich findings with anonymized AI root-cause explanations")
	cmd.Flags().StringVar(&f.explainProvider, "explain-provider", "", "LLM provider: openai-compatible, ollama, none")
	cmd.Flags().StringVar(&f.explainEndpoint, "explain-endpoint", "", "LLM chat completions endpoint URL (e.g. http://127.0.0.1:11434/v1)")
	cmd.Flags().StringVar(&f.explainModel, "explain-model", "", "LLM model name (e.g. qwen2.5:14b, gpt-4o-mini)")
	cmd.Flags().StringVar(&f.explainAPIEnv, "explain-api-key-env", "", "Environment variable holding LLM API key (default: K666S_LLM_API_KEY)")
	cmd.Flags().BoolVar(&f.anonymize, "anonymize", true, "Deterministically anonymize cluster names, IPs, URLs, and secrets before calling LLM")
	cmd.Flags().BoolVar(&f.explainDryRun, "explain-dry-run", false, "Preview anonymized LLM prompt payload without sending any network request")
	cmd.Flags().IntVar(&f.explainMax, "explain-max", 10, "Maximum number of highest-severity findings to explain")

	return cmd
}

func runDoctorCommand(cmd *cobra.Command, f *doctorFlags, kubeconfig, ctxName, namespace string) error {
	outW := cmd.OutOrStdout()

	if f.initConfig {
		_, err := io.WriteString(outW, diag.GenerateDefaultConfigYAML())
		return err
	}
	if f.listRules {
		return printRulesList(outW, diag.DefaultRegistry().AllRules())
	}

	// Validate --fail-on and --min-score early
	if err := validateFailOn(f.failOn); err != nil {
		return err
	}
	if f.minScore < 0 || f.minScore > 100 {
		return fmt.Errorf("invalid --min-score %d (must be between 0 and 100)", f.minScore)
	}

	// Determine effective output format
	effFormat := strings.ToLower(strings.TrimSpace(f.format))
	if f.output != "" && !cmd.Flags().Changed("format") {
		if inferred := inferFormatFromPath(f.output); inferred != "" {
			effFormat = inferred
		}
	}
	if _, err := diagfmt.Get(effFormat); err != nil {
		return err
	}

	// Load Spinach-style YAML configuration
	cfg, cfgPath, err := diag.LoadConfig(f.configPath)
	if err != nil {
		return err
	}
	opts, err := cfg.ToRunOptions()
	if err != nil {
		return err
	}

	// CLI flags override config values
	if cmd.Flags().Changed("profile") || cfg.Profile == "" {
		prof, ok := diag.ParseProfile(f.profile)
		if !ok {
			return fmt.Errorf("invalid --profile %q (expected: triage, audit, strict)", f.profile)
		}
		opts = append(opts, diag.WithProfile(prof))
	}
	if len(f.pillars) > 0 {
		var parsed []diag.Pillar
		for _, raw := range f.pillars {
			p, ok := diag.ParsePillar(raw)
			if !ok {
				return fmt.Errorf("unknown pillar %q (expected: Availability, Reliability, Efficiency, Network, Security)", raw)
			}
			parsed = append(parsed, p)
		}
		opts = append(opts, diag.WithPillars(parsed...))
	}
	if len(f.includeRules) > 0 {
		opts = append(opts, diag.WithIncludeRules(f.includeRules...))
	}
	if len(f.excludeRules) > 0 {
		opts = append(opts, diag.WithExcludeRules(f.excludeRules...))
	}
	if strings.TrimSpace(f.minSeverity) != "" {
		sev, ok := diag.ParseSeverity(f.minSeverity)
		if !ok {
			return fmt.Errorf("invalid --min-severity %q (expected: critical, warning, info)", f.minSeverity)
		}
		opts = append(opts, diag.WithMinSeverity(sev))
	}
	opts = append(opts, diag.WithShowSuppressed(f.showSuppressed))

	// Build MultiClient (read-only)
	ctxs := f.contexts
	if len(ctxs) == 0 && !f.allContexts && ctxName != "" {
		ctxs = []string{ctxName}
	}
	mc, err := k8s.NewMultiClient(kubeconfig, ctxs, f.allContexts, true)
	if err != nil {
		return err
	}

	perTimeout := f.timeout
	if perTimeout <= 0 {
		perTimeout = 30 * time.Second
	}
	totalTimeout := perTimeout + 15*time.Second
	if n := len(mc.Clusters()); n > 1 {
		totalTimeout = perTimeout*2 + 15*time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), totalTimeout)
	defer cancel()

	eng := diag.DefaultEngine()
	rep := diag.RunMultiCluster(ctx, mc, namespace, f.fast, perTimeout, eng, opts...)
	rep.ConfigPath = cfgPath

	// Optional anonymized AI root-cause explanation (strictly opt-in; zero outbound requests by default)
	expCfg := resolveExplainConfig(cmd, cfg, f)
	if f.explainDryRun {
		_, err := io.WriteString(outW, explain.RenderDryRun(rep.Findings, expCfg.Anonymize, expCfg.MaxFindings))
		return err
	}
	if expCfg.Enabled {
		// Give LLM enrichment its own timeout budget independent of cluster collection duration.
		expBudget := expCfg.Timeout * time.Duration(min(max(expCfg.MaxFindings, 1), 6))
		if expBudget < 30*time.Second {
			expBudget = 30 * time.Second
		}
		if expBudget > 2*time.Minute {
			expBudget = 2 * time.Minute
		}
		expCtx, expCancel := context.WithTimeout(context.Background(), expBudget)
		expWarns, expErr := explain.EnrichReport(expCtx, rep, expCfg)
		expCancel()
		if expErr != nil {
			rep.Warnings = append(rep.Warnings, "AI explain disabled: "+expErr.Error())
		}
		if len(expWarns) > 0 {
			rep.Warnings = append(rep.Warnings, expWarns...)
		}
	}

	// Render report to file or stdout
	fmtOpts := diagfmt.FormatOptions{
		ShowSuppressed: f.showSuppressed,
		NoColor:        f.noColor,
		ToolVersion:    version,
	}
	if f.output != "" {
		saved, err := diagfmt.ExportToFile(rep, effFormat, f.output, fmtOpts)
		if err != nil {
			return err
		}
		fmt.Fprintf(outW, "OK: Exported diagnostic report (%s) -> %s\n", effFormat, saved)
		fmt.Fprintf(outW, "Summary: %s\n", rep.Summary())
	} else {
		formatter, err := diagfmt.Get(effFormat)
		if err != nil {
			return err
		}
		if err := formatter.Format(outW, rep, fmtOpts); err != nil {
			return err
		}
	}

	// Evaluate CI/CD exit code gates
	if code, reason := diag.EvaluateGate(rep, f.failOn, f.minScore); code != 0 {
		return &ExitError{Code: code, Message: reason}
	}
	return nil
}

func validateFailOn(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none", "off", "critical", "crit", "warning", "warn", "info", "any":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on %q (expected: critical, warning, info, none)", raw)
	}
}

func inferFormatFromPath(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "json"
	case ".md", ".markdown":
		return "md"
	case ".sarif":
		return "sarif"
	case ".xml":
		return "junit"
	case ".html", ".htm":
		return "html"
	default:
		return ""
	}
}

func resolveExplainConfig(cmd *cobra.Command, cfg *diag.DiagConfig, f *doctorFlags) explain.Config {
	anon := true
	if cfg != nil {
		anon = cfg.ExplainAnonymize()
	}
	if cmd.Flags().Changed("anonymize") {
		anon = f.anonymize
	}
	var ec diag.ExplainConfig
	if cfg != nil && !cfg.LoadedFromLocal {
		ec = cfg.Explain
	}
	out := explain.ConfigFromDiag(ec, anon)
	if cfg != nil && cfg.LoadedFromLocal {
		// Never auto-enable outbound LLM calls from repo-local ./.k666s-diag.yaml.
		out.Enabled = false
	}
	if cmd.Flags().Changed("explain") {
		out.Enabled = f.explain
	}
	if strings.TrimSpace(f.explainProvider) != "" {
		out.Provider = strings.TrimSpace(f.explainProvider)
	}
	if strings.TrimSpace(f.explainEndpoint) != "" {
		out.Endpoint = strings.TrimSpace(f.explainEndpoint)
	}
	if strings.TrimSpace(f.explainModel) != "" {
		out.Model = strings.TrimSpace(f.explainModel)
	}
	if strings.TrimSpace(f.explainAPIEnv) != "" {
		out.APIKeyEnv = strings.TrimSpace(f.explainAPIEnv)
		out.APIKey = ""
	}
	if cmd.Flags().Changed("explain-max") && f.explainMax > 0 {
		out.MaxFindings = f.explainMax
	}
	out.DryRun = f.explainDryRun
	return out
}

func printRulesList(w io.Writer, rules []diag.RuleMeta) error {
	fmt.Fprintf(w, "k666s Built-In Diagnostic Rules (%d total)\n", len(rules))
	fmt.Fprintln(w, strings.Repeat("─", 104))
	fmt.Fprintf(w, "%-14s  %-13s  %-7s  %-8s  %-3s  %s\n", "RULE ID", "PILLAR", "PROFILE", "SEVERITY", "WGT", "NAME")
	fmt.Fprintln(w, strings.Repeat("─", 104))
	for _, r := range rules {
		fmt.Fprintf(w, "%-14s  %-13s  %-7s  %-8s  %3d  %s\n",
			r.ID, r.Pillar, r.MinProfile, r.DefaultSeverity.String(), r.DefaultWeight, r.Name)
	}
	return nil
}
