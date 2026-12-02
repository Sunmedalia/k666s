package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

func newRBACCommand(kubeconfig, ctxName, namespace *string, readOnly *bool) *cobra.Command {
	var (
		contexts          []string
		allContexts       bool
		whitelistPath     string
		inspectSecretMeta bool
	)

	rbacCmd := &cobra.Command{
		Use:   "rbac",
		Short: "RBAC Governance, Multi-Hop Attack Path Graph, Who-Can, Matrix, Choke Points, Policy Gen & Diff",
		Long:  "Pure-Go in-memory Kubernetes RBAC attack path graph engine with zero external graph database or kubectl dependencies.",
	}

	rbacCmd.PersistentFlags().StringSliceVar(&contexts, "contexts", nil, "Comma-separated kubeconfig contexts to scan")
	rbacCmd.PersistentFlags().BoolVar(&allContexts, "all-contexts", false, "Scan across all contexts in kubeconfig")
	rbacCmd.PersistentFlags().StringVar(&whitelistPath, "whitelist", "", "Optional YAML whitelist file for legitimate operators/subjects")
	rbacCmd.PersistentFlags().BoolVar(&inspectSecretMeta, "inspect-secret-meta", false, "Opt-in: list legacy SA token Secrets metadata-only (PartialObjectMetadataList, never reads Secret.Data)")

	buildMC := func() (*k8s.MultiClient, error) {
		ctxs := contexts
		if len(ctxs) == 0 && !allContexts && *ctxName != "" {
			ctxs = []string{*ctxName}
		}
		return k8s.NewMultiClient(*kubeconfig, ctxs, allContexts, true)
	}

	loadWL := func() (*rbac.Whitelist, error) {
		return rbac.LoadWhitelist(whitelistPath)
	}

	// 1. k666s rbac scan
	var (
		scanFormat        string
		scanOut           string
		scanMaxDepth      int
		scanMinSeverity   string
		scanIncludeSystem bool
		scanFailOn        string
	)
	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Run full RBAC governance & multi-hop privilege escalation attack path scan",
		RunE: func(cmd *cobra.Command, args []string) error {
			wl, err := loadWL()
			if err != nil {
				return err
			}
			mc, err := buildMC()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()

			opts := rbac.AnalyzeOptions{
				Whitelist:     wl,
				MaxDepth:      scanMaxDepth,
				MinSeverity:   parseMinSeverity(scanMinSeverity),
				IncludeSystem: scanIncludeSystem,
			}
			rep := rbac.ScanMultiCluster(ctx, mc, *namespace, inspectSecretMeta, opts)
			if err := outputRBACReport(rep, scanFormat, scanOut); err != nil {
				return err
			}
			if scanFailOn != "" && rep.ExceedsThreshold(rbac.ParseSeverity(scanFailOn)) {
				return fmt.Errorf("RBAC scan gate failed: found attack path(s) with severity >= %s", strings.ToUpper(scanFailOn))
			}
			return nil
		},
	}
	scanCmd.Flags().StringVar(&scanFormat, "format", "table", "Output format: table, json, md, dot, mermaid, sarif")
	scanCmd.Flags().StringVarP(&scanOut, "output", "o", "", "Write report to file path")
	scanCmd.Flags().IntVar(&scanMaxDepth, "max-depth", 6, "Max attack hops per path")
	scanCmd.Flags().StringVar(&scanMinSeverity, "min-severity", "low", "Minimum path severity: critical, high, medium, low")
	scanCmd.Flags().BoolVar(&scanIncludeSystem, "include-system", false, "Include kube-system / system:* entrypoints")
	scanCmd.Flags().StringVar(&scanFailOn, "fail-on", "", "Exit non-zero if any path meets severity (critical, high, medium)")

	// 2. k666s rbac paths
	var (
		pathsFrom          string
		pathsTo            string
		pathsMaxDepth      int
		pathsMinSeverity   string
		pathsIncludeSystem bool
		pathsFormat        string
		pathsOut           string
	)
	pathsCmd := &cobra.Command{
		Use:   "paths",
		Short: "Find weighted shortest multi-hop attack paths from a foothold or external entrypoint to critical sinks",
		RunE: func(cmd *cobra.Command, args []string) error {
			wl, err := loadWL()
			if err != nil {
				return err
			}
			mc, err := buildMC()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()

			opts := rbac.AnalyzeOptions{
				Whitelist:     wl,
				From:          pathsFrom,
				ToSink:        pathsTo,
				MaxDepth:      pathsMaxDepth,
				MinSeverity:   parseMinSeverity(pathsMinSeverity),
				IncludeSystem: pathsIncludeSystem,
			}
			rep := rbac.ScanMultiCluster(ctx, mc, *namespace, inspectSecretMeta, opts)
			return outputRBACReport(rep, pathsFormat, pathsOut)
		},
	}
	pathsCmd.Flags().StringVar(&pathsFrom, "from", "", "Foothold filter: external, workloads, pod:<ns>/<name>, sa:<ns>/<name>")
	pathsCmd.Flags().StringVar(&pathsTo, "to", "", "Target sink filter: cluster-admin, node-escape, credential-theft, admission-backdoor, cloud-iam")
	pathsCmd.Flags().IntVar(&pathsMaxDepth, "max-depth", 6, "Max attack hops per path")
	pathsCmd.Flags().StringVar(&pathsMinSeverity, "min-severity", "low", "Minimum severity: critical, high, medium, low")
	pathsCmd.Flags().BoolVar(&pathsIncludeSystem, "include-system", false, "Include system entrypoints")
	pathsCmd.Flags().StringVar(&pathsFormat, "format", "table", "Output format: table, json, md, dot, mermaid, sarif")
	pathsCmd.Flags().StringVarP(&pathsOut, "output", "o", "", "Write output to file path")

	// 3. k666s rbac who-can <verb> <resource>[/subresource]
	var (
		wcAPIGroup      string
		wcResourceName  string
		wcExpandGroups  bool
		wcIncludeSystem bool
		wcVerifySAR     bool
		wcFormat        string
	)
	whoCanCmd := &cobra.Command{
		Use:   "who-can <verb> <resource>[/subresource]",
		Short: "Instant in-memory reverse RBAC lookup: which subjects can perform <verb> on <resource>?",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			wl, err := loadWL()
			if err != nil {
				return err
			}
			client, err := k8s.NewClient(*kubeconfig, *ctxName, true)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			snap, err := client.FetchSnapshot(ctx, *namespace)
			if err != nil {
				return err
			}
			idx := rbac.BuildIndex(rbac.InputFromClusterSnapshot(client.CurrentContext(), snap))
			q := rbac.WhoCanQuery{
				Verb:          args[0],
				Resource:      args[1],
				APIGroup:      wcAPIGroup,
				Namespace:     *namespace,
				ResourceName:  wcResourceName,
				ExpandGroups:  wcExpandGroups,
				IncludeSystem: wcIncludeSystem,
				Whitelist:     wl,
			}
			matches := rbac.WhoCan(idx, q)
			if wcVerifySAR {
				rbac.VerifyWhoCanWithSAR(ctx, client, q, matches, 25)
			}
			if strings.EqualFold(wcFormat, "json") {
				b, err := json.MarshalIndent(matches, "", "  ")
				if err != nil {
					return err
				}
				fmt.Println(string(b))
				return nil
			}
			printWhoCanTable(q, matches, wcVerifySAR)
			return nil
		},
	}
	whoCanCmd.Flags().StringVar(&wcAPIGroup, "api-group", "", "Explicit API group override (auto-inferred by default)")
	whoCanCmd.Flags().StringVar(&wcResourceName, "resource-name", "", "Optional target resourceName")
	whoCanCmd.Flags().BoolVar(&wcExpandGroups, "expand-groups", false, "Expand implicit SA groups (system:authenticated, system:serviceaccounts)")
	whoCanCmd.Flags().BoolVar(&wcIncludeSystem, "include-system", false, "Include system:* / kube-system subjects")
	whoCanCmd.Flags().BoolVar(&wcVerifySAR, "verify-sar", false, "Cross-verify ServiceAccount matches with live SubjectAccessReview API")
	whoCanCmd.Flags().StringVar(&wcFormat, "format", "table", "Output format: table, json")

	// 4. k666s rbac matrix
	var (
		matSubject       string
		matOnlyRisky     bool
		matExpandGroups  bool
		matIncludeSystem bool
		matFormat        string
	)
	matrixCmd := &cobra.Command{
		Use:   "matrix",
		Short: "Render compact Subject x Resource x Verbs RBAC permission matrix",
		RunE: func(cmd *cobra.Command, args []string) error {
			wl, err := loadWL()
			if err != nil {
				return err
			}
			client, err := k8s.NewClient(*kubeconfig, *ctxName, true)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			snap, err := client.FetchSnapshot(ctx, *namespace)
			if err != nil {
				return err
			}
			idx := rbac.BuildIndex(rbac.InputFromClusterSnapshot(client.CurrentContext(), snap))
			mat := rbac.BuildAccessMatrix(idx, rbac.MatrixOptions{
				Namespace:     *namespace,
				SubjectFilter: matSubject,
				OnlyRisky:     matOnlyRisky,
				IncludeSystem: matIncludeSystem,
				ExpandGroups:  matExpandGroups,
				Whitelist:     wl,
			})
			if strings.EqualFold(matFormat, "json") {
				b, err := json.MarshalIndent(mat, "", "  ")
				if err != nil {
					return err
				}
				fmt.Println(string(b))
				return nil
			}
			printAccessMatrixTable(mat)
			return nil
		},
	}
	matrixCmd.Flags().StringVar(&matSubject, "subject", "", "Filter by subject (e.g. sa:default/ops-sa)")
	matrixCmd.Flags().BoolVar(&matOnlyRisky, "only-risky", false, "Show only subjects with High/Critical permissions")
	matrixCmd.Flags().BoolVar(&matExpandGroups, "expand-groups", true, "Include rules inherited from implicit groups")
	matrixCmd.Flags().BoolVar(&matIncludeSystem, "include-system", false, "Include kube-system / system:* subjects")
	matrixCmd.Flags().StringVar(&matFormat, "format", "table", "Output format: table, json")

	// 5. k666s rbac choke-points
	var (
		cpTop       int
		cpEmitPatch bool
		cpMaxDepth  int
		cpFormat    string
		cpOut       string
	)
	chokeCmd := &cobra.Command{
		Use:   "choke-points",
		Short: "Compute Greedy Min-Cut Top-K Choke Points and minimal-change remediation commands/patches",
		RunE: func(cmd *cobra.Command, args []string) error {
			wl, err := loadWL()
			if err != nil {
				return err
			}
			mc, err := buildMC()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()

			rep := rbac.ScanMultiCluster(ctx, mc, *namespace, inspectSecretMeta, rbac.AnalyzeOptions{
				Whitelist:      wl,
				MaxDepth:       cpMaxDepth,
				TopChokePoints: cpTop,
			})
			if cpOut != "" || cpFormat == "json" || cpFormat == "md" {
				return outputRBACReport(rep, cpFormat, cpOut)
			}
			printChokePointsTable(rep, cpEmitPatch)
			return nil
		},
	}
	chokeCmd.Flags().IntVar(&cpTop, "top", 5, "Number of Top-K Greedy Min-Cut Choke Points to return")
	chokeCmd.Flags().BoolVar(&cpEmitPatch, "emit-patch", false, "Print full suggested YAML / JSON merge patch payloads")
	chokeCmd.Flags().IntVar(&cpMaxDepth, "max-depth", 6, "Max attack hops per path")
	chokeCmd.Flags().StringVar(&cpFormat, "format", "table", "Output format: table, json, md")
	chokeCmd.Flags().StringVarP(&cpOut, "output", "o", "", "Write output to file path")

	_ = readOnly
	rbacCmd.AddCommand(scanCmd, pathsCmd, whoCanCmd, matrixCmd, chokeCmd)
	return rbacCmd
}

func parseMinSeverity(s string) rbac.Severity {
	if strings.TrimSpace(s) == "" {
		return rbac.SeverityLow
	}
	return rbac.ParseSeverity(s)
}

func outputRBACReport(rep *rbac.RBACReport, format, outPath string) error {
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if outPath != "" {
		if fmtLower == "" || fmtLower == "table" {
			fmtLower = "md"
		}
		saved, err := rbac.ExportReport(rep, fmtLower, outPath)
		if err != nil {
			return err
		}
		fmt.Printf("OK: Exported RBAC report (%s) -> %s\n", fmtLower, saved)
		return nil
	}

	switch fmtLower {
	case "json":
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	case "md", "markdown":
		fmt.Print(rbac.RenderMarkdown(rep))
		return nil
	case "dot":
		fmt.Print(rbac.RenderDOT(rep))
		return nil
	case "mermaid", "mmd":
		fmt.Print(rbac.RenderMermaid(rep))
		return nil
	case "sarif":
		b, err := rbac.RenderSARIF(rep)
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	default:
		printRBACScanTable(rep)
		return nil
	}
}

func printRBACScanTable(rep *rbac.RBACReport) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	fmt.Println(titleStyle.Render("k666s RBAC Governance & Multi-Hop Attack Path Analysis"))
	for _, c := range rep.Clusters {
		if c.Error != "" {
			fmt.Printf("  Cluster: %-18s  %s\n", c.Cluster, errStyle.Render("ERROR: "+c.Error))
		} else {
			fmt.Printf("  Cluster: %-18s  Graph: %d nodes / %d edges  Paths: %d [CRIT:%d HIGH:%d]  Chokes: %d  (%dms)\n",
				c.Cluster, c.GraphNodes, c.GraphEdges, c.AttackPaths, c.CriticalPaths, c.HighPaths, c.ChokePoints, c.DurationMs)
		}
	}
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 96)))
	for _, w := range rep.Warnings {
		fmt.Println(warnStyle.Render("  WARN: " + w))
	}

	if len(rep.Paths) == 0 {
		fmt.Println(okStyle.Render("OK: " + rep.Summary()))
		return
	}

	fmt.Println(errStyle.Render("! " + rep.Summary()))
	fmt.Println()

	// Choke Points summary
	if len(rep.ChokePoints) > 0 {
		fmt.Println(titleStyle.Render("Top Choke Points (Greedy Min-Cut):"))
		limit := len(rep.ChokePoints)
		if limit > 5 {
			limit = 5
		}
		for _, cp := range rep.ChokePoints[:limit] {
			cmd := ""
			if cp.Remediation != nil {
				cmd = cp.Remediation.KubectlCmd
			}
			fmt.Printf("  #%d  %-34s  cuts %d/%d paths (%.1f%% | cum %.1f%%)  severed:%d\n",
				cp.Rank, cp.Node.DisplayName(), cp.CoveredPaths, cp.TotalPaths, cp.CoveragePct, cp.CumulativeCoveragePct, cp.SeveredEntries)
			if cmd != "" {
				fmt.Printf("      Fix: %s\n", okStyle.Render(cmd))
			}
		}
		fmt.Println()
	}

	// Attack Paths
	fmt.Println(titleStyle.Render("Discovered Multi-Hop Attack Paths:"))
	limit := len(rep.Paths)
	if limit > 15 {
		limit = 15
	}
	for _, p := range rep.Paths[:limit] {
		sevStr := warnStyle.Render("[" + p.Severity.String() + "]")
		if p.Severity == rbac.SeverityCritical {
			sevStr = errStyle.Render("[" + p.Severity.String() + "]")
		} else if p.Severity >= rbac.SeverityLow {
			sevStr = mutedStyle.Render("[" + p.Severity.String() + "]")
		}
		fmt.Printf("%s %s Score:%d Hops:%d Weight:%d  %s -> %s\n",
			p.ID, sevStr, p.Score, p.AttackHops, p.TotalWeight, p.Entry.DisplayName(), p.Sink.ID)
		fmt.Print(rbac.RenderPathASCII(p))
		fmt.Println()
	}
	if len(rep.Paths) > limit {
		fmt.Println(mutedStyle.Render(fmt.Sprintf("... and %d more path(s). Use --format md/json/mermaid/sarif to inspect all.", len(rep.Paths)-limit)))
	}
}

func printWhoCanTable(q rbac.WhoCanQuery, matches []rbac.WhoCanMatch, showSAR bool) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	nsLabel := q.Namespace
	if nsLabel == "" {
		nsLabel = "all"
	}
	fmt.Println(titleStyle.Render(fmt.Sprintf("Who-Can: %s %s [ns=%s] (%d match(es))", q.Verb, q.Resource, nsLabel, len(matches))))
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 96)))
	if len(matches) == 0 {
		fmt.Println(okStyle.Render("No non-system subjects matched this permission."))
		return
	}
	fmt.Printf("  %-34s  %-12s  %-28s  %-26s  %s\n", "SUBJECT", "SCOPE", "BINDING", "ROLE", "NOTES")
	for _, m := range matches {
		var notes []string
		if m.ImplicitViaGroup != "" {
			notes = append(notes, "via "+m.ImplicitViaGroup)
		}
		if len(m.RestrictedNames) > 0 {
			notes = append(notes, "names="+strings.Join(m.RestrictedNames, ","))
		}
		if showSAR && m.SARVerified != nil {
			if *m.SARVerified {
				notes = append(notes, okStyle.Render("SAR:ALLOWED"))
			} else {
				notes = append(notes, warnStyle.Render("SAR:DENIED"))
			}
		}
		fmt.Printf("  %-34s  %-12s  %-28s  %-26s  %s\n",
			string(m.Subject.Key), m.ScopeNS, m.BindingRef(), m.RoleRef(), strings.Join(notes, " | "))
	}
}

func printAccessMatrixTable(mat *rbac.AccessMatrix) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	fmt.Println(titleStyle.Render(fmt.Sprintf("RBAC Access Matrix [ns=%s] (%d subjects)", mat.Namespace, len(mat.Rows))))
	fmt.Println(mutedStyle.Render("Legend: G=get L=list W=watch C=create U=update P=patch D=delete *=all IMP=impersonate"))
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 110)))
	if len(mat.Rows) == 0 {
		fmt.Println("No matching subjects.")
		return
	}
	cols := []string{"secrets", "pods", "pods/exec", "sa/token", "deployments", "roles", "bindings", "nodes/proxy", "webhooks"}
	fmt.Printf("%-30s %-5s", "SUBJECT", "SEV")
	for _, c := range cols {
		fmt.Printf(" %-10s", c)
	}
	fmt.Println()
	for _, r := range mat.Rows {
		sev := r.MaxSeverity.String()[:4]
		if r.MaxSeverity == rbac.SeverityCritical {
			sev = errStyle.Render(sev)
		} else if r.MaxSeverity == rbac.SeverityHigh {
			sev = warnStyle.Render(sev)
		}
		fmt.Printf("%-30s %-5s", truncateCLI(string(r.Subject.Key), 30), sev)
		for _, c := range cols {
			val := "-"
			if cell, ok := r.Cells[c]; ok {
				val = cell.Compact
			}
			fmt.Printf(" %-10s", truncateCLI(val, 10))
		}
		fmt.Println()
	}
}

func printChokePointsTable(rep *rbac.RBACReport, emitPatch bool) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	fmt.Println(titleStyle.Render(fmt.Sprintf("k666s Choke Points Analysis (%d choke point(s), %d total paths)", len(rep.ChokePoints), len(rep.Paths))))
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 96)))
	if len(rep.ChokePoints) == 0 {
		fmt.Println(okStyle.Render("OK: No actionable attack path choke points found."))
		return
	}
	for _, cp := range rep.ChokePoints {
		fmt.Printf("#%d  %s  |  Covers %d/%d paths (%.1f%%)  |  Cumulative: %.1f%%  |  Severed Entries: %d\n",
			cp.Rank, titleStyle.Render(cp.Node.DisplayName()), cp.CoveredPaths, cp.TotalPaths, cp.CoveragePct, cp.CumulativeCoveragePct, cp.SeveredEntries)
		fmt.Printf("    Sinks: %s\n", strings.Join(cp.ReachableSinks, ", "))
		if cp.Remediation != nil {
			fmt.Printf("    Action: %s\n", cp.Remediation.ActionType)
			fmt.Printf("    Command: %s\n", okStyle.Render(cp.Remediation.KubectlCmd))
			fmt.Printf("    Safety:  %s\n", cp.Remediation.SafetyNotes)
			if emitPatch && cp.Remediation.SuggestedYAML != "" {
				fmt.Println("    --- Suggested Tightened YAML ---")
				fmt.Println(cp.Remediation.SuggestedYAML)
			}
		}
		fmt.Println()
	}
}

func truncateCLI(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-2] + ".."
}
