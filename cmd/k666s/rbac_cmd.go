package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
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

	// 6. k666s rbac gen (Least-Privilege Policy Generator: Mode A exclusion / Mode B tighten)
	var (
		genKind           string
		genName           string
		genAllowVerbs     []string
		genDenyResources  []string
		genDenyGroups     []string
		genDefaultDeny    bool
		genTighten        string
		genOffline        bool
		genOut            string
	)
	genCmd := &cobra.Command{
		Use:   "gen",
		Short: "Generate least-privilege non-wildcard Role/ClusterRole YAML (exclusion mode or --tighten existing role)",
		RunE: func(cmd *cobra.Command, args []string) error {
			var res *rbac.PolicyGenResult
			var err error
			if strings.TrimSpace(genTighten) != "" {
				client, cerr := k8s.NewClient(*kubeconfig, *ctxName, true)
				if cerr != nil {
					return cerr
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				snap, serr := client.FetchSnapshot(ctx, *namespace)
				if serr != nil {
					return serr
				}
				idx := rbac.BuildIndex(rbac.InputFromClusterSnapshot(client.CurrentContext(), snap))
				res, err = rbac.TightenRolePolicy(idx, genTighten, *namespace)
			} else {
				catalog := rbac.DefaultK8sAPIResources
				usedDisc := false
				if !genOffline {
					if client, cerr := k8s.NewClient(*kubeconfig, *ctxName, true); cerr == nil {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						catalog, usedDisc = rbac.DiscoverAPIResources(ctx, client)
					}
				}
				res, err = rbac.GenerateLeastPrivilegePolicy(rbac.PolicyGenOptions{
					Kind:                   genKind,
					Namespace:              *namespace,
					Name:                   genName,
					AllowVerbs:             genAllowVerbs,
					DenyResources:          genDenyResources,
					DenyGroups:             genDenyGroups,
					IncludeDefaultDenylist: genDefaultDeny,
				}, catalog)
				if res != nil {
					res.UsedDiscovery = usedDisc
				}
			}
			if err != nil {
				return err
			}
			if genOut != "" {
				if err := os.WriteFile(genOut, []byte(res.YAML), 0600); err != nil {
					return err
				}
				fmt.Printf("OK: %s -> %s\n", res.Summary, genOut)
				return nil
			}
			fmt.Printf("# %s\n", res.Summary)
			fmt.Print(res.YAML)
			return nil
		},
	}
	genCmd.Flags().StringVar(&genKind, "kind", "Role", "Generated kind: Role or ClusterRole")
	genCmd.Flags().StringVar(&genName, "name", "least-privilege-role", "Name of generated Role/ClusterRole")
	genCmd.Flags().StringSliceVar(&genAllowVerbs, "allow-verbs", []string{"get", "list", "watch"}, "Allowed verbs (non-wildcard)")
	genCmd.Flags().StringSliceVar(&genDenyResources, "deny-resources", nil, "Explicitly excluded resources (e.g. secrets,pods/exec,configmaps)")
	genCmd.Flags().StringSliceVar(&genDenyGroups, "deny-groups", nil, "Explicitly excluded API groups")
	genCmd.Flags().BoolVar(&genDefaultDeny, "deny-sensitive", true, "Exclude sensitive escalation resources by default")
	genCmd.Flags().StringVar(&genTighten, "tighten", "", "Tighten an existing role (e.g. ClusterRole/legacy-dev or Role/prod/app-admin)")
	genCmd.Flags().BoolVar(&genOffline, "offline", false, "Use built-in K8s v1.31 resource catalog without connecting to cluster Discovery API")
	genCmd.Flags().StringVarP(&genOut, "output", "o", "", "Write generated YAML to file path")

	// 7. k666s rbac snapshot
	var snapOut string
	snapshotCmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Capture a sanitized RBAC + workload posture snapshot JSON (never stores Secret.Data or Env values)",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := k8s.NewClient(*kubeconfig, *ctxName, true)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			irSnap, err := client.FetchRBACSnapshot(ctx, *namespace, inspectSecretMeta)
			if err != nil {
				return err
			}
			sanitized := rbac.BuildSanitizedSnapshot(rbac.InputFromIRSnapshot(irSnap))
			if snapOut == "" {
				snapOut = fmt.Sprintf("rbac-snapshot-%s.json", time.Now().Format("20060102-150405"))
			}
			if err := rbac.SaveSnapshot(sanitized, snapOut); err != nil {
				return err
			}
			fmt.Printf("OK: Saved sanitized RBAC snapshot (%d roles, %d clusterRoles, %d bindings, %d pods) -> %s\n",
				len(sanitized.Roles), len(sanitized.ClusterRoles),
				len(sanitized.RoleBindings)+len(sanitized.ClusterRoleBindings),
				len(sanitized.Pods), snapOut)
			return nil
		},
	}
	snapshotCmd.Flags().StringVarP(&snapOut, "output", "o", "", "Output JSON path for sanitized RBAC snapshot")

	// 8. k666s rbac diff <baseline.json|live> [target.json|live] [--apply-manifests ./deploy/]
	var (
		diffManifests    []string
		diffFailOnNew    bool
		diffFormat       string
		diffOut          string
		diffMaxDepth     int
	)
	diffCmd := &cobra.Command{
		Use:   "diff <baseline.json|live> [target.json|live]",
		Short: "Diff RBAC rules and multi-hop attack paths between snapshots, live cluster, or GitOps What-If manifests",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			wl, err := loadWL()
			if err != nil {
				return err
			}
			loadSource := func(src string) (*rbac.RBACInput, string, error) {
				if strings.EqualFold(src, "live") {
					client, cerr := k8s.NewClient(*kubeconfig, *ctxName, true)
					if cerr != nil {
						return nil, "", cerr
					}
					ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
					defer cancel()
					irSnap, serr := client.FetchRBACSnapshot(ctx, *namespace, inspectSecretMeta)
					if serr != nil {
						return nil, "", serr
					}
					return rbac.InputFromIRSnapshot(irSnap), "live:" + client.CurrentContext(), nil
				}
				snap, serr := rbac.LoadSnapshot(src)
				if serr != nil {
					return nil, "", serr
				}
				return rbac.SnapshotToInput(snap), src, nil
			}

			baseIn, baseLbl, err := loadSource(args[0])
			if err != nil {
				return err
			}
			var targetIn *rbac.RBACInput
			var targetLbl string
			var applied []string

			if len(args) == 2 {
				targetIn, targetLbl, err = loadSource(args[1])
				if err != nil {
					return err
				}
			} else if len(diffManifests) > 0 {
				targetIn = rbac.CloneInput(baseIn)
				targetLbl = baseLbl + " + manifests(" + strings.Join(diffManifests, ",") + ")"
			} else {
				return fmt.Errorf("provide a second target (<target.json|live>) or pass --apply-manifests <path>")
			}

			if len(diffManifests) > 0 {
				targetIn, applied, err = rbac.LoadManifestsOverlay(targetIn, diffManifests...)
				if err != nil {
					return err
				}
			}

			d := rbac.DiffInputs(baseIn, targetIn, baseLbl, targetLbl, rbac.AnalyzeOptions{
				Whitelist: wl,
				MaxDepth:  diffMaxDepth,
			})
			d.AppliedManifests = applied

			if err := outputRBACDiff(d, diffFormat, diffOut); err != nil {
				return err
			}
			if diffFailOnNew && d.HasNewAttackPaths() {
				return fmt.Errorf("RBAC diff gate failed: %d NEW attack path(s) introduced", len(d.AddedPaths))
			}
			return nil
		},
	}
	diffCmd.Flags().StringSliceVar(&diffManifests, "apply-manifests", nil, "Overlay local YAML/JSON manifest file(s) or directory in memory for pre-deploy What-If simulation")
	diffCmd.Flags().BoolVar(&diffFailOnNew, "fail-on-new-path", false, "Exit non-zero if any new attack path is introduced")
	diffCmd.Flags().StringVar(&diffFormat, "format", "table", "Output format: table, json, md")
	diffCmd.Flags().StringVarP(&diffOut, "output", "o", "", "Write diff report to file path")
	diffCmd.Flags().IntVar(&diffMaxDepth, "max-depth", 6, "Max attack hops per path")

	_ = readOnly
	rbacCmd.AddCommand(scanCmd, pathsCmd, whoCanCmd, matrixCmd, chokeCmd, genCmd, snapshotCmd, diffCmd)
	return rbacCmd
}

func outputRBACDiff(d *rbac.RBACDiff, format, outPath string) error {
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if outPath != "" {
		var data []byte
		var err error
		if fmtLower == "json" {
			data, err = json.MarshalIndent(d, "", "  ")
		} else {
			data = []byte(rbac.RenderDiffMarkdown(d))
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(outPath, data, 0600); err != nil {
			return err
		}
		fmt.Printf("OK: Exported RBAC diff -> %s\n", outPath)
		return nil
	}
	switch fmtLower {
	case "json":
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	case "md", "markdown":
		fmt.Print(rbac.RenderDiffMarkdown(d))
		return nil
	default:
		printRBACDiffTable(d)
		return nil
	}
}

func printRBACDiffTable(d *rbac.RBACDiff) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	fmt.Println(titleStyle.Render("k666s RBAC Drift & Attack Path Diff"))
	fmt.Printf("  Baseline: %s  ->  Target: %s\n", d.BaselineLabel, d.TargetLabel)
	if len(d.AppliedManifests) > 0 {
		fmt.Printf("  What-If Overlaid Manifests: %s\n", strings.Join(d.AppliedManifests, ", "))
	}
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 96)))
	if len(d.AddedPaths) > 0 {
		fmt.Println(errStyle.Render("! " + d.Summary()))
	} else {
		fmt.Println(okStyle.Render("OK: " + d.Summary()))
	}
	fmt.Println()
	if len(d.AddedPaths) > 0 {
		fmt.Println(errStyle.Render(fmt.Sprintf("NEW Attack Paths Introduced (+%d):", len(d.AddedPaths))))
		for _, p := range d.AddedPaths {
			fmt.Printf("  + [%s | Score:%d] %s -> %s (%d hops, w=%d)\n", p.Severity.String(), p.Score, p.Entry.DisplayName(), p.Sink.ID, p.AttackHops, p.TotalWeight)
			fmt.Print(rbac.RenderPathASCII(p))
		}
		fmt.Println()
	}
	if len(d.RemovedPaths) > 0 {
		fmt.Println(okStyle.Render(fmt.Sprintf("Eliminated Attack Paths (-%d):", len(d.RemovedPaths))))
		for _, p := range d.RemovedPaths {
			fmt.Printf("  - [%s | Score:%d] %s -> %s (%d hops)\n", p.Severity.String(), p.Score, p.Entry.DisplayName(), p.Sink.ID, p.AttackHops)
		}
		fmt.Println()
	}
	if len(d.PolicyChanges) > 0 {
		fmt.Println(titleStyle.Render("RBAC Policy Drift:"))
		for _, ch := range d.PolicyChanges {
			tgt := ch.Name
			if ch.Namespace != "" {
				tgt = ch.Namespace + "/" + ch.Name
			}
			st := warnStyle
			if ch.ChangeType == "ADDED" {
				st = errStyle
			} else if ch.ChangeType == "REMOVED" {
				st = okStyle
			}
			fmt.Printf("  %s  %-20s  %-30s  %s\n", st.Render(fmt.Sprintf("%-8s", ch.ChangeType)), ch.Kind, tgt, ch.Detail)
		}
	}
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
		sev := r.MaxSeverity.String()
		if len(sev) > 4 {
			sev = sev[:4]
		}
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
