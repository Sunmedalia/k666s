package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
	"k666s/internal/ir"
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
)

func irSignalContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(sigCtx, timeout)
	return ctx, func() {
		cancel()
		stop()
	}
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func newIRCommand(kubeconfig, ctxName, namespace *string, readOnly *bool) *cobra.Command {
	var (
		contexts     []string
		allContexts  bool
		irConfigPath string
	)

	irCmd := &cobra.Command{
		Use:   "ir",
		Short: "Incident Response & Intrusion Investigation (multi-Pod, multi-Node, multi-Context)",
		Long:  "Control-plane MITRE ATT&CK / NSA-CISA / CIS compliance scanning, forensic timeline correlation, concurrent multi-Pod/multi-Node runtime triage, IOC hunting, evidence preservation (SHA256SUMS), and safe containment.",
	}
	irCmd.PersistentFlags().StringSliceVar(&contexts, "contexts", nil, "Comma-separated kubeconfig contexts to include")
	irCmd.PersistentFlags().BoolVar(&allContexts, "all-contexts", false, "Scan or hunt across all contexts in kubeconfig")
	irCmd.PersistentFlags().StringVar(&irConfigPath, "ir-config", "", "Path to offline IR config YAML (default: ~/.config/k666s/ir.yaml or $K666S_IR_CONFIG)")

	buildMC := func(ro bool) (*k8s.MultiClient, error) {
		ctxs := contexts
		if len(ctxs) == 0 && !allContexts && *ctxName != "" {
			ctxs = []string{*ctxName}
		}
		return k8s.NewMultiClient(*kubeconfig, ctxs, allContexts, ro)
	}

	// 1. k666s ir scan
	var (
		scanSince             time.Duration
		scanFormat            string
		scanOut               string
		scanFrameworks        []string
		scanPolicyDir         string
		scanExceptions        []string
		scanIncludeSuppressed bool
		scanFailOn            string
	)
	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Run read-only control-plane security, MITRE ATT&CK, NSA-CISA & CIS compliance scan",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := ir.LoadIRConfig(irConfigPath)
			if err != nil {
				return err
			}
			polDir := scanPolicyDir
			if polDir == "" {
				polDir = cfg.PolicyDir
			}
			excs := append([]string{}, cfg.Exceptions...)
			excs = append(excs, scanExceptions...)
			fws := scanFrameworks
			if len(fws) == 0 {
				fws = cfg.Frameworks
			}

			mc, err := buildMC(true)
			if err != nil {
				return err
			}
			ctx, cancel := irSignalContext(30 * time.Second)
			defer cancel()

			rep := ir.ScanMultiClusterWithOptions(ctx, mc, *namespace, ir.ScanOptions{
				Window:            scanSince,
				Frameworks:        fws,
				PolicyDir:         polDir,
				ExceptionFiles:    excs,
				IncludeSuppressed: scanIncludeSuppressed,
			})
			if err := outputIRReport(rep, scanFormat, scanOut); err != nil {
				return err
			}
			if strings.TrimSpace(scanFailOn) != "" {
				thresh := ir.ParseSeverity(scanFailOn)
				if hit, cnt := ir.ExceedsSeverityThreshold(rep, thresh); hit {
					return fmt.Errorf("policy gate failed: %d finding(s) at or above severity %s", cnt, thresh.String())
				}
			}
			return nil
		},
	}
	scanCmd.Flags().DurationVar(&scanSince, "since", 24*time.Hour, "Timeline lookback window (0 = all)")
	scanCmd.Flags().StringVar(&scanFormat, "format", "table", "Output format: table, json, md, sarif")
	scanCmd.Flags().StringVarP(&scanOut, "output", "o", "", "Write JSON/Markdown/SARIF report to file path")
	scanCmd.Flags().StringSliceVar(&scanFrameworks, "framework", nil, "Compliance frameworks to evaluate (mitre, nsa, cis)")
	scanCmd.Flags().StringVar(&scanPolicyDir, "policy-dir", "", "Directory or YAML file of custom SecurityRules/Frameworks/Exceptions")
	scanCmd.Flags().StringSliceVar(&scanExceptions, "exceptions", nil, "YAML ExceptionPolicy file(s) for approved workloads")
	scanCmd.Flags().BoolVar(&scanIncludeSuppressed, "include-suppressed", false, "Include findings suppressed by ExceptionPolicy in output")
	scanCmd.Flags().StringVar(&scanFailOn, "fail-on", "", "Exit non-zero if unsuppressed findings meet or exceed severity (critical, high, medium, low)")

	// 2. k666s ir hunt
	var (
		huntSelector          string
		huntPods              []string
		huntSuspiciousOnly    bool
		huntExecMode          string
		huntEphemeralFallback bool
		huntDebugImage        string
		huntDebugProfile      string
		huntNodes             []string
		huntDeepNode          bool
		huntNodeMode          string
		huntDuration          time.Duration
		huntEBPFImage         string
		huntStrictEBPF        bool
		huntAllowPrivFallback bool
		huntPolicyDir         string
		huntProbeImage        string
		huntProbeNS           string
		huntIOCIPs            []string
		huntIOCDomains        []string
		huntIOCKeywords       []string
		huntIOCPorts          []int
		huntIOCPaths          []string
		huntIOCSHA256s        []string
		huntIOCFile           string
		huntConcurrency       int
		huntTimeout           time.Duration
		huntFormat            string
		huntOut               string
	)
	huntCmd := &cobra.Command{
		Use:   "hunt",
		Short: "Run concurrent Multi-Pod runtime triage and/or Multi-Node deep host probe with IOC matching",
		RunE: func(cmd *cobra.Command, args []string) error {
			usesEphemeral := huntEphemeralFallback || strings.EqualFold(strings.TrimSpace(huntExecMode), "ephemeral")
			needsMutate := huntDeepNode || usesEphemeral
			if needsMutate && *readOnly {
				return k8s.ErrReadOnly
			}
			if usesEphemeral {
				fmt.Fprintln(os.Stderr, "WARN: Kubernetes ephemeral containers are permanently recorded in pod.spec.ephemeralContainers and cannot be deleted without recreating the Pod.")
			}
			cfg, err := ir.LoadIRConfig(irConfigPath)
			if err != nil {
				return err
			}
			var runtimePack *policy.RuntimeSignaturePack
			polDir := huntPolicyDir
			if polDir == "" {
				polDir = cfg.PolicyDir
			}
			if polDir != "" {
				rp, rperr := policy.LoadBuiltinRuntimePack(polDir)
				if rperr != nil {
					return fmt.Errorf("load runtime signatures from %q: %w", polDir, rperr)
				}
				runtimePack = rp
			}
			mc, err := buildMC(*readOnly && !needsMutate)
			if err != nil {
				return err
			}
			overallTimeout := 120 * time.Second
			if huntDeepNode && huntDuration > 30*time.Second {
				scaled := huntDuration*3 + 60*time.Second
				if scaled > overallTimeout {
					overallTimeout = scaled
				}
			}
			ctx, cancel := irSignalContext(overallTimeout)
			defer cancel()

			cliIOC := &ir.IOCQuery{
				IPs:      huntIOCIPs,
				Domains:  huntIOCDomains,
				Keywords: huntIOCKeywords,
				Ports:    huntIOCPorts,
				Paths:    huntIOCPaths,
				SHA256s:  huntIOCSHA256s,
			}
			iocPath := huntIOCFile
			if iocPath == "" {
				iocPath = cfg.IOCFile
			}
			ioc := cliIOC
			if iocPath != "" {
				fileIOC, ierr := ir.LoadIOCFile(iocPath)
				if ierr != nil {
					return ierr
				}
				ioc = ir.MergeIOC(fileIOC, cliIOC)
			}

			rep := &ir.MultiIRReport{
				GeneratedAt: time.Now(),
				Namespace:   *namespace,
			}
			for _, cname := range mc.Clusters() {
				rep.Clusters = append(rep.Clusters, ir.ClusterStatus{Cluster: cname})
			}

			var allResults []ir.RuntimeTargetResult
			if huntDeepNode {
				nodeConc := 4
				if cmd.Flags().Changed("concurrency") && huntConcurrency > 0 {
					nodeConc = huntConcurrency
				}
				nodeTimeout := 35 * time.Second
				if cmd.Flags().Changed("timeout") && huntTimeout > 0 {
					nodeTimeout = huntTimeout
				}
				probeNS := huntProbeNS
				if !cmd.Flags().Changed("probe-namespace") && cfg.ProbeNamespace != "" {
					probeNS = cfg.ProbeNamespace
				}
				probeImg := cfg.ResolveProbeImage(huntProbeImage, cmd.Flags().Changed("probe-image"))
				ebpfImg := cfg.ResolveEBPFImage(huntEBPFImage, cmd.Flags().Changed("ebpf-image"))
				nodeRes := ir.HuntNodesDeep(ctx, mc, ir.NodeHuntOptions{
					NodeNames:               huntNodes,
					ProbeNamespace:          probeNS,
					ProbeImage:              probeImg,
					Mode:                    huntNodeMode,
					Duration:                huntDuration,
					EBPFImage:               ebpfImg,
					StrictEBPF:              huntStrictEBPF,
					AllowPrivilegedFallback: huntAllowPrivFallback,
					IOC:                     ioc,
					RuntimePack:             runtimePack,
					Concurrency:             nodeConc,
					PerNodeTimeout:          nodeTimeout,
				})
				allResults = append(allResults, nodeRes...)
			} else {
				var suspSet map[string]bool
				if huntSuspiciousOnly {
					scanRep := ir.ScanMultiCluster(ctx, mc, *namespace, 24*time.Hour)
					suspSet = ir.SuspiciousPodSet(scanRep)
				}
				debugImg := cfg.ResolveDebugImage(huntDebugImage, cmd.Flags().Changed("debug-image"))
				podRes := ir.HuntPods(ctx, mc, ir.PodHuntOptions{
					Namespace:         *namespace,
					LabelSelector:     huntSelector,
					PodNames:          huntPods,
					SuspiciousOnly:    huntSuspiciousOnly,
					SuspiciousSet:     suspSet,
					IOC:               ioc,
					RuntimePack:       runtimePack,
					Concurrency:       huntConcurrency,
					PerPodTimeout:     huntTimeout,
					ExecMode:          huntExecMode,
					EphemeralFallback: huntEphemeralFallback,
					DebugImage:        debugImg,
					DebugProfile:      huntDebugProfile,
				})
				allResults = append(allResults, podRes...)
			}

			ir.AttachRuntimeResults(rep, allResults)
			if huntOut != "" || huntFormat == "json" || huntFormat == "md" || huntFormat == "sarif" {
				return outputIRReport(rep, huntFormat, huntOut)
			}
			printRuntimeHuntTable(allResults)
			return nil
		},
	}
	huntCmd.Flags().StringVarP(&huntSelector, "selector", "l", "", "Pod label selector (e.g. app=nginx)")
	huntCmd.Flags().StringSliceVar(&huntPods, "pods", nil, "Explicit Pod names (namespace/name or name)")
	huntCmd.Flags().BoolVar(&huntSuspiciousOnly, "suspicious-only", false, "Only hunt Pods flagged by control-plane IR scan")
	huntCmd.Flags().StringVar(&huntExecMode, "exec-mode", "exec", "Pod collection mode: exec (default read-only) or ephemeral (opt-in cdebug)")
	huntCmd.Flags().BoolVar(&huntEphemeralFallback, "ephemeral-fallback", false, "Opt-in: attach ephemeral debug container when target container has no /bin/sh (distroless/scratch; blocked in --readonly)")
	huntCmd.Flags().StringVar(&huntDebugImage, "debug-image", ir.DefaultDebugImage, "Trusted debug image for --ephemeral-fallback / --exec-mode=ephemeral")
	huntCmd.Flags().StringVar(&huntDebugProfile, "debug-profile", k8s.DebugProfileAuto, "Ephemeral debug SecurityContext profile: auto (PSA restricted-safe) or forensic (adds SYS_PTRACE if allowed)")
	huntCmd.Flags().StringSliceVar(&huntNodes, "nodes", nil, "Target Node names for --deep-node probe (default: all nodes)")
	huntCmd.Flags().BoolVar(&huntDeepNode, "deep-node", false, "Opt-in: launch ephemeral read-only /host or CO-RE eBPF probe pods on Nodes (auto-deleted)")
	huntCmd.Flags().StringVar(&huntNodeMode, "node-mode", "static", "Deep node probe mode: static (default RO /host /proc) or ebpf (short-window CO-RE eBPF)")
	huntCmd.Flags().DurationVar(&huntDuration, "duration", 20*time.Second, "Short-lived observation window for --node-mode=ebpf")
	huntCmd.Flags().StringVar(&huntEBPFImage, "ebpf-image", ir.DefaultEBPFImage, "CO-RE eBPF collector image for --node-mode=ebpf (private registry supported via ir.yaml)")
	huntCmd.Flags().BoolVar(&huntStrictEBPF, "strict-ebpf", false, "Fail explicitly if kernel < 5.8 or BTF unavailable")
	huntCmd.Flags().BoolVar(&huntAllowPrivFallback, "allow-privileged-fallback", false, "Opt-in: allow --node-mode=ebpf to fall back to a privileged:true static /host probe when eBPF/BTF is unavailable")
	huntCmd.Flags().StringVar(&huntPolicyDir, "policy-dir", "", "Directory or YAML file of custom RuntimeSignaturePack rules")
	huntCmd.Flags().StringVar(&huntProbeImage, "probe-image", ir.DefaultProbeImage, "Container image for --deep-node static probe (use a node-cached image in air-gapped clusters)")
	huntCmd.Flags().StringVar(&huntProbeNS, "probe-namespace", ir.DefaultProbeNamespace, "Namespace for ephemeral --deep-node probe pods")
	huntCmd.Flags().StringSliceVar(&huntIOCIPs, "ioc-ip", nil, "IOC IP addresses or CIDRs to match in active sockets")
	huntCmd.Flags().StringSliceVar(&huntIOCDomains, "ioc-domain", nil, "IOC domains to match in command lines, persistence, and DNS")
	huntCmd.Flags().StringSliceVar(&huntIOCKeywords, "ioc-keyword", nil, "IOC regex/keywords to match in processes and staged files")
	huntCmd.Flags().IntSliceVar(&huntIOCPorts, "ioc-port", nil, "IOC TCP/UDP ports to match")
	huntCmd.Flags().StringSliceVar(&huntIOCPaths, "ioc-path", nil, "IOC file paths to check inside containers/nodes")
	huntCmd.Flags().StringSliceVar(&huntIOCSHA256s, "ioc-sha256", nil, "IOC file SHA256 hashes to match against staged files")
	huntCmd.Flags().StringVar(&huntIOCFile, "ioc-file", "", "Offline YAML/JSON IOC threat intelligence pack file")
	huntCmd.Flags().IntVar(&huntConcurrency, "concurrency", 12, "Max concurrent Pod exec workers")
	huntCmd.Flags().DurationVar(&huntTimeout, "timeout", 6*time.Second, "Per-Pod exec timeout")
	huntCmd.Flags().StringVar(&huntFormat, "format", "table", "Output format: table, json, md, sarif")
	huntCmd.Flags().StringVarP(&huntOut, "output", "o", "", "Write JSON/Markdown/SARIF report to file path")

	// 3. k666s ir timeline
	var (
		tlSince        time.Duration
		tlLimit        int
		tlAuditLog     string
		tlAuditOnly    bool
		tlFormat       string
		tlOut          string
		tlActor        string
		tlSource       string
		tlNormalEvents bool
	)
	timelineCmd := &cobra.Command{
		Use:   "timeline",
		Short: "Show or export correlated forensic timeline (control plane, managedFields, Events, offline Audit Logs)",
		RunE: func(cmd *cobra.Command, args []string) error {
			var snapEvents []ir.TimelineEvent
			if !tlAuditOnly {
				mc, err := buildMC(true)
				if err != nil {
					return err
				}
				ctx, cancel := irSignalContext(25 * time.Second)
				defer cancel()

				rep := ir.ScanMultiClusterWithOptions(ctx, mc, *namespace, ir.ScanOptions{
					Window:              tlSince,
					IncludeNormalEvents: tlNormalEvents,
				})
				snapEvents = rep.Timeline
			}

			var auditEvents []ir.TimelineEvent
			if strings.TrimSpace(tlAuditLog) != "" {
				var sinceCutoff time.Time
				if tlSince > 0 {
					sinceCutoff = time.Now().UTC().Add(-tlSince)
				}
				aEvs, _, stats, aerr := ir.ImportAuditLogs(tlAuditLog, ir.AuditImportOptions{
					Namespace: *namespace,
					Actor:     tlActor,
					Since:     sinceCutoff,
				})
				if aerr != nil {
					return aerr
				}
				auditEvents = aEvs
				if tlFormat == "table" && tlOut == "" {
					fmt.Printf("Audit Log imported: %d file(s), %d lines, %d matched events (%d HTTP 403)\n",
						stats.FilesScanned, stats.LinesRead, stats.Matched, stats.Forbidden403)
				}
			}

			merged := ir.MergeAndCorrelateTimeline(snapEvents, auditEvents, nil, nil)
			merged = ir.FilterTimeline(merged, tlActor, tlSource, *namespace)

			fmtLower := strings.ToLower(strings.TrimSpace(tlFormat))
			if tlOut != "" || (fmtLower != "" && fmtLower != "table") {
				if fmtLower == "" || fmtLower == "table" {
					fmtLower = "timesketch"
				}
				data, saved, err := ir.ExportTimeline(merged, fmtLower, tlOut)
				if err != nil {
					return err
				}
				if saved != "" {
					fmt.Printf("OK: Exported %d timeline event(s) (%s) -> %s\n", len(merged), fmtLower, saved)
				} else {
					fmt.Print(string(data))
				}
				return nil
			}

			titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
			mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))
			fmt.Println(titleStyle.Render(fmt.Sprintf("k666s Forensic Timeline (window=%s, events=%d)", tlSince, len(merged))))
			fmt.Println(mutedStyle.Render(strings.Repeat("─", 104)))
			if len(merged) == 0 {
				fmt.Println("No timeline events found in window.")
				return nil
			}
			maxRows := len(merged)
			if tlLimit > 0 && tlLimit < maxRows {
				maxRows = tlLimit
			}
			for _, ev := range merged[:maxRows] {
				actorStr := ""
				if ev.Actor != "" {
					actorStr = " [" + ev.Actor + "]"
				}
				fmt.Printf("%s  %-14s  %-12s  %-16s  %-26s  %s%s\n",
					ev.Time.Local().Format("2006-01-02 15:04:05"),
					ev.Cluster, ev.Source, ev.Action, ev.TargetID(), ev.Detail, actorStr)
			}
			return nil
		},
	}
	timelineCmd.Flags().DurationVar(&tlSince, "since", 24*time.Hour, "Lookback window (0 = all)")
	timelineCmd.Flags().IntVar(&tlLimit, "limit", 50, "Max timeline rows to print in table mode")
	timelineCmd.Flags().StringVar(&tlAuditLog, "audit-log", "", "Offline Kubernetes audit log file, directory, or .gz archive to correlate")
	timelineCmd.Flags().BoolVar(&tlAuditOnly, "audit-only", false, "Analyze --audit-log completely offline without connecting to a cluster")
	timelineCmd.Flags().StringVar(&tlFormat, "format", "table", "Output format: table, timesketch, ecs, csv, json, md")
	timelineCmd.Flags().StringVarP(&tlOut, "output", "o", "", "Write exported timeline to file path")
	timelineCmd.Flags().StringVar(&tlActor, "actor", "", "Filter timeline events by actor/username substring")
	timelineCmd.Flags().StringVar(&tlSource, "source", "", "Filter timeline events by source (AuditLog, Pod, Event, RuntimeAlert, etc.)")
	timelineCmd.Flags().BoolVar(&tlNormalEvents, "include-normal-events", false, "Include high-value Normal K8s Events (Started/Pulled/Killing)")

	// 4. k666s ir collect <namespace/pod>
	var (
		collectOutDir            string
		collectCaseID            string
		collectEphemeralFallback bool
		collectDebugImage        string
		collectDebugProfile      string
		collectIncludeFSDiff     bool
		collectProbeImage        string
		collectProbeNS           string
		collectAuditLog          string
		collectArchive           bool
	)
	collectCmd := &cobra.Command{
		Use:   "collect <namespace/pod>",
		Short: "Preserve Chain-of-Custody Pod evidence bundle (YAML, owner chain, logs, RBAC, redacted config meta, image digests, /proc, optional FS diff & tar.gz)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			needsMutate := collectEphemeralFallback || collectIncludeFSDiff
			if needsMutate && *readOnly {
				return k8s.ErrReadOnly
			}
			if collectEphemeralFallback {
				fmt.Fprintln(os.Stderr, "WARN: --ephemeral-fallback permanently appends an ephemeralContainer entry to pod.spec if fallback is triggered.")
			}
			ns, pod, err := splitNSTarget(args[0], *namespace)
			if err != nil {
				return err
			}
			cfg, err := ir.LoadIRConfig(irConfigPath)
			if err != nil {
				return err
			}
			probeNS := collectProbeNS
			if !cmd.Flags().Changed("probe-namespace") && cfg.ProbeNamespace != "" {
				probeNS = cfg.ProbeNamespace
			}
			opts := ir.CollectEvidenceOptions{
				OutDir:            collectOutDir,
				CaseID:            collectCaseID,
				K666sVersion:      version,
				EphemeralFallback: collectEphemeralFallback,
				DebugImage:        cfg.ResolveDebugImage(collectDebugImage, cmd.Flags().Changed("debug-image")),
				DebugProfile:      collectDebugProfile,
				IncludeFSDiff:     collectIncludeFSDiff,
				ProbeImage:        cfg.ResolveProbeImage(collectProbeImage, cmd.Flags().Changed("probe-image")),
				ProbeNamespace:    probeNS,
				AuditLogPath:      collectAuditLog,
				Archive:           collectArchive,
			}

			var outMu sync.Mutex
			printManifest := func(man *ir.EvidenceManifest) {
				outMu.Lock()
				defer outMu.Unlock()
				fmt.Printf("OK: [%s] Collected %d evidence artifact(s) with SHA256SUMS -> %s\n", man.Cluster, len(man.Files), man.BundleDir)
				if man.ArchivePath != "" {
					fmt.Printf("  ARCHIVE: %s (sha256=%s...)\n", man.ArchivePath, shortHex(man.ArchiveSHA256, 16))
				}
				for f, h := range man.Files {
					fmt.Printf("  %s  %s\n", shortHex(h, 16)+"...", f)
				}
				for _, w := range man.Warnings {
					fmt.Printf("  WARN: %s\n", w)
				}
			}

			ctx, cancel := irSignalContext(60 * time.Second)
			defer cancel()

			if allContexts || len(contexts) > 0 {
				mc, err := buildMC(!needsMutate)
				if err != nil {
					return err
				}
				errs := mc.ForEachCluster(ctx, 4, 45*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
					man, cerr := ir.CollectPodEvidenceWithOptions(cctx, cl, ns, pod, opts)
					if cerr != nil {
						return cerr
					}
					printManifest(man)
					return nil
				})
				if len(errs) > 0 {
					for _, ce := range errs {
						fmt.Printf("  [%s] ERROR: %v\n", ce.Cluster, ce.Err)
					}
					return fmt.Errorf("%d cluster(s) failed evidence collection", len(errs))
				}
				return nil
			}

			client, err := k8s.NewClient(*kubeconfig, *ctxName, !needsMutate)
			if err != nil {
				return err
			}
			man, err := ir.CollectPodEvidenceWithOptions(ctx, client, ns, pod, opts)
			if err != nil {
				return err
			}
			printManifest(man)
			return nil
		},
	}
	collectCmd.Flags().StringVarP(&collectOutDir, "output", "o", "ir-evidence", "Base directory for evidence bundles")
	collectCmd.Flags().StringVar(&collectCaseID, "case-id", "", "Incident/Case identifier recorded in Chain-of-Custody manifest.json")
	collectCmd.Flags().BoolVar(&collectEphemeralFallback, "ephemeral-fallback", false, "Opt-in: use ephemeral debug container if target container lacks /bin/sh (blocked in --readonly)")
	collectCmd.Flags().StringVar(&collectDebugImage, "debug-image", ir.DefaultDebugImage, "Debug container image for --ephemeral-fallback")
	collectCmd.Flags().StringVar(&collectDebugProfile, "debug-profile", k8s.DebugProfileAuto, "Ephemeral debug SecurityContext profile (auto|forensic)")
	collectCmd.Flags().BoolVar(&collectIncludeFSDiff, "include-fs-diff", false, "Opt-in: launch read-only node probe to capture container OverlayFS upperdir modified files & SHA256 (blocked in --readonly)")
	collectCmd.Flags().StringVar(&collectProbeImage, "probe-image", ir.DefaultProbeImage, "Probe image for --include-fs-diff")
	collectCmd.Flags().StringVar(&collectProbeNS, "probe-namespace", ir.DefaultProbeNamespace, "Probe namespace for --include-fs-diff")
	collectCmd.Flags().StringVar(&collectAuditLog, "audit-log", "", "Optional offline K8s Audit Log file/dir to correlate into bundle timeline")
	collectCmd.Flags().BoolVar(&collectArchive, "archive", false, "Package bundle into immutable .tar.gz with .tar.gz.sha256 checksum")

	// 4b. k666s ir verify <bundle-dir-or-tar.gz>
	verifyCmd := &cobra.Command{
		Use:   "verify <bundle-dir-or-tar.gz>",
		Short: "Offline-verify cryptographic Chain-of-Custody integrity of a forensic evidence bundle or .tar.gz archive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := ir.VerifyEvidenceBundle(args[0])
			if err != nil {
				return err
			}
			if res.Valid {
				fmt.Printf("OK: Forensic bundle integrity VERIFIED (%d artifact(s) matched SHA256SUMS + manifest.json): %s\n", res.CheckedFiles, res.BundlePath)
				if res.ArchiveSHA256OK != nil && *res.ArchiveSHA256OK {
					fmt.Println("  Archive .sha256 sidecar: MATCHED")
				}
				return nil
			}
			fmt.Printf("TAMPERED / INVALID forensic bundle: %s\n", res.BundlePath)
			for _, f := range res.TamperedFiles {
				fmt.Printf("  TAMPERED: %s\n", f)
			}
			for _, f := range res.MissingFiles {
				fmt.Printf("  MISSING:  %s\n", f)
			}
			for _, f := range res.ExtraFiles {
				fmt.Printf("  EXTRA:    %s\n", f)
			}
			for _, e := range res.Errors {
				fmt.Printf("  ERROR:    %s\n", e)
			}
			return fmt.Errorf("evidence bundle verification failed")
		},
	}

	// 5. k666s ir quarantine <namespace/pod>
	var (
		quarDetachLabels  bool
		quarCNINativeDeny bool
	)
	quarantineCmd := &cobra.Command{
		Use:   "quarantine <namespace/pod>",
		Short: "Isolate a Pod with CNI-aware deny-all containment without deleting volatile evidence",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ns, pod, err := splitNSTarget(args[0], *namespace)
			if err != nil {
				return err
			}
			qopts := k8s.QuarantineOptions{
				DetachFromServices: quarDetachLabels,
				CNINativeDeny:      quarCNINativeDeny,
			}
			var outMu sync.Mutex
			printQuarResult := func(cluster string, res *k8s.QuarantineResult) {
				outMu.Lock()
				defer outMu.Unlock()
				verifyTag := "UNVERIFIED (review warnings)"
				if res.Verified {
					verifyTag = "VERIFIED"
				}
				prefix := ""
				if cluster != "" {
					prefix = "[" + cluster + "] "
				}
				fmt.Printf("OK: %sQuarantined %s/%s with deny-all NetworkPolicy/%s [CNI=%s | %s]\n",
					prefix, res.Namespace, res.PodName, res.PolicyName, res.CNIType, verifyTag)
				if len(res.ConflictingPolicies) > 0 {
					fmt.Printf("  CONFLICT: Same-namespace allow NetworkPolicies matching Pod: %s\n", strings.Join(res.ConflictingPolicies, ", "))
				}
				if len(res.DetachedLabels) > 0 {
					fmt.Printf("  DETACHED: Backed up & stripped %d business label(s) (reversible via 'k666s ir unquarantine')\n", len(res.DetachedLabels))
				}
				if res.OwnerWarning != "" {
					fmt.Printf("  OWNER:    %s\n", res.OwnerWarning)
				}
				if res.CNINativePolicy != "" {
					fmt.Printf("  NATIVE:   Applied explicit CNI deny policy %s\n", res.CNINativePolicy)
				}
				if res.CNIWarning != "" {
					fmt.Printf("  WARN:     %s\n", res.CNIWarning)
				}
				if res.ConntrackWarning != "" {
					fmt.Printf("  NOTE:     %s\n", res.ConntrackWarning)
				}
			}

			ctx, cancel := irSignalContext(25 * time.Second)
			defer cancel()

			if allContexts || len(contexts) > 0 {
				mc, err := buildMC(*readOnly)
				if err != nil {
					return err
				}
				errs := mc.ForEachCluster(ctx, 4, 20*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
					res, qerr := cl.QuarantinePodWithOptions(cctx, ns, pod, qopts)
					if qerr != nil {
						return qerr
					}
					printQuarResult(cluster, res)
					return nil
				})
				if len(errs) > 0 {
					for _, ce := range errs {
						fmt.Printf("  [%s] ERROR: %v\n", ce.Cluster, ce.Err)
					}
					return fmt.Errorf("%d cluster(s) failed quarantine", len(errs))
				}
				return nil
			}

			client, err := k8s.NewClient(*kubeconfig, *ctxName, *readOnly)
			if err != nil {
				return err
			}
			res, err := client.QuarantinePodWithOptions(ctx, ns, pod, qopts)
			if err != nil {
				return err
			}
			printQuarResult("", res)
			return nil
		},
	}
	quarantineCmd.Flags().BoolVar(&quarDetachLabels, "detach-from-services", false, "Opt-in: back up & strip business labels to detach Pod from Services and Additive Allow NetworkPolicies (restored on unquarantine)")
	quarantineCmd.Flags().BoolVar(&quarCNINativeDeny, "cni-native-deny", false, "Opt-in: also create explicit high-priority Calico/Cilium deny policy via CRD")

	// 6. k666s ir unquarantine <namespace/pod>
	unquarantineCmd := &cobra.Command{
		Use:   "unquarantine <namespace/pod>",
		Short: "Remove quarantine label, restore detached business labels, and delete quarantine policies",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ns, pod, err := splitNSTarget(args[0], *namespace)
			if err != nil {
				return err
			}
			ctx, cancel := irSignalContext(20 * time.Second)
			defer cancel()

			if allContexts || len(contexts) > 0 {
				mc, err := buildMC(*readOnly)
				if err != nil {
					return err
				}
				var outMu sync.Mutex
				errs := mc.ForEachCluster(ctx, 4, 15*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
					if uerr := cl.UnquarantinePod(cctx, ns, pod); uerr != nil {
						return uerr
					}
					outMu.Lock()
					fmt.Printf("OK: [%s] Unquarantined %s/%s\n", cluster, ns, pod)
					outMu.Unlock()
					return nil
				})
				if len(errs) > 0 {
					for _, ce := range errs {
						fmt.Printf("  [%s] ERROR: %v\n", ce.Cluster, ce.Err)
					}
					return fmt.Errorf("%d cluster(s) failed unquarantine", len(errs))
				}
				return nil
			}

			client, err := k8s.NewClient(*kubeconfig, *ctxName, *readOnly)
			if err != nil {
				return err
			}
			if err := client.UnquarantinePod(ctx, ns, pod); err != nil {
				return err
			}
			fmt.Printf("OK: Unquarantined %s/%s\n", ns, pod)
			return nil
		},
	}

	// 7. k666s ir suspend <namespace/cronjob>
	suspendCmd := &cobra.Command{
		Use:   "suspend <namespace/cronjob>",
		Short: "Suspend a suspicious CronJob (spec.suspend=true) while preserving its manifest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ns, name, err := splitNSTarget(args[0], *namespace)
			if err != nil {
				return err
			}
			ctx, cancel := irSignalContext(20 * time.Second)
			defer cancel()

			if allContexts || len(contexts) > 0 {
				mc, err := buildMC(*readOnly)
				if err != nil {
					return err
				}
				var outMu sync.Mutex
				errs := mc.ForEachCluster(ctx, 4, 15*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
					if serr := cl.SuspendCronJob(cctx, ns, name, true); serr != nil {
						return serr
					}
					outMu.Lock()
					fmt.Printf("OK: [%s] Suspended CronJob %s/%s\n", cluster, ns, name)
					outMu.Unlock()
					return nil
				})
				if len(errs) > 0 {
					for _, ce := range errs {
						fmt.Printf("  [%s] ERROR: %v\n", ce.Cluster, ce.Err)
					}
					return fmt.Errorf("%d cluster(s) failed suspend", len(errs))
				}
				return nil
			}

			client, err := k8s.NewClient(*kubeconfig, *ctxName, *readOnly)
			if err != nil {
				return err
			}
			if err := client.SuspendCronJob(ctx, ns, name, true); err != nil {
				return err
			}
			fmt.Printf("OK: Suspended CronJob %s/%s\n", ns, name)
			return nil
		},
	}

	// 8. k666s ir cleanup
	cleanupCmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Delete any lingering ephemeral IR node probe pods (k666s.io/ir-probe=true)",
		RunE: func(cmd *cobra.Command, args []string) error {
			mc, err := buildMC(*readOnly)
			if err != nil {
				return err
			}
			ctx, cancel := irSignalContext(20 * time.Second)
			defer cancel()

			var total atomic.Int64
			var outMu sync.Mutex
			errs := mc.ForEachCluster(ctx, 4, 15*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
				n, cerr := cl.CleanupProbePods(cctx, "all")
				if cerr != nil {
					return cerr
				}
				total.Add(int64(n))
				outMu.Lock()
				fmt.Printf("  [%s] cleaned up %d probe pod(s)\n", cluster, n)
				outMu.Unlock()
				return nil
			})
			for _, e := range errs {
				fmt.Printf("  [%s] ERROR: %v\n", e.Cluster, e.Err)
			}
			fmt.Printf("OK: Total probe pods removed: %d\n", total.Load())
			return nil
		},
	}

	// 9. k666s ir rules (list | validate)
	var (
		rulesPolicyDir  string
		rulesExceptions []string
	)
	rulesCmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect and validate built-in and custom IR security rules, frameworks, and exceptions",
	}
	rulesCmd.PersistentFlags().StringVar(&rulesPolicyDir, "policy-dir", "", "External policy directory or YAML file")
	rulesCmd.PersistentFlags().StringSliceVar(&rulesExceptions, "exceptions", nil, "External ExceptionPolicy YAML file(s)")

	rulesListCmd := &cobra.Command{
		Use:   "list",
		Short: "List all active built-in and custom security rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := ir.LoadIRConfig(irConfigPath)
			if err != nil {
				return err
			}
			polDir := rulesPolicyDir
			if polDir == "" {
				polDir = cfg.PolicyDir
			}
			excs := append([]string{}, cfg.Exceptions...)
			excs = append(excs, rulesExceptions...)

			b, err := policy.LoadBundle(policy.LoadOptions{PolicyDir: polDir, ExceptionFiles: excs})
			if err != nil {
				return err
			}
			fmt.Printf("%-14s  %-8s  %-11s  %-14s  %-10s  %s\n", "RULE ID", "SEV", "ENGINE", "CATEGORY", "REDLINE", "TITLE")
			fmt.Println(strings.Repeat("─", 96))
			for _, r := range b.Rules {
				redline := "no"
				if r.Metadata.NonSuppressible {
					redline = "LOCKED"
				}
				fmt.Printf("%-14s  %-8s  %-11s  %-14s  %-10s  %s\n",
					r.Metadata.ID, r.Metadata.Severity, r.EffectiveEngine(), r.Metadata.Category, redline, r.Metadata.Title)
			}
			fmt.Printf("\nTotal: %d rule(s), %d framework(s), %d exception(s)\n", len(b.Rules), len(b.Frameworks), len(b.Exceptions))
			return nil
		},
	}

	rulesValidateCmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate syntax, CEL compilation, framework references, and exceptions",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := ir.LoadIRConfig(irConfigPath)
			if err != nil {
				return err
			}
			polDir := rulesPolicyDir
			if polDir == "" {
				polDir = cfg.PolicyDir
			}
			excs := append([]string{}, cfg.Exceptions...)
			excs = append(excs, rulesExceptions...)

			vrep := policy.ValidateBundle(policy.LoadOptions{PolicyDir: polDir, ExceptionFiles: excs})
			for _, w := range vrep.Warnings {
				fmt.Printf("WARN: %s\n", w)
			}
			for _, e := range vrep.Errors {
				fmt.Printf("ERROR: %s\n", e)
			}
			if !vrep.Valid() {
				return fmt.Errorf("policy validation failed with %d error(s)", len(vrep.Errors))
			}
			fmt.Printf("OK: Validated %d rule(s), %d framework(s), %d exception(s), %d runtime signature(s)\n",
				vrep.RuleCount, vrep.FrameworkCount, vrep.ExceptionCount, vrep.RuntimeSigCnt)
			return nil
		},
	}
	rulesCmd.AddCommand(rulesListCmd, rulesValidateCmd)

	irCmd.AddCommand(scanCmd, huntCmd, timelineCmd, collectCmd, verifyCmd, quarantineCmd, unquarantineCmd, suspendCmd, cleanupCmd, rulesCmd)
	return irCmd
}

func splitNSTarget(raw, defaultNS string) (string, string, error) {
	if parts := strings.SplitN(strings.TrimSpace(raw), "/", 2); len(parts) == 2 {
		if parts[0] == "" || parts[1] == "" {
			return "", "", fmt.Errorf("invalid target %q (expected namespace/name)", raw)
		}
		return parts[0], parts[1], nil
	}
	ns := defaultNS
	if ns == "" || ns == "all" {
		return "", "", fmt.Errorf("specify target as <namespace>/<name> or pass -n <namespace>")
	}
	return ns, strings.TrimSpace(raw), nil
}

func outputIRReport(rep *ir.MultiIRReport, format, outPath string) error {
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if outPath != "" {
		if fmtLower == "table" || fmtLower == "" {
			fmtLower = "md"
		}
		saved, err := ir.ExportReport(rep, fmtLower, outPath)
		if err != nil {
			return err
		}
		fmt.Printf("OK: Exported IR report (%s) -> %s\n", fmtLower, saved)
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
		fmt.Print(ir.RenderMarkdownReport(rep))
		return nil
	case "sarif":
		b, err := ir.RenderSARIFReport(rep, version)
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	default:
		printIRScanTable(rep)
		return nil
	}
}

func printIRScanTable(rep *ir.MultiIRReport) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	fmt.Println(titleStyle.Render("k666s Incident Response & Intrusion Scan"))
	for _, c := range rep.Clusters {
		if c.Error != "" {
			fmt.Printf("  Cluster: %-18s  %s\n", c.Cluster, errStyle.Render("ERROR: "+c.Error))
		} else {
			fmt.Printf("  Cluster: %-18s  Version: %-10s  Nodes: %d  Pods: %d  [CRIT:%d HIGH:%d MED:%d LOW:%d]\n",
				c.Cluster, c.ServerVersion, c.Nodes, c.Pods, c.Critical, c.High, c.Medium, c.Low)
		}
	}
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 88)))
	if len(rep.Warnings) > 0 {
		for _, w := range rep.Warnings {
			fmt.Println(warnStyle.Render("  WARN: " + w))
		}
		fmt.Println(mutedStyle.Render(strings.Repeat("─", 88)))
	}

	if len(rep.Compliance) > 0 {
		fmt.Println(titleStyle.Render("Compliance Scorecard:"))
		for _, c := range rep.Compliance {
			scStyle := okStyle
			if c.ScorePercent < 60 {
				scStyle = errStyle
			} else if c.ScorePercent < 85 {
				scStyle = warnStyle
			}
			fmt.Printf("  %-28s  %s  (Passed:%d Failed:%d Excepted:%d / %d)\n",
				c.FrameworkName+" ["+c.FrameworkID+"]",
				scStyle.Render(fmt.Sprintf("%5.1f%%", c.ScorePercent)),
				c.Passed, c.Failed, c.Excepted, c.TotalControls)
		}
		fmt.Println(mutedStyle.Render(strings.Repeat("─", 88)))
	}

	if len(rep.Findings) == 0 {
		fmt.Println(okStyle.Render("OK: " + rep.Summary()))
	} else {
		fmt.Println(errStyle.Render("! " + rep.Summary()))
		if rep.SuppressedCount > 0 {
			fmt.Println(mutedStyle.Render(fmt.Sprintf("  (%d additional finding(s) suppressed by ExceptionPolicy)", rep.SuppressedCount)))
		}
		fmt.Println()
		for i, f := range rep.Findings {
			sev := warnStyle.Render("[" + f.Severity.String() + "]")
			if f.Severity == ir.SeverityCritical {
				sev = errStyle.Render("[" + f.Severity.String() + "]")
			} else if f.Severity >= ir.SeverityLow {
				sev = mutedStyle.Render("[" + f.Severity.String() + "]")
			}
			ruleTag := ""
			if f.RuleID != "" {
				ruleTag = "[" + f.RuleID + "] "
			}
			supTag := ""
			if f.Suppressed {
				supTag = " " + mutedStyle.Render("[EXCEPTED:"+f.ExceptionName+"]")
			}
			fmt.Printf("%d. %s %s[%s] %s  %s - %s%s\n", i+1, sev, ruleTag, f.Cluster, titleStyle.Render(f.MITRE), f.TargetID(), f.Title, supTag)
			fmt.Printf("   Evidence:    %s\n", f.Evidence)
			fmt.Printf("   Remediation: %s\n\n", okStyle.Render(f.Remediation))
		}
	}

	if len(rep.NodeRisks) > 0 {
		fmt.Println(titleStyle.Render("Node Risk Baseline:"))
		for _, n := range rep.NodeRisks {
			fmt.Printf("  %-14s  %-16s  %-15s  Pods:%-3d Priv:%-2d HostPath:%-2d Static:%d(%d)  %s\n",
				n.Cluster, n.NodeName, n.InternalIP, n.TotalPods, n.PrivilegedPods, n.HostPathPods, n.StaticPods, n.RogueStatics, n.RiskSummary)
		}
	}
}

func printRuntimeHuntTable(results []ir.RuntimeTargetResult) {
	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	fmt.Println(titleStyle.Render(fmt.Sprintf("k666s Live Runtime Hunt (%d target(s))", len(results))))
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 96)))
	if len(results) == 0 {
		fmt.Println("No matching running targets found.")
		return
	}

	totalAlerts, skipped := 0, 0
	for _, r := range results {
		totalAlerts += len(r.Alerts)
		if strings.HasPrefix(r.Status, "Skipped") {
			skipped++
		}
		ext := 0
		for _, c := range r.Connections {
			if c.External {
				ext++
			}
		}
		st := okStyle.Render(r.Status)
		if len(r.Alerts) > 0 {
			st = errStyle.Render(r.Status)
		} else if strings.HasPrefix(r.Status, "Skipped") {
			st = mutedStyle.Render(r.Status)
		} else if r.Status == "Error" {
			st = warnStyle.Render(r.Status)
		}
		fmt.Printf("  %-14s  %-5s  %-36s  %-22s  Procs:%-3d Conns:%-3d(Ext:%d)  %dms\n",
			r.Cluster, r.TargetType, r.TargetLabel(), st, len(r.Processes), len(r.Connections), ext, r.DurationMs)
		if r.DegradationReason != "" {
			fmt.Printf("     Degraded: %s\n", warnStyle.Render(r.DegradationReason))
		}
		if r.Error != "" {
			fmt.Printf("     Note: %s\n", mutedStyle.Render(r.Error))
		}
		for _, al := range r.Alerts {
			fmt.Printf("     %s [%s] %s -> %s\n", errStyle.Render("ALERT"), al.Severity.String(), al.Title, al.Evidence)
		}
	}
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 96)))
	fmt.Printf("Summary: %d target(s), %d alert(s), %d skipped (no /bin/sh)\n", len(results), totalAlerts, skipped)
}
