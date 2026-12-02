package ir

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

// ScanOptions configures policy-engine control-plane scanning and compliance scoring.
type ScanOptions struct {
	Window              time.Duration
	Frameworks          []string // e.g. ["mitre", "nsa", "cis"]
	PolicyDir           string
	ExceptionFiles      []string
	IncludeSuppressed   bool
	IncludeNormalEvents bool
	Engine              *policy.Engine // optional pre-compiled policy engine
}

// AnalyzeSnapshot runs all control-plane IR rules, compliance frameworks, timeline extraction,
// and node baselines on one cluster snapshot using default embedded policies.
func AnalyzeSnapshot(snap *k8s.IRSnapshot, window time.Duration) *MultiIRReport {
	return AnalyzeSnapshotWithOptions(snap, ScanOptions{Window: window})
}

// AnalyzeSnapshotWithOptions evaluates one IRSnapshot using the configurable YAML+CEL policy engine.
func AnalyzeSnapshotWithOptions(snap *k8s.IRSnapshot, opts ScanOptions) *MultiIRReport {
	rep := &MultiIRReport{
		GeneratedAt: time.Now(),
		Window:      opts.Window,
	}
	if snap == nil || snap.ClusterSnapshot == nil {
		return rep
	}
	rep.Namespace = snap.Namespace

	eng, warn := resolvePolicyEngine(opts)
	if warn != "" {
		rep.Warnings = append(rep.Warnings, warn)
	}

	var findings []IRFinding
	if eng != nil {
		evalOut := eng.EvaluateSnapshot(snap, policy.EvalOptions{
			Frameworks:        opts.Frameworks,
			IncludeSuppressed: opts.IncludeSuppressed,
		})
		findings = convertPolicyFindings(evalOut.Findings)
		rep.Compliance = evalOut.Compliance
		rep.SuppressedCount = len(evalOut.Suppressed)
		for _, w := range evalOut.Warnings {
			if snap.ClusterName != "" {
				rep.Warnings = append(rep.Warnings, "["+snap.ClusterName+"] "+w)
			} else {
				rep.Warnings = append(rep.Warnings, w)
			}
		}
	} else {
		// Defensive fallback to built-in Go analyzers if custom policy compilation failed.
		rbacFindings, highPrivSAs := analyzeRBACSecurity(snap)
		workloadFindings := analyzeWorkloadsAndPods(snap, highPrivSAs)
		persistNetFindings := analyzePersistenceAndNetwork(snap)
		findings = append(findings, rbacFindings...)
		findings = append(findings, workloadFindings...)
		findings = append(findings, persistNetFindings...)
	}

	for i := range findings {
		findings[i].SeverityStr = findings[i].Severity.String()
	}
	sortFindings(findings)

	cs := ClusterStatus{
		Cluster:       snap.ClusterName,
		ServerVersion: snap.ServerVersion,
		Nodes:         len(snap.Nodes),
		Pods:          len(snap.Pods),
	}
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			rep.CriticalCount++
			cs.Critical++
		case SeverityHigh:
			rep.HighCount++
			cs.High++
		case SeverityMedium:
			rep.MediumCount++
			cs.Medium++
		case SeverityLow:
			rep.LowCount++
			cs.Low++
		default:
			rep.InfoCount++
		}
	}

	rep.Clusters = []ClusterStatus{cs}
	rep.Findings = findings
	rep.Timeline = BuildTimelineWithOptions(snap, TimelineOptions{
		Window:              opts.Window,
		IncludeNormalEvents: opts.IncludeNormalEvents,
	})
	rep.NodeRisks = AnalyzeNodeRisks(snap)
	rep.QuarantinedPods = collectQuarantinedPods(snap)

	// Enrich IR report with pure-Go multi-hop RBAC attack path summary & per-Pod blast radius.
	rbacRep := rbac.Analyze(rbac.InputFromIRSnapshot(snap), rbac.AnalyzeOptions{
		MaxDepth:       6,
		MaxTotalPaths:  50,
		TopChokePoints: 5,
	})
	if rbacRep != nil && len(rbacRep.Paths) > 0 {
		rep.AttackPaths = rbacRep.Paths
		rep.PodBlastRadius = make(map[string]string)
		for _, p := range snap.Pods {
			if isSystemNS(p.Namespace) {
				continue
			}
			br := rbac.ComputeBlastRadius(rbacRep.Graph, "pod:"+p.Namespace+"/"+p.Name, 6)
			if br != nil && len(br.ReachableSinks) > 0 {
				summary := fmt.Sprintf("RBAC Blast Radius: %d path(s) -> %s", len(br.Paths), strings.Join(br.ReachableSinks, ", "))
				rep.PodBlastRadius[p.Namespace+"/"+p.Name] = summary
				if snap.ClusterName != "" {
					rep.PodBlastRadius[snap.ClusterName+"/"+p.Namespace+"/"+p.Name] = summary
				}
			}
		}
	}

	for _, w := range snap.Warnings {
		if snap.ClusterName != "" {
			rep.Warnings = append(rep.Warnings, "["+snap.ClusterName+"] "+w)
		} else {
			rep.Warnings = append(rep.Warnings, w)
		}
	}
	return rep
}

// ScanMultiCluster concurrently scans all clusters in MultiClient using default embedded policies.
func ScanMultiCluster(ctx context.Context, mc *k8s.MultiClient, namespace string, window time.Duration) *MultiIRReport {
	return ScanMultiClusterWithOptions(ctx, mc, namespace, ScanOptions{Window: window})
}

// ScanMultiClusterWithOptions concurrently scans all clusters in MultiClient with custom policy options.
func ScanMultiClusterWithOptions(ctx context.Context, mc *k8s.MultiClient, namespace string, opts ScanOptions) *MultiIRReport {
	merged := &MultiIRReport{
		GeneratedAt: time.Now(),
		Namespace:   namespace,
		Window:      opts.Window,
	}
	if mc == nil {
		return merged
	}

	// Pre-compile policy engine once and reuse across all cluster goroutines (concurrency-safe).
	if opts.Engine == nil {
		eng, warn := resolvePolicyEngine(opts)
		if warn != "" {
			merged.Warnings = append(merged.Warnings, warn)
		}
		opts.Engine = eng
	}

	var mu sync.Mutex
	var perClusterCompliance [][]policy.FrameworkScore
	errs := mc.ForEachCluster(ctx, 4, 15*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
		snap, err := cl.FetchIRSnapshot(cctx, namespace)
		if err != nil {
			return err
		}
		sub := AnalyzeSnapshotWithOptions(snap, opts)
		mu.Lock()
		merged.Clusters = append(merged.Clusters, sub.Clusters...)
		merged.Findings = append(merged.Findings, sub.Findings...)
		merged.Timeline = append(merged.Timeline, sub.Timeline...)
		merged.NodeRisks = append(merged.NodeRisks, sub.NodeRisks...)
		merged.QuarantinedPods = append(merged.QuarantinedPods, sub.QuarantinedPods...)
		merged.AttackPaths = append(merged.AttackPaths, sub.AttackPaths...)
		if len(sub.PodBlastRadius) > 0 {
			if merged.PodBlastRadius == nil {
				merged.PodBlastRadius = make(map[string]string)
			}
			for k, v := range sub.PodBlastRadius {
				merged.PodBlastRadius[k] = v
			}
		}
		merged.Warnings = append(merged.Warnings, sub.Warnings...)
		merged.SuppressedCount += sub.SuppressedCount
		if len(sub.Compliance) > 0 {
			perClusterCompliance = append(perClusterCompliance, sub.Compliance)
		}
		mu.Unlock()
		return nil
	})

	for _, ce := range errs {
		merged.Clusters = append(merged.Clusters, ClusterStatus{
			Cluster: ce.Cluster,
			Error:   ce.Err.Error(),
		})
	}

	if len(perClusterCompliance) > 0 {
		merged.Compliance = mergeComplianceScores(perClusterCompliance)
	}

	finalizeReport(merged)
	return merged
}

func resolvePolicyEngine(opts ScanOptions) (*policy.Engine, string) {
	if opts.Engine != nil {
		return opts.Engine, ""
	}
	if strings.TrimSpace(opts.PolicyDir) == "" && len(opts.ExceptionFiles) == 0 {
		eng, err := policy.DefaultEngine()
		if err != nil {
			return nil, "default policy engine init failed: " + err.Error()
		}
		return eng, ""
	}
	b, err := policy.LoadBundle(policy.LoadOptions{
		PolicyDir:      opts.PolicyDir,
		ExceptionFiles: opts.ExceptionFiles,
	})
	if err != nil {
		return nil, "custom policy load failed (falling back to builtin): " + err.Error()
	}
	eng, err := policy.NewEngine(b)
	if err != nil {
		return nil, "custom policy compile failed (falling back to builtin): " + err.Error()
	}
	return eng, ""
}

func convertPolicyFindings(in []policy.Finding) []IRFinding {
	out := make([]IRFinding, 0, len(in))
	for _, pf := range in {
		sev := ParseSeverity(pf.Severity)
		out = append(out, IRFinding{
			RuleID:        pf.RuleID,
			Cluster:       pf.Cluster,
			Severity:      sev,
			SeverityStr:   sev.String(),
			Confidence:    pf.Confidence,
			Category:      pf.Category,
			MITRE:         pf.MITRE,
			Frameworks:    pf.Frameworks,
			Kind:          pf.Kind,
			Namespace:     pf.Namespace,
			Name:          pf.Name,
			NodeName:      pf.NodeName,
			ContainerName: pf.ContainerName,
			Title:         pf.Title,
			Evidence:      pf.Evidence,
			Remediation:   pf.Remediation,
			Suppressed:    pf.Suppressed,
			ExceptionName: pf.ExceptionName,
			Timestamp:     pf.Timestamp,
		})
	}
	return out
}

func mergeComplianceScores(sets [][]policy.FrameworkScore) []policy.FrameworkScore {
	if len(sets) == 0 {
		return nil
	}
	if len(sets) == 1 {
		return sets[0]
	}

	type aggCtrl struct {
		ctrl policy.ControlScore
	}
	type aggFW struct {
		base      policy.FrameworkScore
		ctrlOrder []string
		ctrls     map[string]*aggCtrl
	}

	fwOrder := []string{}
	fwMap := make(map[string]*aggFW)
	for _, set := range sets {
		for _, fw := range set {
			af, ok := fwMap[fw.FrameworkID]
			if !ok {
				af = &aggFW{
					base: policy.FrameworkScore{
						FrameworkID:   fw.FrameworkID,
						FrameworkName: fw.FrameworkName,
						Version:       fw.Version,
					},
					ctrls: make(map[string]*aggCtrl),
				}
				fwMap[fw.FrameworkID] = af
				fwOrder = append(fwOrder, fw.FrameworkID)
			}
			for _, c := range fw.Controls {
				ac, ok := af.ctrls[c.ControlID]
				if !ok {
					copyC := c
					af.ctrls[c.ControlID] = &aggCtrl{ctrl: copyC}
					af.ctrlOrder = append(af.ctrlOrder, c.ControlID)
					continue
				}
				ac.ctrl.Failed += c.Failed
				ac.ctrl.Excepted += c.Excepted
				if ac.ctrl.Failed > 0 {
					ac.ctrl.Status = "FAILED"
				} else if ac.ctrl.Excepted > 0 {
					ac.ctrl.Status = "EXCEPTED"
				} else if ac.ctrl.Status == "SKIPPED" || c.Status == "SKIPPED" {
					ac.ctrl.Status = "SKIPPED"
				} else {
					ac.ctrl.Status = "PASSED"
				}
			}
		}
	}

	sort.Strings(fwOrder)
	out := make([]policy.FrameworkScore, 0, len(fwOrder))
	for _, id := range fwOrder {
		af := fwMap[id]
		fs := af.base
		fs.TotalControls = len(af.ctrlOrder)
		for _, cid := range af.ctrlOrder {
			c := af.ctrls[cid].ctrl
			switch c.Status {
			case "FAILED":
				fs.Failed++
			case "EXCEPTED":
				fs.Excepted++
			case "SKIPPED":
				fs.Skipped++
			default:
				fs.Passed++
			}
			fs.Controls = append(fs.Controls, c)
		}
		evaluated := fs.TotalControls - fs.Skipped
		if evaluated > 0 {
			fs.ScorePercent = math.Round((float64(fs.Passed+fs.Excepted)/float64(evaluated))*1000) / 10
		} else if fs.Skipped > 0 {
			fs.ScorePercent = 0.0
		} else {
			fs.ScorePercent = 100.0
		}
		out = append(out, fs)
	}
	return out
}

// AttachRuntimeResults replaces any previous live runtime hunt results and their alerts
// inside an existing report without duplicating findings across repeated hunts.
func AttachRuntimeResults(rep *MultiIRReport, results []RuntimeTargetResult) {
	if rep == nil {
		return
	}
	kept := make([]IRFinding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.Source == "runtime" || f.Category == "Runtime" || f.Category == "IOC" {
			continue
		}
		kept = append(kept, f)
	}
	rep.Findings = kept
	rep.RuntimeResults = results

	// Replace any previous eBPF timeline events cleanly without duplicating across hunts.
	keptTL := make([]TimelineEvent, 0, len(rep.Timeline))
	for _, ev := range rep.Timeline {
		if ev.Source == "eBPF" {
			continue
		}
		keptTL = append(keptTL, ev)
	}
	rep.Timeline = keptTL

	for _, r := range results {
		for _, al := range r.Alerts {
			al.Source = "runtime"
			rep.Findings = append(rep.Findings, al)
		}
		if len(r.EBPFEvents) > 0 {
			rep.Timeline = append(rep.Timeline, EBPFEventsToTimeline(r.Cluster, r.NodeName, r.EBPFEvents)...)
		}
	}
	finalizeReport(rep)
}

// SuspiciousPodSet returns a map of "cluster/ns/pod" and "ns/pod" keys for all Pod findings in the report.
func SuspiciousPodSet(rep *MultiIRReport) map[string]bool {
	out := make(map[string]bool)
	if rep == nil {
		return out
	}
	for _, f := range rep.Findings {
		if f.Suppressed {
			continue
		}
		if f.Kind == k8s.KindPods && f.Namespace != "" && f.Name != "" {
			out[f.Namespace+"/"+f.Name] = true
			if f.Cluster != "" {
				out[f.Cluster+"/"+f.Namespace+"/"+f.Name] = true
			}
		}
	}
	return out
}

// ExceedsSeverityThreshold returns true if the report contains any unsuppressed finding
// at or above the given severity threshold (e.g. SeverityHigh triggers on CRITICAL or HIGH).
func ExceedsSeverityThreshold(rep *MultiIRReport, threshold Severity) (bool, int) {
	if rep == nil {
		return false, 0
	}
	count := 0
	for _, f := range rep.Findings {
		if f.Suppressed {
			continue
		}
		if f.Severity <= threshold {
			count++
		}
	}
	return count > 0, count
}

func collectQuarantinedPods(snap *k8s.IRSnapshot) []QuarantinedPod {
	var out []QuarantinedPod
	for _, p := range snap.Pods {
		if p.Labels[k8s.LabelIRQuarantined] == "true" {
			out = append(out, QuarantinedPod{
				Cluster:       snap.ClusterName,
				Namespace:     p.Namespace,
				Name:          p.Name,
				NodeName:      p.Spec.NodeName,
				QuarantinedAt: p.Annotations["k666s.io/quarantined-at"],
				Phase:         string(p.Status.Phase),
			})
		}
	}
	return out
}

func finalizeReport(rep *MultiIRReport) {
	sortFindings(rep.Findings)
	sort.SliceStable(rep.Clusters, func(i, j int) bool {
		return rep.Clusters[i].Cluster < rep.Clusters[j].Cluster
	})
	sort.SliceStable(rep.Timeline, func(i, j int) bool {
		return rep.Timeline[i].Time.After(rep.Timeline[j].Time)
	})
	sort.SliceStable(rep.NodeRisks, func(i, j int) bool {
		if rep.NodeRisks[i].RiskLevel != rep.NodeRisks[j].RiskLevel {
			return rep.NodeRisks[i].RiskLevel < rep.NodeRisks[j].RiskLevel
		}
		if rep.NodeRisks[i].Cluster != rep.NodeRisks[j].Cluster {
			return rep.NodeRisks[i].Cluster < rep.NodeRisks[j].Cluster
		}
		return rep.NodeRisks[i].NodeName < rep.NodeRisks[j].NodeName
	})

	rep.CriticalCount, rep.HighCount, rep.MediumCount, rep.LowCount, rep.InfoCount = 0, 0, 0, 0, 0
	clusterIdx := make(map[string]int, len(rep.Clusters))
	for i := range rep.Clusters {
		rep.Clusters[i].Critical, rep.Clusters[i].High, rep.Clusters[i].Medium, rep.Clusters[i].Low = 0, 0, 0, 0
		clusterIdx[rep.Clusters[i].Cluster] = i
	}
	for _, f := range rep.Findings {
		if f.Suppressed {
			continue
		}
		ci, hasCluster := clusterIdx[f.Cluster]
		switch f.Severity {
		case SeverityCritical:
			rep.CriticalCount++
			if hasCluster {
				rep.Clusters[ci].Critical++
			}
		case SeverityHigh:
			rep.HighCount++
			if hasCluster {
				rep.Clusters[ci].High++
			}
		case SeverityMedium:
			rep.MediumCount++
			if hasCluster {
				rep.Clusters[ci].Medium++
			}
		case SeverityLow:
			rep.LowCount++
			if hasCluster {
				rep.Clusters[ci].Low++
			}
		default:
			rep.InfoCount++
		}
	}
	if len(rep.Warnings) > 1 {
		sort.Strings(rep.Warnings)
		dedup := rep.Warnings[:0]
		for _, w := range rep.Warnings {
			if len(dedup) == 0 || dedup[len(dedup)-1] != w {
				dedup = append(dedup, w)
			}
		}
		rep.Warnings = dedup
	}
}

func sortFindings(findings []IRFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Suppressed != findings[j].Suppressed {
			return !findings[i].Suppressed
		}
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity < findings[j].Severity
		}
		if findings[i].Cluster != findings[j].Cluster {
			return findings[i].Cluster < findings[j].Cluster
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].TargetID() < findings[j].TargetID()
	})
}
