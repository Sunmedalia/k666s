package ir

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

// AnalyzeSnapshot runs all control-plane IR rules, timeline extraction, and node baselines on one cluster snapshot.
func AnalyzeSnapshot(snap *k8s.IRSnapshot, window time.Duration) *MultiIRReport {
	rep := &MultiIRReport{
		GeneratedAt: time.Now(),
		Window:      window,
	}
	if snap == nil || snap.ClusterSnapshot == nil {
		return rep
	}
	rep.Namespace = snap.Namespace

	rbacFindings, highPrivSAs := analyzeRBACSecurity(snap)
	workloadFindings := analyzeWorkloadsAndPods(snap, highPrivSAs)
	persistNetFindings := analyzePersistenceAndNetwork(snap)

	var findings []IRFinding
	findings = append(findings, rbacFindings...)
	findings = append(findings, workloadFindings...)
	findings = append(findings, persistNetFindings...)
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
	rep.Timeline = BuildTimeline(snap, window)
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

// ScanMultiCluster concurrently scans all clusters in MultiClient and merges into a unified MultiIRReport.
func ScanMultiCluster(ctx context.Context, mc *k8s.MultiClient, namespace string, window time.Duration) *MultiIRReport {
	merged := &MultiIRReport{
		GeneratedAt: time.Now(),
		Namespace:   namespace,
		Window:      window,
	}
	if mc == nil {
		return merged
	}

	var mu sync.Mutex
	errs := mc.ForEachCluster(ctx, 4, 15*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
		snap, err := cl.FetchIRSnapshot(cctx, namespace)
		if err != nil {
			return err
		}
		sub := AnalyzeSnapshot(snap, window)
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
		mu.Unlock()
		return nil
	})

	for _, ce := range errs {
		merged.Clusters = append(merged.Clusters, ClusterStatus{
			Cluster: ce.Cluster,
			Error:   ce.Err.Error(),
		})
	}

	finalizeReport(merged)
	return merged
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
	for _, r := range results {
		for _, al := range r.Alerts {
			al.Source = "runtime"
			rep.Findings = append(rep.Findings, al)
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
		if f.Kind == k8s.KindPods && f.Namespace != "" && f.Name != "" {
			out[f.Namespace+"/"+f.Name] = true
			if f.Cluster != "" {
				out[f.Cluster+"/"+f.Namespace+"/"+f.Name] = true
			}
		}
	}
	return out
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
