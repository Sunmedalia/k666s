package diag

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

var (
	ruleNodeNotReady = RuleMeta{
		ID:              "K6D-AVAIL-001",
		Name:            "Node NotReady",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   10,
		MinProfile:      ProfileTriage,
		Description:     "Detects Kubernetes nodes whose Ready condition is False or Unknown.",
		Remediation:     "Check kubelet, container runtime, CNI plugin status, and API server connectivity on the node.",
		RequiredRes:     []ResourceKey{ResNodes},
	}
	ruleNodePressure = RuleMeta{
		ID:              "K6D-AVAIL-002",
		Name:            "Node Resource Pressure",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileTriage,
		Description:     "Detects nodes reporting MemoryPressure, DiskPressure, PIDPressure, or NetworkUnavailable.",
		Remediation:     "Free node disk/memory, prune unused container images, or cordon and drain affected nodes.",
		RequiredRes:     []ResourceKey{ResNodes},
	}
	ruleNodeCordoned = RuleMeta{
		ID:              "K6D-REL-010",
		Name:            "Node Unschedulable or Version Skew",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileTriage,
		Description:     "Detects cordoned (Unschedulable) nodes or kubelet minor-version skew (> 1 minor) across cluster nodes.",
		Remediation:     "Uncordon nodes once maintenance completes, and keep kubelet versions within 1 minor release across nodes.",
		RequiredRes:     []ResourceKey{ResNodes},
	}
	ruleNodeMetricsHigh = RuleMeta{
		ID:              "K6D-EFF-004",
		Name:            "Node Live CPU or Memory Saturation",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   7,
		MinProfile:      ProfileTriage,
		Description:     "Uses live NodeMetrics to detect nodes exceeding CPU or Memory utilization thresholds.",
		Remediation:     "Scale cluster node pool, rebalance heavy workloads, or tune Pod resource requests/limits.",
		RequiredRes:     []ResourceKey{ResNodes, ResMetrics},
	}
	ruleNodeDensityOrOvercommit = RuleMeta{
		ID:              "K6D-EFF-005",
		Name:            "Node High Pod Density or Requests Overcommit",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileAudit,
		Description:     "Detects nodes approaching allocatable Pod limits (>= 85%) or overcommitting CPU/Memory requests.",
		Remediation:     "Add worker nodes or spread workloads via topologySpreadConstraints to preserve scheduling headroom.",
		RequiredRes:     []ResourceKey{ResNodes, ResPods},
	}
)

type nodeAnalyzer struct{}

func (a *nodeAnalyzer) ID() string { return "node" }
func (a *nodeAnalyzer) Description() string {
	return "Checks node readiness, pressure, version skew, live metrics saturation, pod density, and overcommit"
}
func (a *nodeAnalyzer) RequiredResources() []ResourceKey { return []ResourceKey{ResNodes} }
func (a *nodeAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResPods, ResMetrics}
}

func (a *nodeAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleNodeNotReady,
		ruleNodePressure,
		ruleNodeCordoned,
		ruleNodeMetricsHigh,
		ruleNodeDensityOrOvercommit,
	}
}

func (a *nodeAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	if ac.Index.Snap == nil {
		return AnalyzerResult{}, nil
	}
	nodes := ac.Index.Snap.Nodes
	st := newStatTracker()
	var out []Finding

	enNotReady := ac.IsRuleEnabled(ruleNodeNotReady.ID)
	enPressure := ac.IsRuleEnabled(ruleNodePressure.ID)
	enCordoned := ac.IsRuleEnabled(ruleNodeCordoned.ID)
	enMetrics := ac.IsRuleEnabled(ruleNodeMetricsHigh.ID)
	enDensity := ac.IsRuleEnabled(ruleNodeDensityOrOvercommit.ID)

	if enNotReady {
		st.eval(ac, ruleNodeNotReady, k8s.KindNodes, len(nodes))
	}
	if enPressure {
		st.eval(ac, ruleNodePressure, k8s.KindNodes, len(nodes))
	}
	if enCordoned {
		st.eval(ac, ruleNodeCordoned, k8s.KindNodes, len(nodes))
	}
	if enDensity {
		st.eval(ac, ruleNodeDensityOrOvercommit, k8s.KindNodes, len(nodes))
	}

	metricsEvaluated := 0
	var minMinor, maxMinor int
	hasMinor := false
	minMinorNode, maxMinorNode := "", ""
	minMinorVer, maxMinorVer := "", ""

	for i := range nodes {
		n := &nodes[i]
		for _, cond := range n.Status.Conditions {
			if enNotReady && cond.Type == corev1.NodeReady && cond.Status != corev1.ConditionTrue {
				f := ac.NewFinding(ruleNodeNotReady, SeverityCritical, "Node NotReady", k8s.KindNodes, "", n.Name)
				f.Title = "Node NotReady"
				f.RootCause = fmt.Sprintf("Node %s (%s) is not ready: %s", n.Name, k8s.NodeInternalIP(n), cond.Message)
				f.Suggestion = "Check kubelet, containerd, CNI plugin status, and API server connectivity on this node"
				f.TUIHint = "Enter: Node Details | Space: Inspect Pods on Node"
				f.GroupKey = "node-notready:" + n.Name
				f.Labels = n.Labels
				f.Annotations = n.Annotations
				if cond.Reason != "" {
					f.Evidence = append(f.Evidence, fmt.Sprintf("Condition Ready=%s (Reason=%s)", cond.Status, cond.Reason))
				}
				if podsOnNode := ac.Index.PodsByNode[n.Name]; len(podsOnNode) > 0 {
					f.Evidence = append(f.Evidence, fmt.Sprintf("Impacted Pods scheduled on node: %d", len(podsOnNode)))
					limit := len(podsOnNode)
					if limit > 5 {
						limit = 5
					}
					for _, p := range podsOnNode[:limit] {
						_, _, _, pst, hl := k8s.PodStatusSummary(p)
						f.Related = append(f.Related, k8s.ResourceRef{
							Relation:  "Affected Pod",
							Kind:      k8s.KindPods,
							Namespace: p.Namespace,
							Name:      p.Name,
							Status:    pst,
							Health:    hl,
						})
					}
				}
				out = append(out, f)
			}
			if enPressure && isNegativeNodeCondition(cond.Type) && cond.Status == corev1.ConditionTrue {
				f := ac.NewFinding(ruleNodePressure, SeverityCritical, "Node Pressure", k8s.KindNodes, "", n.Name)
				f.Title = string(cond.Type)
				f.RootCause = fmt.Sprintf("Node %s reported %s: %s", n.Name, cond.Type, cond.Message)
				f.Suggestion = "Free disk/memory or prune unused container images to prevent pod evictions"
				f.TUIHint = "Enter: Node Conditions & Events"
				f.GroupKey = fmt.Sprintf("node-pressure:%s:%s", n.Name, cond.Type)
				f.Labels = n.Labels
				f.Annotations = n.Annotations
				f.Evidence = append(f.Evidence, fmt.Sprintf("Condition %s=True (%s)", cond.Type, cond.Reason))
				out = append(out, f)
			}
		}

		if enCordoned && n.Spec.Unschedulable {
			f := ac.NewFinding(ruleNodeCordoned, SeverityInfo, "Node Cordoned", k8s.KindNodes, "", n.Name)
			f.Title = "SchedulingDisabled"
			f.RootCause = fmt.Sprintf("Node %s is cordoned and will not accept new pods", n.Name)
			f.Suggestion = "Uncordon the node when maintenance is complete so workloads can be scheduled"
			f.TUIHint = "Press 'o' in Nodes view to uncordon"
			f.Labels = n.Labels
			f.Annotations = n.Annotations
			out = append(out, f)
		}

		if enCordoned {
			if minor, ok := parseKubeMinorVersion(n.Status.NodeInfo.KubeletVersion); ok {
				if !hasMinor || minor < minMinor {
					minMinor = minor
					minMinorNode = n.Name
					minMinorVer = n.Status.NodeInfo.KubeletVersion
				}
				if !hasMinor || minor > maxMinor {
					maxMinor = minor
					maxMinorNode = n.Name
					maxMinorVer = n.Status.NodeInfo.KubeletVersion
				}
				hasMinor = true
			}
		}

		// K6D-EFF-004: Live NodeMetrics saturation
		if enMetrics && ac.Index.Snap.NodeMetrics != nil {
			if nm, ok := ac.Index.Snap.NodeMetrics[n.Name]; ok && nm.Available {
				metricsEvaluated++
				cpuCap := nm.CPUCapMilli
				if cpuCap <= 0 {
					cpuCap = n.Status.Allocatable.Cpu().MilliValue()
				}
				if cpuCap <= 0 {
					cpuCap = n.Status.Capacity.Cpu().MilliValue()
				}
				memCap := nm.MemCapBytes
				if memCap <= 0 {
					memCap = n.Status.Allocatable.Memory().Value()
				}
				if memCap <= 0 {
					memCap = n.Status.Capacity.Memory().Value()
				}

				var issues []string
				sev := SeverityPass
				if cpuCap > 0 {
					pct := float64(nm.CPUMilli) * 100.0 / float64(cpuCap)
					if pct >= ac.Thresholds.NodeCPUCritPct {
						sev = SeverityCritical
						issues = append(issues, fmt.Sprintf("CPU %.0f%% (%s/%s)", pct, k8s.FormatCPU(nm.CPUMilli), k8s.FormatCPU(cpuCap)))
					} else if pct >= ac.Thresholds.NodeCPUWarnPct {
						if sev > SeverityWarning {
							sev = SeverityWarning
						}
						issues = append(issues, fmt.Sprintf("CPU %.0f%% (%s/%s)", pct, k8s.FormatCPU(nm.CPUMilli), k8s.FormatCPU(cpuCap)))
					}
				}
				if memCap > 0 {
					pct := float64(nm.MemBytes) * 100.0 / float64(memCap)
					if pct >= ac.Thresholds.NodeMemCritPct {
						sev = SeverityCritical
						issues = append(issues, fmt.Sprintf("Memory %.0f%% (%s/%s)", pct, k8s.FormatMem(nm.MemBytes), k8s.FormatMem(memCap)))
					} else if pct >= ac.Thresholds.NodeMemWarnPct {
						if sev > SeverityWarning {
							sev = SeverityWarning
						}
						issues = append(issues, fmt.Sprintf("Memory %.0f%% (%s/%s)", pct, k8s.FormatMem(nm.MemBytes), k8s.FormatMem(memCap)))
					}
				}
				if len(issues) > 0 {
					f := ac.NewFinding(ruleNodeMetricsHigh, sev, "Node Saturation", k8s.KindNodes, "", n.Name)
					f.Title = "High Utilization (" + strings.Join(issues, ", ") + ")"
					f.RootCause = fmt.Sprintf("Node %s live utilization exceeds threshold: %s", n.Name, strings.Join(issues, "; "))
					f.Suggestion = "Add node capacity, rebalance heavy Pods, or right-size container resource limits"
					f.TUIHint = "Enter: Node Details & Pods on Node"
					f.Labels = n.Labels
					f.Annotations = n.Annotations
					f.Evidence = issues
					out = append(out, f)
				}
			}
		}

		// K6D-EFF-005: Pod density & requests overcommit
		if enDensity {
			podsOnNode := ac.Index.PodsByNode[n.Name]
			allocPods := n.Status.Allocatable.Pods().Value()
			if allocPods <= 0 {
				allocPods = n.Status.Capacity.Pods().Value()
			}
			allocCPU := n.Status.Allocatable.Cpu().MilliValue()
			allocMem := n.Status.Allocatable.Memory().Value()

			var densityIssues []string
			if allocPods > 0 {
				pct := float64(len(podsOnNode)) * 100.0 / float64(allocPods)
				if pct >= ac.Thresholds.NodePodDensityWarnPct {
					densityIssues = append(densityIssues, fmt.Sprintf("Pod density %.0f%% (%d/%d)", pct, len(podsOnNode), allocPods))
				}
			}
			reqCPU := ac.Index.NodeRequestedCPU[n.Name]
			reqMem := ac.Index.NodeRequestedMem[n.Name]
			if allocCPU > 0 {
				cpuPct := float64(reqCPU) * 100.0 / float64(allocCPU)
				if cpuPct > 150.0 {
					densityIssues = append(densityIssues, fmt.Sprintf("CPU requests %.0f%% of allocatable (%s/%s)", cpuPct, k8s.FormatCPU(reqCPU), k8s.FormatCPU(allocCPU)))
				}
			}
			if allocMem > 0 {
				memPct := float64(reqMem) * 100.0 / float64(allocMem)
				if memPct > 100.0 {
					densityIssues = append(densityIssues, fmt.Sprintf("Memory requests %.0f%% of allocatable (%s/%s)", memPct, k8s.FormatMem(reqMem), k8s.FormatMem(allocMem)))
				}
			}
			if len(densityIssues) > 0 {
				f := ac.NewFinding(ruleNodeDensityOrOvercommit, SeverityWarning, "Node Capacity", k8s.KindNodes, "", n.Name)
				f.Title = strings.Join(densityIssues, "; ")
				f.RootCause = fmt.Sprintf("Node %s has tight scheduling headroom: %s", n.Name, strings.Join(densityIssues, "; "))
				f.Suggestion = "Scale out the node pool or redistribute Pods across nodes to avoid scheduling failures and OOM pressure"
				f.TUIHint = "Enter: Node Details & Running Pods"
				f.Labels = n.Labels
				f.Annotations = n.Annotations
				f.Evidence = densityIssues
				out = append(out, f)
			}
		}
	}

	if enMetrics && metricsEvaluated > 0 {
		st.eval(ac, ruleNodeMetricsHigh, k8s.KindNodes, metricsEvaluated)
	}

	// Kubelet version skew check (> 1 minor version spread)
	if enCordoned && hasMinor && maxMinor-minMinor > 1 {
		f := ac.NewFinding(ruleNodeCordoned, SeverityWarning, "Node VersionSkew", k8s.KindNodes, "", minMinorNode)
		f.Title = fmt.Sprintf("Kubelet Version Skew (%s vs %s)", minMinorVer, maxMinorVer)
		f.RootCause = fmt.Sprintf("Cluster nodes span >1 minor kubelet version: oldest %s (%s) vs newest %s (%s)", minMinorNode, minMinorVer, maxMinorNode, maxMinorVer)
		f.Suggestion = "Upgrade lagging nodes so all kubelets stay within Kubernetes supported minor-version skew policy"
		f.TUIHint = "Enter: Inspect Node Version"
		f.Evidence = []string{
			fmt.Sprintf("Oldest: %s (%s)", minMinorNode, minMinorVer),
			fmt.Sprintf("Newest: %s (%s)", maxMinorNode, maxMinorVer),
		}
		f.Related = append(f.Related, k8s.ResourceRef{
			Relation: "Newest Node",
			Kind:     k8s.KindNodes,
			Name:     maxMinorNode,
			Status:   maxMinorVer,
			Health:   k8s.HealthOK,
		})
		out = append(out, f)
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

func isNegativeNodeCondition(t corev1.NodeConditionType) bool {
	switch t {
	case corev1.NodeMemoryPressure, corev1.NodeDiskPressure, corev1.NodePIDPressure, corev1.NodeNetworkUnavailable:
		return true
	default:
		return false
	}
}

func parseKubeMinorVersion(ver string) (int, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return 0, false
	}
	minorStr := parts[1]
	for i, r := range minorStr {
		if r < '0' || r > '9' {
			minorStr = minorStr[:i]
			break
		}
	}
	if minorStr == "" {
		return 0, false
	}
	n, err := strconv.Atoi(minorStr)
	return n, err == nil
}
