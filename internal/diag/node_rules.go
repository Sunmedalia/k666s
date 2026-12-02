package diag

import (
	"context"
	"fmt"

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
		Description:     "Detects cordoned (Unschedulable) nodes or kubelet minor-version skew across the cluster.",
		Remediation:     "Uncordon nodes once maintenance completes, and keep kubelet versions aligned across nodes.",
		RequiredRes:     []ResourceKey{ResNodes},
	}
)

type nodeAnalyzer struct{}

func (a *nodeAnalyzer) ID() string { return "node" }
func (a *nodeAnalyzer) Description() string {
	return "Checks node readiness, pressure conditions, and scheduling availability"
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
	}
}

func (a *nodeAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	nodes := ac.Index.Snap.Nodes
	st := newStatTracker()
	var out []Finding

	enNotReady := ac.IsRuleEnabled(ruleNodeNotReady.ID)
	enPressure := ac.IsRuleEnabled(ruleNodePressure.ID)
	enCordoned := ac.IsRuleEnabled(ruleNodeCordoned.ID)

	if enNotReady {
		st.eval(ac, ruleNodeNotReady, k8s.KindNodes, len(nodes))
	}
	if enPressure {
		st.eval(ac, ruleNodePressure, k8s.KindNodes, len(nodes))
	}
	if enCordoned {
		st.eval(ac, ruleNodeCordoned, k8s.KindNodes, len(nodes))
	}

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
