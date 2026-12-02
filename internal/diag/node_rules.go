package diag

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

func analyzeNodes(nodes []corev1.Node) []Finding {
	var out []Finding
	for _, n := range nodes {
		for _, cond := range n.Status.Conditions {
			if cond.Type == corev1.NodeReady && cond.Status != corev1.ConditionTrue {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "Node NotReady",
					Kind:       k8s.KindNodes,
					Name:       n.Name,
					Title:      "Node NotReady",
					RootCause:  fmt.Sprintf("Node %s (%s) is not ready: %s", n.Name, k8s.NodeInternalIP(&n), cond.Message),
					Suggestion: "Check kubelet, containerd, CNI plugin status, and API server connectivity on this node",
				})
			}
			if isNegativeNodeCondition(cond.Type) && cond.Status == corev1.ConditionTrue {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "Node Pressure",
					Kind:       k8s.KindNodes,
					Name:       n.Name,
					Title:      string(cond.Type),
					RootCause:  fmt.Sprintf("Node %s reported %s: %s", n.Name, cond.Type, cond.Message),
					Suggestion: "Free disk/memory or prune unused images to prevent pod evictions",
				})
			}
		}
		if n.Spec.Unschedulable {
			out = append(out, Finding{
				Severity:   SeverityInfo,
				Category:   "Node Cordoned",
				Kind:       k8s.KindNodes,
				Name:       n.Name,
				Title:      "SchedulingDisabled",
				RootCause:  fmt.Sprintf("Node %s is cordoned and will not accept new pods", n.Name),
				Suggestion: "Press 'o' on this node in Nodes view to uncordon when maintenance is done",
			})
		}
	}
	return out
}

func isNegativeNodeCondition(t corev1.NodeConditionType) bool {
	switch t {
	case corev1.NodeMemoryPressure, corev1.NodeDiskPressure, corev1.NodePIDPressure, corev1.NodeNetworkUnavailable:
		return true
	default:
		return false
	}
}
