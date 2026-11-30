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
					Category:   "节点异常",
					Kind:       k8s.KindNodes,
					Name:       n.Name,
					Title:      "Node NotReady",
					RootCause:  fmt.Sprintf("节点 %s (%s) 未就绪: %s", n.Name, k8s.NodeInternalIP(&n), cond.Message),
					Suggestion: "检查该节点 kubelet、containerd、CNI 网络插件状态及与 API Server 连通性",
				})
			}
			if cond.Type != corev1.NodeReady && cond.Status == corev1.ConditionTrue {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "节点资源压力",
					Kind:       k8s.KindNodes,
					Name:       n.Name,
					Title:      string(cond.Type),
					RootCause:  fmt.Sprintf("节点 %s 触发 %s: %s", n.Name, cond.Type, cond.Message),
					Suggestion: "清理节点磁盘/镜像缓存或扩容节点资源，避免 Pod 被持续驱逐",
				})
			}
		}
		if n.Spec.Unschedulable {
			out = append(out, Finding{
				Severity:   SeverityInfo,
				Category:   "节点状态提示",
				Kind:       k8s.KindNodes,
				Name:       n.Name,
				Title:      "SchedulingDisabled (已封锁调度)",
				RootCause:  fmt.Sprintf("节点 %s 当前处于 Cordon 状态，不会调度新 Pod", n.Name),
				Suggestion: "维护完成后可在 Nodes 列表选中该节点按 o 恢复调度 (Uncordon)",
			})
		}
	}
	return out
}
