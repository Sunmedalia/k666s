package diag

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

func analyzeWorkloads(snap *k8s.ClusterSnapshot) []Finding {
	var out []Finding
	for _, d := range snap.Deployments {
		desired := int32(1)
		if d.Spec.Replicas != nil {
			desired = *d.Spec.Replicas
		}
		if desired > 0 && d.Status.ReadyReplicas < desired {
			sev := SeverityWarning
			if d.Status.ReadyReplicas == 0 {
				sev = SeverityCritical
			}
			out = append(out, Finding{
				Severity:   sev,
				Category:   "工作负载副本不足",
				Kind:       k8s.KindDeployments,
				Namespace:  d.Namespace,
				Name:       d.Name,
				Title:      fmt.Sprintf("Deployment Ready %d/%d", d.Status.ReadyReplicas, desired),
				RootCause:  fmt.Sprintf("期望 %d 个副本，当前仅 %d 个就绪（Updated %d / Available %d）", desired, d.Status.ReadyReplicas, d.Status.UpdatedReplicas, d.Status.AvailableReplicas),
				Suggestion: "按 Enter 进入详情查看 Relations 关联的异常 Pod，或按 l 直接聚合查看该 Deployment 日志",
			})
		}
	}
	for _, s := range snap.StatefulSets {
		desired := int32(1)
		if s.Spec.Replicas != nil {
			desired = *s.Spec.Replicas
		}
		if desired > 0 && s.Status.ReadyReplicas < desired {
			sev := SeverityWarning
			if s.Status.ReadyReplicas == 0 {
				sev = SeverityCritical
			}
			out = append(out, Finding{
				Severity:   sev,
				Category:   "工作负载副本不足",
				Kind:       k8s.KindStatefulSets,
				Namespace:  s.Namespace,
				Name:       s.Name,
				Title:      fmt.Sprintf("StatefulSet Ready %d/%d", s.Status.ReadyReplicas, desired),
				RootCause:  fmt.Sprintf("期望 %d 个副本，当前仅 %d 个就绪", desired, s.Status.ReadyReplicas),
				Suggestion: "检查关联 Pod 状态及 PVC 是否成功 Bound",
			})
		}
	}
	for _, ds := range snap.DaemonSets {
		if ds.Status.DesiredNumberScheduled > 0 && ds.Status.NumberReady < ds.Status.DesiredNumberScheduled {
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "工作负载副本不足",
				Kind:       k8s.KindDaemonSets,
				Namespace:  ds.Namespace,
				Name:       ds.Name,
				Title:      fmt.Sprintf("DaemonSet Ready %d/%d", ds.Status.NumberReady, ds.Status.DesiredNumberScheduled),
				RootCause:  fmt.Sprintf("期望在 %d 个节点运行，当前仅 %d 个节点就绪", ds.Status.DesiredNumberScheduled, ds.Status.NumberReady),
				Suggestion: "检查未就绪节点上的 DaemonSet Pod 日志与事件",
			})
		}
	}
	return out
}

func analyzeServices(svcs []corev1.Service, eps []corev1.Endpoints) []Finding {
	epMap := make(map[string]corev1.Endpoints, len(eps))
	for _, ep := range eps {
		epMap[ep.Namespace+"/"+ep.Name] = ep
	}

	var out []Finding
	for _, svc := range svcs {
		if svc.Spec.Type == corev1.ServiceTypeExternalName || len(svc.Spec.Selector) == 0 {
			continue
		}
		ep, ok := epMap[svc.Namespace+"/"+svc.Name]
		ready, notReady := 0, 0
		if ok {
			for _, sub := range ep.Subsets {
				ready += len(sub.Addresses)
				notReady += len(sub.NotReadyAddresses)
			}
		}
		if ready == 0 {
			cause := "未匹配到任何 Ready 状态的后端 Pod（Selector 标签不匹配或后端 Pod 不存在）"
			if notReady > 0 {
				cause = fmt.Sprintf("匹配到 %d 个后端 Pod，但全部处于 NotReady 状态", notReady)
			}
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "服务无可用后端",
				Kind:       k8s.KindServices,
				Namespace:  svc.Namespace,
				Name:       svc.Name,
				Title:      fmt.Sprintf("Service Endpoints 为空 (NotReady: %d)", notReady),
				RootCause:  cause,
				Suggestion: "按 Enter 检查 Service Selector 标签与目标 Pod Labels 及 ReadinessProbe 状态",
			})
		}
	}
	return out
}
