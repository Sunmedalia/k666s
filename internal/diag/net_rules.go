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
				Category:   "Workload Degraded",
				Kind:       k8s.KindDeployments,
				Namespace:  d.Namespace,
				Name:       d.Name,
				Title:      fmt.Sprintf("Deployment Ready %d/%d", d.Status.ReadyReplicas, desired),
				RootCause:  fmt.Sprintf("Desired %d replicas, only %d ready (Updated %d / Available %d)", desired, d.Status.ReadyReplicas, d.Status.UpdatedReplicas, d.Status.AvailableReplicas),
				Suggestion: "Press Enter to inspect related Pods in Relations tab, or press 'l' for aggregated logs",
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
				Category:   "Workload Degraded",
				Kind:       k8s.KindStatefulSets,
				Namespace:  s.Namespace,
				Name:       s.Name,
				Title:      fmt.Sprintf("StatefulSet Ready %d/%d", s.Status.ReadyReplicas, desired),
				RootCause:  fmt.Sprintf("Desired %d replicas, only %d ready", desired, s.Status.ReadyReplicas),
				Suggestion: "Inspect related Pods and verify PersistentVolumeClaims are Bound",
			})
		}
	}
	for _, ds := range snap.DaemonSets {
		if ds.Status.DesiredNumberScheduled > 0 && ds.Status.NumberReady < ds.Status.DesiredNumberScheduled {
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "Workload Degraded",
				Kind:       k8s.KindDaemonSets,
				Namespace:  ds.Namespace,
				Name:       ds.Name,
				Title:      fmt.Sprintf("DaemonSet Ready %d/%d", ds.Status.NumberReady, ds.Status.DesiredNumberScheduled),
				RootCause:  fmt.Sprintf("Desired on %d nodes, only %d ready", ds.Status.DesiredNumberScheduled, ds.Status.NumberReady),
				Suggestion: "Inspect unready DaemonSet pod logs and events",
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
			cause := "No ready backend Pods matched (selector mismatch or no running Pods)"
			if notReady > 0 {
				cause = fmt.Sprintf("Matched %d backend Pods, but all are NotReady", notReady)
			}
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "Service NoEndpoints",
				Kind:       k8s.KindServices,
				Namespace:  svc.Namespace,
				Name:       svc.Name,
				Title:      fmt.Sprintf("Empty Endpoints (NotReady: %d)", notReady),
				RootCause:  cause,
				Suggestion: "Press Enter to verify Service selector labels against Pod labels and readinessProbe",
			})
		}
	}
	return out
}
