package diag

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

var (
	ruleWorkloadDegraded = RuleMeta{
		ID:              "K6D-AVAIL-009",
		Name:            "Workload Replicas Degraded",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   8,
		MinProfile:      ProfileTriage,
		Description:     "Detects Deployments, StatefulSets, or DaemonSets with fewer ready replicas than desired.",
		Remediation:     "Inspect ReplicaSets, Pods, events, and persistent volume claims owned by the workload.",
		RequiredRes:     []ResourceKey{ResDeployments, ResStatefulSets, ResDaemonSets},
	}
	ruleServiceNoEndpoints = RuleMeta{
		ID:              "K6D-NET-001",
		Name:            "Service Has No Ready Endpoints",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   7,
		MinProfile:      ProfileTriage,
		Description:     "Detects Services with a Pod selector but zero ready backend endpoints.",
		Remediation:     "Verify Service selector labels match target Pods, container ports match targetPort, and readinessProbes pass.",
		RequiredRes:     []ResourceKey{ResServices, ResEndpoints},
	}
)

type workloadAnalyzer struct{}

func (a *workloadAnalyzer) ID() string { return "workload" }
func (a *workloadAnalyzer) Description() string {
	return "Checks Deployment, StatefulSet, and DaemonSet replica readiness"
}
func (a *workloadAnalyzer) RequiredResources() []ResourceKey {
	return nil // Checks each available workload slice individually
}
func (a *workloadAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResDeployments, ResStatefulSets, ResDaemonSets, ResReplicaSets, ResPods, ResJobs, ResCronJobs}
}
func (a *workloadAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{ruleWorkloadDegraded}
}

func (a *workloadAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	snap := ac.Index.Snap
	st := newStatTracker()
	var out []Finding

	if !ac.IsRuleEnabled(ruleWorkloadDegraded.ID) {
		return AnalyzerResult{}, nil
	}

	if ac.HasResource(ResDeployments) {
		st.eval(ac, ruleWorkloadDegraded, k8s.KindDeployments, len(snap.Deployments))
		for i := range snap.Deployments {
			d := &snap.Deployments[i]
			desired := int32(1)
			if d.Spec.Replicas != nil {
				desired = *d.Spec.Replicas
			}
			if desired > 0 && d.Status.ReadyReplicas < desired {
				sev := SeverityWarning
				if d.Status.ReadyReplicas == 0 {
					sev = SeverityCritical
				}
				f := ac.NewFinding(ruleWorkloadDegraded, sev, "Workload Degraded", k8s.KindDeployments, d.Namespace, d.Name)
				f.Title = fmt.Sprintf("Deployment Ready %d/%d", d.Status.ReadyReplicas, desired)
				f.RootCause = fmt.Sprintf("Desired %d replicas, only %d ready (Updated %d / Available %d)", desired, d.Status.ReadyReplicas, d.Status.UpdatedReplicas, d.Status.AvailableReplicas)
				f.Suggestion = "Inspect related Pods, ReplicaSets, events, and aggregated container logs"
				f.TUIHint = "Enter: Relations & Events | l: Aggregated Logs | J: Jump to Pod"
				f.Labels = d.Labels
				f.Annotations = d.Annotations
				out = append(out, f)
			}
		}
	}

	if ac.HasResource(ResStatefulSets) {
		st.eval(ac, ruleWorkloadDegraded, k8s.KindStatefulSets, len(snap.StatefulSets))
		for i := range snap.StatefulSets {
			s := &snap.StatefulSets[i]
			desired := int32(1)
			if s.Spec.Replicas != nil {
				desired = *s.Spec.Replicas
			}
			if desired > 0 && s.Status.ReadyReplicas < desired {
				sev := SeverityWarning
				if s.Status.ReadyReplicas == 0 {
					sev = SeverityCritical
				}
				f := ac.NewFinding(ruleWorkloadDegraded, sev, "Workload Degraded", k8s.KindStatefulSets, s.Namespace, s.Name)
				f.Title = fmt.Sprintf("StatefulSet Ready %d/%d", s.Status.ReadyReplicas, desired)
				f.RootCause = fmt.Sprintf("Desired %d replicas, only %d ready", desired, s.Status.ReadyReplicas)
				f.Suggestion = "Inspect related Pods and verify PersistentVolumeClaims are Bound"
				f.TUIHint = "Enter: Relations & Events | l: Logs"
				f.Labels = s.Labels
				f.Annotations = s.Annotations
				out = append(out, f)
			}
		}
	}

	if ac.HasResource(ResDaemonSets) {
		st.eval(ac, ruleWorkloadDegraded, k8s.KindDaemonSets, len(snap.DaemonSets))
		for i := range snap.DaemonSets {
			ds := &snap.DaemonSets[i]
			if ds.Status.DesiredNumberScheduled > 0 && ds.Status.NumberReady < ds.Status.DesiredNumberScheduled {
				sev := SeverityWarning
				if ds.Status.NumberReady == 0 {
					sev = SeverityCritical
				}
				f := ac.NewFinding(ruleWorkloadDegraded, sev, "Workload Degraded", k8s.KindDaemonSets, ds.Namespace, ds.Name)
				f.Title = fmt.Sprintf("DaemonSet Ready %d/%d", ds.Status.NumberReady, ds.Status.DesiredNumberScheduled)
				f.RootCause = fmt.Sprintf("Desired on %d nodes, only %d ready", ds.Status.DesiredNumberScheduled, ds.Status.NumberReady)
				f.Suggestion = "Inspect unready DaemonSet pod logs, node taints, and events"
				f.TUIHint = "Enter: Relations & Events | l: Logs"
				f.Labels = ds.Labels
				f.Annotations = ds.Annotations
				out = append(out, f)
			}
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

type networkAnalyzer struct{}

func (a *networkAnalyzer) ID() string { return "network" }
func (a *networkAnalyzer) Description() string {
	return "Checks Service endpoints, port mappings, Ingress routing/TLS, and NetworkPolicies"
}
func (a *networkAnalyzer) RequiredResources() []ResourceKey { return []ResourceKey{ResServices} }
func (a *networkAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResEndpoints, ResEndpointSlices, ResPods, ResIngresses, ResNetworkPolicies, ResSecrets}
}
func (a *networkAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{ruleServiceNoEndpoints}
}

func (a *networkAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	svcs := ac.Index.Snap.Services
	st := newStatTracker()
	var out []Finding

	if !ac.IsRuleEnabled(ruleServiceNoEndpoints.ID) {
		return AnalyzerResult{}, nil
	}

	evaluated := 0
	for i := range svcs {
		svc := &svcs[i]
		if svc.Spec.Type == corev1.ServiceTypeExternalName || len(svc.Spec.Selector) == 0 {
			continue
		}
		evaluated++
		ep := ac.Index.EndpointsByKey[svc.Namespace+"/"+svc.Name]
		ready, notReady := 0, 0
		if ep != nil {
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
			f := ac.NewFinding(ruleServiceNoEndpoints, SeverityWarning, "Service NoEndpoints", k8s.KindServices, svc.Namespace, svc.Name)
			f.Title = fmt.Sprintf("Empty Endpoints (NotReady: %d)", notReady)
			f.RootCause = cause
			f.Suggestion = "Verify Service selector labels against Pod labels and check backend readinessProbe status"
			f.TUIHint = "Enter: Service Details & Selector | Space: Related Pods"
			f.Labels = svc.Labels
			f.Annotations = svc.Annotations
			out = append(out, f)
		}
	}
	st.eval(ac, ruleServiceNoEndpoints, k8s.KindServices, evaluated)

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}
