package diag

import (
	"context"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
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
		Description:     "Detects Deployments, StatefulSets, or DaemonSets with fewer ready replicas than desired, correlating unhealthy Pods, ReplicaSets, and PVCs.",
		Remediation:     "Inspect related ReplicaSets, Pods, events, and persistent volume claims owned by the workload.",
		RequiredRes:     nil,
	}
	ruleJobOrCronJobFailed = RuleMeta{
		ID:              "K6D-AVAIL-010",
		Name:            "Job Failed or CronJob Missed Schedule",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileTriage,
		Description:     "Detects failed Jobs (BackoffLimitExceeded/DeadlineExceeded) and CronJobs with MissedSchedule events or failing runs.",
		Remediation:     "Inspect failed Job Pod logs and events, check activeDeadlineSeconds/backoffLimit, and review CronJob concurrencyPolicy.",
		RequiredRes:     nil,
	}
	ruleSingleReplicaWorkload = RuleMeta{
		ID:              "K6D-REL-004",
		Name:            "Single-Replica Workload (SPOF)",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects non-system Deployments or StatefulSets running with replicas == 1, creating single-node outage risk during maintenance.",
		Remediation:     "Scale production workloads to >= 2 replicas for high availability across node restarts.",
		RequiredRes:     nil,
	}
	ruleMissingAntiAffinity = RuleMeta{
		ID:              "K6D-REL-007",
		Name:            "Multi-Replica Workload Missing Spread/Anti-Affinity",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileStrict,
		Description:     "Detects multi-replica Deployments or StatefulSets without podAntiAffinity or topologySpreadConstraints.",
		Remediation:     "Add topologySpreadConstraints or podAntiAffinity to distribute replicas across nodes and availability zones.",
		RequiredRes:     nil,
	}
	ruleDeploymentStrategyRisk = RuleMeta{
		ID:              "K6D-REL-008",
		Name:            "Risky Deployment Rollout Strategy",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   3,
		MinProfile:      ProfileAudit,
		Description:     "Detects Deployments using Recreate strategy (downtime on rollout) or RollingUpdate with maxUnavailable=0 and maxSurge=0.",
		Remediation:     "Use RollingUpdate with non-zero maxSurge or maxUnavailable unless exclusive single-instance rollout is strictly required.",
		RequiredRes:     []ResourceKey{ResDeployments},
	}
	ruleServiceNoEndpoints = RuleMeta{
		ID:              "K6D-NET-001",
		Name:            "Service Has No Ready Endpoints",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   7,
		MinProfile:      ProfileTriage,
		Description:     "Detects Services with a selector but zero ready endpoints (via EndpointSlice or Endpoints), pinpointing selector mismatches vs NotReady Pods.",
		Remediation:     "Verify Service selector labels match target Pods, container ports match targetPort, and readinessProbes pass.",
		RequiredRes:     []ResourceKey{ResServices},
	}
	ruleServicePortMismatch = RuleMeta{
		ID:              "K6D-NET-002",
		Name:            "Service TargetPort Mismatch",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   6,
		MinProfile:      ProfileAudit,
		Description:     "Detects Service targetPort or protocol that does not match any containerPort on matched backend Pods.",
		Remediation:     "Align Service spec.ports[].targetPort and protocol with the backend Pod container ports.",
		RequiredRes:     []ResourceKey{ResServices, ResPods},
	}
	ruleIngressBrokenChain = RuleMeta{
		ID:              "K6D-NET-003",
		Name:            "Ingress Broken Backend or Class",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   8,
		MinProfile:      ProfileTriage,
		Description:     "Validates Ingress end-to-end routing: IngressClass, backend Service existence, port mapping, and ready Endpoints.",
		Remediation:     "Fix Ingress backend Service name/port, verify ingressClassName, and restore backend Pod readiness.",
		RequiredRes:     []ResourceKey{ResIngresses, ResServices},
	}
	ruleIngressTLS = RuleMeta{
		ID:              "K6D-NET-004",
		Name:            "Ingress TLS Secret Missing or Expiring",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   7,
		MinProfile:      ProfileTriage,
		Description:     "Checks Ingress TLS Secrets for existence and parses X.509 certificates for expired or soon-expiring certificates.",
		Remediation:     "Create or renew the TLS Secret (e.g. via cert-manager) before certificate expiration causes client outages.",
		RequiredRes:     []ResourceKey{ResIngresses, ResSecrets},
	}
	ruleNetPolOrphaned = RuleMeta{
		ID:              "K6D-NET-005",
		Name:            "Orphaned NetworkPolicy",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects NetworkPolicies whose podSelector matches zero Pods in their namespace.",
		Remediation:     "Update spec.podSelector labels to match intended Pods or clean up obsolete NetworkPolicies.",
		RequiredRes:     []ResourceKey{ResNetworkPolicies, ResPods},
	}
	ruleNetPolBlocksDNS = RuleMeta{
		ID:              "K6D-NET-006",
		Name:            "Egress NetworkPolicy Blocks DNS (Port 53)",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   6,
		MinProfile:      ProfileTriage,
		Description:     "Detects Egress NetworkPolicies restricting outbound traffic without allowing UDP/TCP port 53 to CoreDNS.",
		Remediation:     "Add an Egress rule allowing UDP/TCP port 53 to kube-system/CoreDNS pods so in-cluster DNS resolution works.",
		RequiredRes:     []ResourceKey{ResNetworkPolicies},
	}
	ruleServiceLBPending = RuleMeta{
		ID:              "K6D-NET-007",
		Name:            "LoadBalancer Service Pending External IP",
		Pillar:          PillarNetwork,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects LoadBalancer Services without an assigned external IP or hostname.",
		Remediation:     "Check cloud-controller-manager / MetalLB controller logs, Service annotations, and quota limits.",
		RequiredRes:     []ResourceKey{ResServices},
	}
)

type workloadAnalyzer struct{}

func (a *workloadAnalyzer) ID() string { return "workload" }
func (a *workloadAnalyzer) Description() string {
	return "Checks Deployment, StatefulSet, DaemonSet replica readiness and Job/CronJob health"
}
func (a *workloadAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *workloadAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResDeployments, ResStatefulSets, ResDaemonSets, ResReplicaSets, ResPods, ResPVCs, ResJobs, ResCronJobs, ResEvents}
}
func (a *workloadAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleWorkloadDegraded,
		ruleJobOrCronJobFailed,
		ruleSingleReplicaWorkload,
		ruleMissingAntiAffinity,
		ruleDeploymentStrategyRisk,
	}
}

func (a *workloadAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	snap := ac.Index.Snap
	ds := ac.Index.Diag
	st := newStatTracker()
	var out []Finding

	enDegraded := ac.IsRuleEnabled(ruleWorkloadDegraded.ID)
	enJob := ac.IsRuleEnabled(ruleJobOrCronJobFailed.ID)
	enSingle := ac.IsRuleEnabled(ruleSingleReplicaWorkload.ID)
	enSpread := ac.IsRuleEnabled(ruleMissingAntiAffinity.ID)
	enStrategy := ac.IsRuleEnabled(ruleDeploymentStrategyRisk.ID)

	if enDegraded && snap != nil {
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
					cause := fmt.Sprintf("Desired %d replicas, only %d ready (Updated %d / Available %d)", desired, d.Status.ReadyReplicas, d.Status.UpdatedReplicas, d.Status.AvailableReplicas)
					for _, cond := range d.Status.Conditions {
						if cond.Type == appsv1.DeploymentProgressing && cond.Reason == "ProgressDeadlineExceeded" {
							cause += "; ProgressDeadlineExceeded: " + cond.Message
							f.Evidence = append(f.Evidence, "Condition Progressing=False (ProgressDeadlineExceeded)")
						}
					}
					f.RootCause = cause
					f.Suggestion = "Inspect related Pods, ReplicaSets, events, and aggregated container logs"
					f.TUIHint = "Enter: Relations & Events | l: Aggregated Logs | J: Jump to Pod"
					f.Labels = d.Labels
					f.Annotations = d.Annotations
					attachUnhealthyPods(&f, ac.Index.PodsForDeployment(d))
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
					f.TUIHint = "Enter: Relations & Events | l: Logs | J: Jump to Pod/PVC"
					f.Labels = s.Labels
					f.Annotations = s.Annotations
					pods := ac.Index.PodsForStatefulSet(s)
					attachUnhealthyPods(&f, pods)
					// Also correlate any Pending/Lost PVCs mounted by these pods
					for _, p := range pods {
						for _, vol := range p.Spec.Volumes {
							if vol.PersistentVolumeClaim == nil {
								continue
							}
							if pvc := ac.Index.PVCsByKey[p.Namespace+"/"+vol.PersistentVolumeClaim.ClaimName]; pvc != nil && pvc.Status.Phase != corev1.ClaimBound {
								f.Evidence = append(f.Evidence, fmt.Sprintf("Unbound PVC %s (%s)", pvc.Name, pvc.Status.Phase))
								f.Related = append(f.Related, k8s.ResourceRef{
									Relation:  "Unbound PVC",
									Kind:      k8s.KindPVCs,
									Namespace: pvc.Namespace,
									Name:      pvc.Name,
									Status:    string(pvc.Status.Phase),
									Health:    k8s.HealthError,
								})
							}
						}
					}
					out = append(out, f)
				}
			}
		}

		if ac.HasResource(ResDaemonSets) {
			st.eval(ac, ruleWorkloadDegraded, k8s.KindDaemonSets, len(snap.DaemonSets))
			for i := range snap.DaemonSets {
				dsObj := &snap.DaemonSets[i]
				if dsObj.Status.DesiredNumberScheduled > 0 && dsObj.Status.NumberReady < dsObj.Status.DesiredNumberScheduled {
					sev := SeverityWarning
					if dsObj.Status.NumberReady == 0 {
						sev = SeverityCritical
					}
					f := ac.NewFinding(ruleWorkloadDegraded, sev, "Workload Degraded", k8s.KindDaemonSets, dsObj.Namespace, dsObj.Name)
					f.Title = fmt.Sprintf("DaemonSet Ready %d/%d", dsObj.Status.NumberReady, dsObj.Status.DesiredNumberScheduled)
					f.RootCause = fmt.Sprintf("Desired on %d nodes, only %d ready", dsObj.Status.DesiredNumberScheduled, dsObj.Status.NumberReady)
					f.Suggestion = "Inspect unready DaemonSet pod logs, node taints, and events"
					f.TUIHint = "Enter: Relations & Events | l: Logs"
					f.Labels = dsObj.Labels
					f.Annotations = dsObj.Annotations
					attachUnhealthyPods(&f, ac.Index.PodsForDaemonSet(dsObj))
					out = append(out, f)
				}
			}
		}
	}

	// K6D-REL-004, K6D-REL-007, K6D-REL-008: Reliability baselines on Deployments & StatefulSets
	if (enSingle || enSpread || enStrategy) && snap != nil {
		if ac.HasResource(ResDeployments) {
			singleEval, spreadEval, stratEval := 0, 0, 0
			for i := range snap.Deployments {
				d := &snap.Deployments[i]
				if k8s.IsSystemNamespace(d.Namespace) {
					continue
				}
				desired := int32(1)
				if d.Spec.Replicas != nil {
					desired = *d.Spec.Replicas
				}
				if enSingle && desired > 0 {
					singleEval++
					if desired == 1 {
						f := ac.NewFinding(ruleSingleReplicaWorkload, SeverityWarning, "Single Replica", k8s.KindDeployments, d.Namespace, d.Name)
						f.Title = "Single-Replica Deployment (replicas=1)"
						f.RootCause = fmt.Sprintf("Deployment %s/%s runs only 1 replica; node drain or crash causes service downtime", d.Namespace, d.Name)
						f.Suggestion = "Scale replicas to >= 2 for high availability unless the workload is strictly non-HA"
						f.TUIHint = "s in Deployments view: Scale | Enter: Details"
						f.Labels = d.Labels
						f.Annotations = mergeStringMaps(d.Annotations, d.Spec.Template.Annotations)
						out = append(out, f)
					}
				}
				if enSpread && desired >= 2 {
					spreadEval++
					if !hasSpreadOrAntiAffinity(&d.Spec.Template.Spec) {
						f := ac.NewFinding(ruleMissingAntiAffinity, SeverityInfo, "No PodSpread", k8s.KindDeployments, d.Namespace, d.Name)
						f.Title = fmt.Sprintf("No Anti-Affinity/Spread (%d replicas)", desired)
						f.RootCause = fmt.Sprintf("Deployment %s/%s has %d replicas without podAntiAffinity or topologySpreadConstraints", d.Namespace, d.Name, desired)
						f.Suggestion = "Add topologySpreadConstraints or preferredDuringSchedulingIgnoredDuringExecution podAntiAffinity"
						f.TUIHint = "y: Inspect Deployment YAML"
						f.Labels = d.Labels
						f.Annotations = mergeStringMaps(d.Annotations, d.Spec.Template.Annotations)
						out = append(out, f)
					}
				}
				if enStrategy {
					stratEval++
					if d.Spec.Strategy.Type == appsv1.RecreateDeploymentStrategyType {
						f := ac.NewFinding(ruleDeploymentStrategyRisk, SeverityWarning, "Rollout Strategy", k8s.KindDeployments, d.Namespace, d.Name)
						f.Title = "Deployment Uses Recreate Strategy"
						f.RootCause = fmt.Sprintf("Deployment %s/%s uses strategy.type=Recreate, terminating all pods before starting new ones during updates", d.Namespace, d.Name)
						f.Suggestion = "Use RollingUpdate strategy for zero-downtime deployments when workload supports concurrent versions"
						f.TUIHint = "y: Inspect Strategy YAML"
						f.Labels = d.Labels
						f.Annotations = mergeStringMaps(d.Annotations, d.Spec.Template.Annotations)
						out = append(out, f)
					} else if ru := d.Spec.Strategy.RollingUpdate; ru != nil && isZeroIntOrStr(ru.MaxUnavailable) && isZeroIntOrStr(ru.MaxSurge) {
						f := ac.NewFinding(ruleDeploymentStrategyRisk, SeverityWarning, "Rollout Strategy", k8s.KindDeployments, d.Namespace, d.Name)
						f.Title = "RollingUpdate maxUnavailable=0 && maxSurge=0"
						f.RootCause = fmt.Sprintf("Deployment %s/%s RollingUpdate has both maxUnavailable=0 and maxSurge=0, which blocks rollouts", d.Namespace, d.Name)
						f.Suggestion = "Set maxSurge >= 1 (e.g. 25%) or maxUnavailable >= 1 so rolling updates can progress"
						f.TUIHint = "y: Edit Strategy YAML"
						f.Labels = d.Labels
						f.Annotations = mergeStringMaps(d.Annotations, d.Spec.Template.Annotations)
						out = append(out, f)
					}
				}
			}
			st.eval(ac, ruleSingleReplicaWorkload, k8s.KindDeployments, singleEval)
			st.eval(ac, ruleMissingAntiAffinity, k8s.KindDeployments, spreadEval)
			st.eval(ac, ruleDeploymentStrategyRisk, k8s.KindDeployments, stratEval)
		}

		if ac.HasResource(ResStatefulSets) {
			singleEval, spreadEval := 0, 0
			for i := range snap.StatefulSets {
				s := &snap.StatefulSets[i]
				if k8s.IsSystemNamespace(s.Namespace) {
					continue
				}
				desired := int32(1)
				if s.Spec.Replicas != nil {
					desired = *s.Spec.Replicas
				}
				if enSingle && desired > 0 {
					singleEval++
					if desired == 1 {
						f := ac.NewFinding(ruleSingleReplicaWorkload, SeverityWarning, "Single Replica", k8s.KindStatefulSets, s.Namespace, s.Name)
						f.Title = "Single-Replica StatefulSet (replicas=1)"
						f.RootCause = fmt.Sprintf("StatefulSet %s/%s runs only 1 replica; node maintenance or failure interrupts service", s.Namespace, s.Name)
						f.Suggestion = "Scale StatefulSet to >= 2 replicas if the stateful service supports clustered replication"
						f.TUIHint = "Enter: StatefulSet Details"
						f.Labels = s.Labels
						f.Annotations = mergeStringMaps(s.Annotations, s.Spec.Template.Annotations)
						out = append(out, f)
					}
				}
				if enSpread && desired >= 2 {
					spreadEval++
					if !hasSpreadOrAntiAffinity(&s.Spec.Template.Spec) {
						f := ac.NewFinding(ruleMissingAntiAffinity, SeverityInfo, "No PodSpread", k8s.KindStatefulSets, s.Namespace, s.Name)
						f.Title = fmt.Sprintf("No Anti-Affinity/Spread (%d replicas)", desired)
						f.RootCause = fmt.Sprintf("StatefulSet %s/%s has %d replicas without podAntiAffinity or topologySpreadConstraints", s.Namespace, s.Name, desired)
						f.Suggestion = "Configure podAntiAffinity or topologySpreadConstraints to avoid colocating stateful replicas on one node"
						f.TUIHint = "y: Inspect StatefulSet YAML"
						f.Labels = s.Labels
						f.Annotations = mergeStringMaps(s.Annotations, s.Spec.Template.Annotations)
						out = append(out, f)
					}
				}
			}
			st.eval(ac, ruleSingleReplicaWorkload, k8s.KindStatefulSets, singleEval)
			st.eval(ac, ruleMissingAntiAffinity, k8s.KindStatefulSets, spreadEval)
		}
	}

	// K6D-AVAIL-010: Jobs & CronJobs
	if enJob && ds != nil {
		if ac.HasResource(ResJobs) {
			st.eval(ac, ruleJobOrCronJobFailed, k8s.KindJobs, len(ds.Jobs))
			for i := range ds.Jobs {
				j := &ds.Jobs[i]
				failedCond := ""
				failedMsg := ""
				for _, cond := range j.Status.Conditions {
					if cond.Type == batchv1.JobFailed && cond.Status == corev1.ConditionTrue {
						failedCond = cond.Reason
						failedMsg = cond.Message
						break
					}
				}
				if failedCond == "" && !(j.Status.Failed > 0 && j.Status.Succeeded == 0 && j.Status.Active == 0) {
					continue
				}
				if failedCond == "" {
					failedCond = "Failed"
				}
				f := ac.NewFinding(ruleJobOrCronJobFailed, SeverityWarning, "Job Failed", k8s.KindJobs, j.Namespace, j.Name)
				f.Title = fmt.Sprintf("Job Failed (%s, attempts=%d)", failedCond, j.Status.Failed)
				cause := fmt.Sprintf("Job %s/%s failed (%s, failed=%d)", j.Namespace, j.Name, failedCond, j.Status.Failed)
				if failedMsg != "" {
					cause += ": " + failedMsg
				}
				f.RootCause = cause
				f.Suggestion = "Inspect failed Job Pod logs/events and review backoffLimit or activeDeadlineSeconds"
				f.TUIHint = "Enter: Job Details | J: Jump to Failed Pod"
				f.Labels = j.Labels
				f.Annotations = j.Annotations
				if j.UID != "" {
					attachUnhealthyPods(&f, ac.Index.PodsByOwnerUID[string(j.UID)])
				}
				out = append(out, f)
			}
		}

		if ac.HasResource(ResCronJobs) {
			st.eval(ac, ruleJobOrCronJobFailed, k8s.KindCronJobs, len(ds.CronJobs))
			for i := range ds.CronJobs {
				cj := &ds.CronJobs[i]
				if cj.Spec.Suspend != nil && *cj.Spec.Suspend {
					continue
				}
				if evMsg := ac.Index.LatestWarningEvent("CronJob", cj.Namespace, cj.Name, "MissedSchedule"); evMsg != "" {
					f := ac.NewFinding(ruleJobOrCronJobFailed, SeverityWarning, "CronJob MissedSchedule", k8s.KindCronJobs, cj.Namespace, cj.Name)
					f.Title = fmt.Sprintf("MissedSchedule (%s)", cj.Spec.Schedule)
					f.RootCause = fmt.Sprintf("CronJob %s/%s missed scheduled runs: %s", cj.Namespace, cj.Name, evMsg)
					f.Suggestion = "Check startingDeadlineSeconds, concurrencyPolicy, and whether previous Jobs are stuck active"
					f.TUIHint = "Enter: CronJob Details & Events"
					f.Labels = cj.Labels
					f.Annotations = cj.Annotations
					f.Evidence = append(f.Evidence, evMsg)
					out = append(out, f)
					continue
				}
				// Check if CronJob's owned jobs are failing with no recent success
				if cj.UID != "" {
					jobs := ac.Index.JobsByOwnerUID[string(cj.UID)]
					failedJobs := 0
					var latestFailed *batchv1.Job
					for _, j := range jobs {
						isFailed := false
						for _, cond := range j.Status.Conditions {
							if cond.Type == batchv1.JobFailed && cond.Status == corev1.ConditionTrue {
								isFailed = true
								break
							}
						}
						if isFailed {
							failedJobs++
							if latestFailed == nil || j.CreationTimestamp.After(latestFailed.CreationTimestamp.Time) {
								latestFailed = j
							}
						}
					}
					if failedJobs > 0 && latestFailed != nil && (cj.Status.LastSuccessfulTime == nil || latestFailed.CreationTimestamp.After(cj.Status.LastSuccessfulTime.Time)) {
						f := ac.NewFinding(ruleJobOrCronJobFailed, SeverityWarning, "CronJob Failing", k8s.KindCronJobs, cj.Namespace, cj.Name)
						f.Title = fmt.Sprintf("Latest CronJob Run Failed (%d failed job(s))", failedJobs)
						f.RootCause = fmt.Sprintf("CronJob %s/%s latest Job %s failed without subsequent success", cj.Namespace, cj.Name, latestFailed.Name)
						f.Suggestion = "Inspect the failed child Job and its Pod logs to resolve recurring CronJob errors"
						f.TUIHint = "Enter: CronJob Details | J: Jump to Failed Job"
						f.Labels = cj.Labels
						f.Annotations = cj.Annotations
						f.Related = append(f.Related, k8s.ResourceRef{
							Relation:  "Failed Job",
							Kind:      k8s.KindJobs,
							Namespace: latestFailed.Namespace,
							Name:      latestFailed.Name,
							Status:    "Failed",
							Health:    k8s.HealthError,
						})
						out = append(out, f)
					}
				}
			}
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

func hasSpreadOrAntiAffinity(spec *corev1.PodSpec) bool {
	if spec == nil {
		return false
	}
	if len(spec.TopologySpreadConstraints) > 0 {
		return true
	}
	if spec.Affinity != nil && spec.Affinity.PodAntiAffinity != nil {
		pa := spec.Affinity.PodAntiAffinity
		if len(pa.RequiredDuringSchedulingIgnoredDuringExecution) > 0 || len(pa.PreferredDuringSchedulingIgnoredDuringExecution) > 0 {
			return true
		}
	}
	return false
}

func isZeroIntOrStr(v *intstr.IntOrString) bool {
	if v == nil {
		return false
	}
	if v.Type == intstr.Int {
		return v.IntVal == 0
	}
	s := strings.TrimSpace(v.StrVal)
	return s == "0" || s == "0%"
}

func attachUnhealthyPods(f *Finding, pods []*corev1.Pod) {
	added := 0
	for _, p := range pods {
		_, _, _, pst, hl := k8s.PodStatusSummary(p)
		if hl == k8s.HealthOK || hl == k8s.HealthMuted {
			continue
		}
		if added < 5 {
			f.Related = append(f.Related, k8s.ResourceRef{
				Relation:  "Unhealthy Pod",
				Kind:      k8s.KindPods,
				Namespace: p.Namespace,
				Name:      p.Name,
				Status:    pst,
				Health:    hl,
			})
			f.Evidence = append(f.Evidence, fmt.Sprintf("Pod %s: %s", p.Name, pst))
			added++
		}
	}
}

type networkAnalyzer struct{}

func (a *networkAnalyzer) ID() string { return "network" }
func (a *networkAnalyzer) Description() string {
	return "Checks Service endpoints/targetPorts, LoadBalancer status, Ingress routing & TLS certificates, and NetworkPolicies"
}
func (a *networkAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *networkAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResServices, ResEndpoints, ResEndpointSlices, ResPods, ResIngresses, ResNetworkPolicies, ResSecrets}
}
func (a *networkAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleServiceNoEndpoints,
		ruleServicePortMismatch,
		ruleIngressBrokenChain,
		ruleIngressTLS,
		ruleNetPolOrphaned,
		ruleNetPolBlocksDNS,
		ruleServiceLBPending,
	}
}

func (a *networkAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	snap := ac.Index.Snap
	ds := ac.Index.Diag
	st := newStatTracker()
	var out []Finding

	enNoEP := ac.IsRuleEnabled(ruleServiceNoEndpoints.ID) && ac.HasResource(ResServices) && (ac.HasResource(ResEndpoints) || ac.HasResource(ResEndpointSlices))
	enPort := ac.IsRuleEnabled(ruleServicePortMismatch.ID) && ac.HasResource(ResServices) && ac.HasResource(ResPods)
	enLB := ac.IsRuleEnabled(ruleServiceLBPending.ID) && ac.HasResource(ResServices)
	enIngChain := ac.IsRuleEnabled(ruleIngressBrokenChain.ID) && ac.HasResource(ResIngresses) && ac.HasResource(ResServices)
	enIngTLS := ac.IsRuleEnabled(ruleIngressTLS.ID) && ac.HasResource(ResIngresses) && ac.HasResource(ResSecrets)
	enNPOrphan := ac.IsRuleEnabled(ruleNetPolOrphaned.ID) && ac.HasResource(ResNetworkPolicies) && ac.HasResource(ResPods)
	enNPDNS := ac.IsRuleEnabled(ruleNetPolBlocksDNS.ID) && ac.HasResource(ResNetworkPolicies)

	if snap != nil && ac.HasResource(ResServices) {
		noEPEval := 0
		portEval := 0
		lbEval := 0
		for i := range snap.Services {
			svc := &snap.Services[i]

			// K6D-NET-007: LoadBalancer Service pending external IP
			if enLB && svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
				lbEval++
				grace := ac.Thresholds.PendingPodGracePeriod
				if grace <= 0 {
					grace = 2 * time.Minute
				}
				oldEnough := svc.CreationTimestamp.IsZero() || time.Since(svc.CreationTimestamp.Time) >= grace
				if len(svc.Status.LoadBalancer.Ingress) == 0 && oldEnough {
					f := ac.NewFinding(ruleServiceLBPending, SeverityWarning, "LB PendingIP", k8s.KindServices, svc.Namespace, svc.Name)
					f.Title = "LoadBalancer External IP Pending"
					cause := fmt.Sprintf("LoadBalancer Service %s/%s has no assigned external IP or hostname", svc.Namespace, svc.Name)
					if evMsg := ac.Index.LatestWarningEvent("Service", svc.Namespace, svc.Name, ""); evMsg != "" {
						cause += "; " + evMsg
						f.Evidence = append(f.Evidence, evMsg)
					}
					f.RootCause = cause
					f.Suggestion = "Check cloud-controller-manager or MetalLB controller logs, Service annotations, and IP pool quotas"
					f.TUIHint = "Enter: Service Events & YAML"
					f.Labels = svc.Labels
					f.Annotations = svc.Annotations
					out = append(out, f)
				}
			}

			if svc.Spec.Type == corev1.ServiceTypeExternalName || len(svc.Spec.Selector) == 0 {
				continue
			}

			matchedPods := ac.Index.PodsMatchingMap(svc.Namespace, svc.Spec.Selector)

			// K6D-NET-001: Empty Endpoints (prefers EndpointSlice)
			if enNoEP {
				noEPEval++
				ready, notReady, usedSlice := ac.Index.ServiceEndpointCounts(svc.Namespace, svc.Name)
				if ready == 0 {
					var cause string
					if notReady > 0 {
						cause = fmt.Sprintf("Matched %d backend Pods, but all are NotReady", notReady)
					} else if ac.HasResource(ResPods) && len(matchedPods) > 0 {
						cause = fmt.Sprintf("Selector matches %d Pod(s), but 0 endpoints are ready (check Pod readinessProbe or targetPort)", len(matchedPods))
					} else {
						cause = "No ready backend Pods matched (selector mismatch or no running Pods)"
					}
					f := ac.NewFinding(ruleServiceNoEndpoints, SeverityWarning, "Service NoEndpoints", k8s.KindServices, svc.Namespace, svc.Name)
					f.Title = fmt.Sprintf("Empty Endpoints (NotReady: %d)", notReady)
					f.RootCause = cause
					f.Suggestion = "Verify Service selector labels against Pod labels and check backend readinessProbe status"
					f.TUIHint = "Enter: Service Details & Selector | J: Jump to Pods"
					f.GroupKey = fmt.Sprintf("svc-noendpoints:%s/%s", svc.Namespace, svc.Name)
					f.Labels = svc.Labels
					f.Annotations = svc.Annotations
					if usedSlice {
						f.Evidence = append(f.Evidence, "Source: EndpointSlice (0 ready)")
					} else {
						f.Evidence = append(f.Evidence, "Source: Endpoints (0 ready)")
					}
					if len(matchedPods) > 0 {
						limit := len(matchedPods)
						if limit > 5 {
							limit = 5
						}
						for _, p := range matchedPods[:limit] {
							_, _, _, pst, hl := k8s.PodStatusSummary(p)
							f.Related = append(f.Related, k8s.ResourceRef{
								Relation:  "Matched Pod",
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
			}

			// K6D-NET-002: Service targetPort / protocol mismatch against matched Pods
			if enPort && len(matchedPods) > 0 {
				portEval++
				if mismatches := findServicePortMismatches(svc, matchedPods); len(mismatches) > 0 {
					f := ac.NewFinding(ruleServicePortMismatch, SeverityWarning, "Service PortMismatch", k8s.KindServices, svc.Namespace, svc.Name)
					f.Title = fmt.Sprintf("TargetPort Mismatch (%d port(s))", len(mismatches))
					f.RootCause = fmt.Sprintf("Service %s/%s port mapping mismatch with matched Pod(s): %s", svc.Namespace, svc.Name, strings.Join(mismatches, "; "))
					f.Suggestion = "Align Service spec.ports[].targetPort and protocol with container ports declared in the Pod spec"
					f.TUIHint = "Enter: Service Details | J: Jump to Matched Pod"
					f.Labels = svc.Labels
					f.Annotations = svc.Annotations
					f.Evidence = mismatches
					f.Related = append(f.Related, k8s.ResourceRef{
						Relation:  "Matched Pod",
						Kind:      k8s.KindPods,
						Namespace: matchedPods[0].Namespace,
						Name:      matchedPods[0].Name,
						Status:    string(matchedPods[0].Status.Phase),
						Health:    k8s.HealthWarn,
					})
					out = append(out, f)
				}
			}
		}
		if enNoEP {
			st.eval(ac, ruleServiceNoEndpoints, k8s.KindServices, noEPEval)
		}
		if enPort {
			st.eval(ac, ruleServicePortMismatch, k8s.KindServices, portEval)
		}
		if enLB {
			st.eval(ac, ruleServiceLBPending, k8s.KindServices, lbEval)
		}
	}

	// K6D-NET-003 & K6D-NET-004: Ingress end-to-end chain & TLS Secret / X.509 expiry
	if ds != nil && ac.HasResource(ResIngresses) {
		if enIngChain {
			st.eval(ac, ruleIngressBrokenChain, k8s.KindIngresses, len(ds.Ingresses))
		}
		if enIngTLS {
			tlsCount := 0
			for i := range ds.Ingresses {
				tlsCount += len(ds.Ingresses[i].Spec.TLS)
			}
			st.eval(ac, ruleIngressTLS, k8s.KindIngresses, tlsCount)
		}

		for i := range ds.Ingresses {
			ing := &ds.Ingresses[i]

			if enIngChain {
				// 1. Validate IngressClassName if IngressClasses were collected
				if ing.Spec.IngressClassName != nil && *ing.Spec.IngressClassName != "" &&
					ac.HasResource(ResIngressClasses) && len(ds.IngressClasses) > 0 &&
					ac.Index.IngressClassesByName[*ing.Spec.IngressClassName] == nil {
					f := ac.NewFinding(ruleIngressBrokenChain, SeverityCritical, "Ingress ClassMissing", k8s.KindIngresses, ing.Namespace, ing.Name)
					f.Title = fmt.Sprintf("Missing IngressClass %q", *ing.Spec.IngressClassName)
					f.RootCause = fmt.Sprintf("Ingress %s/%s references nonexistent IngressClass %q", ing.Namespace, ing.Name, *ing.Spec.IngressClassName)
					f.Suggestion = "Set spec.ingressClassName to an existing IngressClass or deploy the corresponding ingress controller"
					f.TUIHint = "Enter: Ingress Details | y: Inspect YAML"
					f.Labels = ing.Labels
					f.Annotations = ing.Annotations
					out = append(out, f)
				}

				// 2. Validate every backend Service -> port -> Endpoints
				for _, ref := range collectIngressBackends(ing) {
					svc := ac.Index.ServicesByKey[ing.Namespace+"/"+ref.svcName]
					if svc == nil {
						f := ac.NewFinding(ruleIngressBrokenChain, SeverityCritical, "Ingress MissingSvc", k8s.KindIngresses, ing.Namespace, ing.Name)
						f.Title = fmt.Sprintf("Missing Backend Service %q", ref.svcName)
						f.RootCause = fmt.Sprintf("Ingress %s/%s route %s points to nonexistent Service %s/%s", ing.Namespace, ing.Name, ref.route, ing.Namespace, ref.svcName)
						f.Suggestion = "Create the missing backend Service or update Ingress backend.service.name"
						f.TUIHint = "Enter: Ingress Routing Rules | y: YAML"
						f.Labels = ing.Labels
						f.Annotations = ing.Annotations
						f.Evidence = append(f.Evidence, fmt.Sprintf("Route %s -> Service/%s (not found)", ref.route, ref.svcName))
						out = append(out, f)
						continue
					}

					// Check Service port exists
					if !serviceHasBackendPort(svc, ref.port) {
						f := ac.NewFinding(ruleIngressBrokenChain, SeverityCritical, "Ingress PortMismatch", k8s.KindIngresses, ing.Namespace, ing.Name)
						f.Title = fmt.Sprintf("Backend Port %s Not Found on %s", formatBackendPort(ref.port), svc.Name)
						f.RootCause = fmt.Sprintf("Ingress %s/%s route %s targets %s:%s, which is not exposed by Service/%s", ing.Namespace, ing.Name, ref.route, svc.Name, formatBackendPort(ref.port), svc.Name)
						f.Suggestion = "Update Ingress backend.service.port or expose the matching port on the target Service"
						f.TUIHint = "Enter: Ingress Details | J: Jump to Service"
						f.Labels = ing.Labels
						f.Annotations = ing.Annotations
						f.Related = append(f.Related, k8s.ResourceRef{
							Relation:  "Backend Service",
							Kind:      k8s.KindServices,
							Namespace: svc.Namespace,
							Name:      svc.Name,
							Status:    "port mismatch",
							Health:    k8s.HealthError,
						})
						out = append(out, f)
						continue
					}

					// Check Service ready endpoints if endpoint data is available
					if svc.Spec.Type != corev1.ServiceTypeExternalName && len(svc.Spec.Selector) > 0 &&
						(ac.HasResource(ResEndpoints) || ac.HasResource(ResEndpointSlices)) {
						ready, notReady, _ := ac.Index.ServiceEndpointCounts(svc.Namespace, svc.Name)
						if ready == 0 {
							f := ac.NewFinding(ruleIngressBrokenChain, SeverityCritical, "Ingress EmptyBackend", k8s.KindIngresses, ing.Namespace, ing.Name)
							f.Title = fmt.Sprintf("Backend %s Has 0 Ready Endpoints", svc.Name)
							f.RootCause = fmt.Sprintf("Ingress %s/%s route %s targets Service %s/%s which has 0 ready endpoints (NotReady=%d)", ing.Namespace, ing.Name, ref.route, svc.Namespace, svc.Name, notReady)
							f.Suggestion = "Restore readiness on backend Pods behind the Service or fix Service label selectors"
							f.TUIHint = "Enter: Ingress Details | J: Jump to Service/Pods"
							f.Labels = ing.Labels
							f.Annotations = ing.Annotations
							f.Evidence = append(f.Evidence, fmt.Sprintf("Chain: Ingress/%s -> Service/%s (0 ready, %d notReady)", ing.Name, svc.Name, notReady))
							f.Related = append(f.Related, k8s.ResourceRef{
								Relation:  "Backend Service",
								Kind:      k8s.KindServices,
								Namespace: svc.Namespace,
								Name:      svc.Name,
								Status:    fmt.Sprintf("0 ready (%d notReady)", notReady),
								Health:    k8s.HealthError,
							})
							for _, p := range ac.Index.PodsMatchingMap(svc.Namespace, svc.Spec.Selector) {
								_, _, _, pst, hl := k8s.PodStatusSummary(p)
								f.Related = append(f.Related, k8s.ResourceRef{
									Relation:  "Backend Pod",
									Kind:      k8s.KindPods,
									Namespace: p.Namespace,
									Name:      p.Name,
									Status:    pst,
									Health:    hl,
								})
							}
							out = append(out, f)
						}
					}
				}
			}

			// K6D-NET-004: TLS Secret existence & X.509 certificate expiration
			if enIngTLS {
				now := time.Now()
				warnDays := ac.Thresholds.TLSCertExpireWarnDays
				if warnDays <= 0 {
					warnDays = 14
				}
				critDays := ac.Thresholds.TLSCertExpireCritDays
				if critDays <= 0 {
					critDays = 3
				}
				seenSec := make(map[string]bool)
				for _, tls := range ing.Spec.TLS {
					if tls.SecretName == "" || seenSec[tls.SecretName] {
						continue
					}
					seenSec[tls.SecretName] = true
					sec := ac.Index.SecretsByKey[ing.Namespace+"/"+tls.SecretName]
					if sec == nil {
						f := ac.NewFinding(ruleIngressTLS, SeverityCritical, "Ingress TLS", k8s.KindIngresses, ing.Namespace, ing.Name)
						f.Title = fmt.Sprintf("Missing TLS Secret %q", tls.SecretName)
						f.RootCause = fmt.Sprintf("Ingress %s/%s TLS references nonexistent Secret %s/%s (hosts: %s)", ing.Namespace, ing.Name, ing.Namespace, tls.SecretName, strings.Join(tls.Hosts, ", "))
						f.Suggestion = "Create the TLS Secret or verify cert-manager Certificate/Order status"
						f.TUIHint = "Enter: Ingress TLS Details"
						f.Labels = ing.Labels
						f.Annotations = ing.Annotations
						out = append(out, f)
						continue
					}
					if sec.HasTLSCert {
						if sec.TLSCertParseErr != "" {
							f := ac.NewFinding(ruleIngressTLS, SeverityWarning, "Ingress TLS", k8s.KindIngresses, ing.Namespace, ing.Name)
							f.Title = fmt.Sprintf("Invalid TLS Certificate (%s)", tls.SecretName)
							f.RootCause = fmt.Sprintf("TLS Secret %s/%s contains unparseable tls.crt: %s", sec.Namespace, sec.Name, sec.TLSCertParseErr)
							f.Suggestion = "Replace tls.crt with a valid PEM-encoded X.509 certificate"
							f.TUIHint = "Enter: Ingress Details | J: Jump to Secret"
							f.Labels = ing.Labels
							f.Annotations = ing.Annotations
							f.Related = append(f.Related, k8s.ResourceRef{Relation: "TLS Secret", Kind: k8s.KindSecrets, Namespace: sec.Namespace, Name: sec.Name, Status: "invalid cert", Health: k8s.HealthError})
							out = append(out, f)
							continue
						}
						if !sec.TLSCertNotAfter.IsZero() {
							remaining := sec.TLSCertNotAfter.Sub(now)
							daysLeft := int(remaining.Hours() / 24)
							if remaining <= 0 {
								f := ac.NewFinding(ruleIngressTLS, SeverityCritical, "Ingress TLSExpired", k8s.KindIngresses, ing.Namespace, ing.Name)
								f.Title = fmt.Sprintf("TLS Cert Expired (%s)", tls.SecretName)
								f.RootCause = fmt.Sprintf("TLS certificate in Secret %s/%s expired on %s (CN=%s)", sec.Namespace, sec.Name, sec.TLSCertNotAfter.UTC().Format("2006-01-02"), sec.TLSCertSubject)
								f.Suggestion = "Renew and update the TLS certificate immediately to restore HTTPS traffic"
								f.TUIHint = "Enter: Ingress Details | J: Jump to TLS Secret"
								f.Labels = ing.Labels
								f.Annotations = ing.Annotations
								f.Evidence = append(f.Evidence, fmt.Sprintf("NotAfter=%s Subject=%s", sec.TLSCertNotAfter.UTC().Format(time.RFC3339), sec.TLSCertSubject))
								f.Related = append(f.Related, k8s.ResourceRef{Relation: "TLS Secret", Kind: k8s.KindSecrets, Namespace: sec.Namespace, Name: sec.Name, Status: "expired", Health: k8s.HealthError})
								out = append(out, f)
							} else if daysLeft <= warnDays {
								sev := SeverityWarning
								if daysLeft <= critDays {
									sev = SeverityCritical
								}
								f := ac.NewFinding(ruleIngressTLS, sev, "Ingress TLSExpiring", k8s.KindIngresses, ing.Namespace, ing.Name)
								f.Title = fmt.Sprintf("TLS Cert Expires in %dd (%s)", daysLeft, tls.SecretName)
								f.RootCause = fmt.Sprintf("TLS certificate in Secret %s/%s expires on %s (%d day(s) remaining, CN=%s)", sec.Namespace, sec.Name, sec.TLSCertNotAfter.UTC().Format("2006-01-02"), daysLeft, sec.TLSCertSubject)
								f.Suggestion = "Renew the TLS certificate or verify automated renewal (cert-manager / ACME)"
								f.TUIHint = "Enter: Ingress Details | J: Jump to TLS Secret"
								f.Labels = ing.Labels
								f.Annotations = ing.Annotations
								f.Evidence = append(f.Evidence, fmt.Sprintf("NotAfter=%s DaysRemaining=%d", sec.TLSCertNotAfter.UTC().Format(time.RFC3339), daysLeft))
								f.Related = append(f.Related, k8s.ResourceRef{Relation: "TLS Secret", Kind: k8s.KindSecrets, Namespace: sec.Namespace, Name: sec.Name, Status: fmt.Sprintf("expires in %dd", daysLeft), Health: k8s.HealthWarn})
								out = append(out, f)
							}
						}
					}
				}
			}
		}
	}

	// K6D-NET-005 & K6D-NET-006: NetworkPolicies
	if ds != nil && ac.HasResource(ResNetworkPolicies) {
		if enNPOrphan {
			st.eval(ac, ruleNetPolOrphaned, k8s.KindNetworkPolicies, len(ds.NetworkPolicies))
		}
		if enNPDNS {
			st.eval(ac, ruleNetPolBlocksDNS, k8s.KindNetworkPolicies, len(ds.NetworkPolicies))
		}
		for i := range ds.NetworkPolicies {
			np := &ds.NetworkPolicies[i]
			// Skip intentional k666s IR quarantine deny-all policies
			if np.Labels[k8s.LabelIRQuarantined] == "true" {
				continue
			}

			matchedPods := ac.Index.PodsMatchingSelector(np.Namespace, &np.Spec.PodSelector)

			// K6D-NET-005: Orphaned NetworkPolicy with non-empty selector matching 0 Pods
			if enNPOrphan && (len(np.Spec.PodSelector.MatchLabels) > 0 || len(np.Spec.PodSelector.MatchExpressions) > 0) && len(matchedPods) == 0 {
				f := ac.NewFinding(ruleNetPolOrphaned, SeverityWarning, "NetPol Orphaned", k8s.KindNetworkPolicies, np.Namespace, np.Name)
				f.Title = "NetworkPolicy Matches 0 Pods"
				f.RootCause = fmt.Sprintf("NetworkPolicy %s/%s podSelector matches no Pods in namespace %s", np.Namespace, np.Name, np.Namespace)
				f.Suggestion = "Verify podSelector labels match target Pods or delete the unused NetworkPolicy"
				f.TUIHint = "Enter: NetworkPolicy Details | y: YAML"
				f.Labels = np.Labels
				f.Annotations = np.Annotations
				out = append(out, f)
			}

			// K6D-NET-006: Egress NetworkPolicy blocking DNS port 53
			if enNPDNS && networkPolicyRestrictsEgress(np) && !networkPolicyAllowsDNS(np) {
				f := ac.NewFinding(ruleNetPolBlocksDNS, SeverityWarning, "NetPol BlocksDNS", k8s.KindNetworkPolicies, np.Namespace, np.Name)
				f.Title = "Egress Policy Does Not Allow DNS (Port 53)"
				f.RootCause = fmt.Sprintf("NetworkPolicy %s/%s enforces Egress filtering (%d rule(s)) without allowing UDP/TCP port 53 for CoreDNS", np.Namespace, np.Name, len(np.Spec.Egress))
				f.Suggestion = "Add an Egress rule permitting UDP and TCP port 53 to kube-system CoreDNS pods unless DNS isolation is intentional"
				f.TUIHint = "Enter: NetworkPolicy Details | y: Inspect Egress Rules"
				f.Labels = np.Labels
				f.Annotations = np.Annotations
				limit := len(matchedPods)
				if limit > 5 {
					limit = 5
				}
				for _, p := range matchedPods[:limit] {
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
				out = append(out, f)
			}
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

type ingressBackendRef struct {
	route   string
	svcName string
	port    networkingv1.ServiceBackendPort
}

func collectIngressBackends(ing *networkingv1.Ingress) []ingressBackendRef {
	var refs []ingressBackendRef
	if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
		refs = append(refs, ingressBackendRef{
			route:   "<defaultBackend>",
			svcName: ing.Spec.DefaultBackend.Service.Name,
			port:    ing.Spec.DefaultBackend.Service.Port,
		})
	}
	for _, r := range ing.Spec.Rules {
		if r.HTTP == nil {
			continue
		}
		host := r.Host
		if host == "" {
			host = "*"
		}
		for _, p := range r.HTTP.Paths {
			if p.Backend.Service != nil {
				path := p.Path
				if path == "" {
					path = "/"
				}
				refs = append(refs, ingressBackendRef{
					route:   host + path,
					svcName: p.Backend.Service.Name,
					port:    p.Backend.Service.Port,
				})
			}
		}
	}
	return refs
}

func serviceHasBackendPort(svc *corev1.Service, bp networkingv1.ServiceBackendPort) bool {
	if bp.Name == "" && bp.Number == 0 {
		return true
	}
	for _, p := range svc.Spec.Ports {
		if bp.Number != 0 && p.Port == bp.Number {
			return true
		}
		if bp.Name != "" && p.Name == bp.Name {
			return true
		}
	}
	return false
}

func formatBackendPort(bp networkingv1.ServiceBackendPort) string {
	if bp.Name != "" {
		return bp.Name
	}
	return fmt.Sprintf("%d", bp.Number)
}

func findServicePortMismatches(svc *corev1.Service, pods []*corev1.Pod) []string {
	var mismatches []string
	// Build declared container port table across matched pods.
	hasDeclaredPorts := false
	namedPorts := make(map[string]corev1.Protocol)
	numPorts := make(map[int32]map[corev1.Protocol]bool)
	for _, p := range pods {
		for _, c := range p.Spec.Containers {
			for _, cp := range c.Ports {
				hasDeclaredPorts = true
				proto := cp.Protocol
				if proto == "" {
					proto = corev1.ProtocolTCP
				}
				if cp.Name != "" {
					namedPorts[cp.Name] = proto
				}
				if numPorts[cp.ContainerPort] == nil {
					numPorts[cp.ContainerPort] = make(map[corev1.Protocol]bool)
				}
				numPorts[cp.ContainerPort][proto] = true
			}
		}
	}

	for _, sp := range svc.Spec.Ports {
		proto := sp.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		tp := sp.TargetPort
		if tp.Type == intstr.String && tp.StrVal != "" {
			podProto, ok := namedPorts[tp.StrVal]
			if !ok {
				mismatches = append(mismatches, fmt.Sprintf("named targetPort %q not declared on matched Pods", tp.StrVal))
			} else if podProto != proto {
				mismatches = append(mismatches, fmt.Sprintf("targetPort %q protocol %s != Pod port protocol %s", tp.StrVal, proto, podProto))
			}
		} else if hasDeclaredPorts {
			portNum := tp.IntVal
			if portNum == 0 {
				portNum = sp.Port
			}
			protos, ok := numPorts[portNum]
			if !ok {
				mismatches = append(mismatches, fmt.Sprintf("targetPort %d/%s not found in matched Pod containerPorts", portNum, proto))
			} else if !protos[proto] {
				mismatches = append(mismatches, fmt.Sprintf("targetPort %d protocol %s does not match Pod containerPort protocol", portNum, proto))
			}
		}
	}
	return mismatches
}

func networkPolicyRestrictsEgress(np *networkingv1.NetworkPolicy) bool {
	for _, pt := range np.Spec.PolicyTypes {
		if pt == networkingv1.PolicyTypeEgress {
			return true
		}
	}
	return len(np.Spec.Egress) > 0
}

func networkPolicyAllowsDNS(np *networkingv1.NetworkPolicy) bool {
	for _, rule := range np.Spec.Egress {
		// Empty ports means all ports are allowed by this egress rule
		if len(rule.Ports) == 0 {
			// If To is also empty (allow all egress) OR To targets kube-system/dns/CIDR, treat DNS as allowed
			return true
		}
		for _, p := range rule.Ports {
			if p.Port == nil {
				return true
			}
			if p.Port.Type == intstr.Int {
				if p.Port.IntVal == 53 || (p.EndPort != nil && p.Port.IntVal <= 53 && *p.EndPort >= 53) {
					return true
				}
			} else if p.Port.Type == intstr.String {
				low := strings.ToLower(p.Port.StrVal)
				if low == "dns" || low == "dns-tcp" || low == "dns-udp" || low == "53" {
					return true
				}
			}
		}
	}
	return false
}
