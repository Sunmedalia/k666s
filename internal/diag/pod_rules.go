package diag

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

var (
	rulePodScheduling = RuleMeta{
		ID:              "K6D-AVAIL-003",
		Name:            "Pod Pending / FailedScheduling",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileTriage,
		Description:     "Detects Pods unable to be scheduled, correlating unbound PVCs, exhausted ResourceQuotas, and node taints/capacity.",
		Remediation:     "Check node CPU/memory capacity, taints/tolerations, nodeSelector, ResourceQuotas, or unbound PVCs.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	rulePodImagePull = RuleMeta{
		ID:              "K6D-AVAIL-004",
		Name:            "Container Image Pull Failure",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileTriage,
		Description:     "Detects init or main containers stuck in ImagePullBackOff/ErrImagePull/InvalidImageName and validates imagePullSecrets.",
		Remediation:     "Verify image repository/tag, registry DNS/network access, and imagePullSecrets.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	rulePodOOMKilled = RuleMeta{
		ID:              "K6D-AVAIL-005",
		Name:            "Container OOMKilled",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileTriage,
		Description:     "Detects containers terminated by the kernel OOM killer due to exceeding memory limits.",
		Remediation:     "Increase resources.limits.memory and inspect previous container logs for memory leaks.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	rulePodCrashLoop = RuleMeta{
		ID:              "K6D-AVAIL-006",
		Name:            "Pod CrashLoop / Abnormal Termination",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileTriage,
		Description:     "Detects CrashLoopBackOff, failed init containers, non-zero container exits, or evicted/failed Pods.",
		Remediation:     "Inspect current and previous container logs (--previous), exit codes, and Pod events.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	rulePodConfigError = RuleMeta{
		ID:              "K6D-AVAIL-007",
		Name:            "Container Runtime Config Error",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileTriage,
		Description:     "Detects CreateContainerConfigError/RunContainerError and pinpoints missing ConfigMaps, Secrets, or keys.",
		Remediation:     "Create missing ConfigMaps/Secrets/keys or correct Pod envFrom/env/volume references.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	rulePodNotReadyOrRestarts = RuleMeta{
		ID:              "K6D-AVAIL-008",
		Name:            "Pod NotReady or High Restarts",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileTriage,
		Description:     "Detects running containers failing readiness probes or experiencing repeated restarts.",
		Remediation:     "Review readinessProbe/livenessProbe endpoints, startup latency, resource limits, and logs.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	rulePodMissingConfigRef = RuleMeta{
		ID:              "K6D-REL-011",
		Name:            "Pod Missing ConfigMap or Secret Reference",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileAudit,
		Description:     "Statically verifies that non-optional ConfigMap, Secret, and key references in Pod specs exist.",
		Remediation:     "Create the referenced ConfigMap/Secret/key or mark the reference optional: true.",
		RequiredRes:     []ResourceKey{ResPods},
	}
	ruleMissingReadinessProbe = RuleMeta{
		ID:              "K6D-REL-001",
		Name:            "Missing Container ReadinessProbe",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects non-system workload containers without a readinessProbe (risk of sending traffic to unready replicas during rollouts).",
		Remediation:     "Add an HTTP/TCP/gRPC/exec readinessProbe reflecting true request-serving readiness.",
		RequiredRes:     nil,
	}
	ruleMissingOrIdenticalLiveness = RuleMeta{
		ID:              "K6D-REL-002",
		Name:            "Missing LivenessProbe or Identical Liveness/Readiness",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   3,
		MinProfile:      ProfileAudit,
		Description:     "Detects containers missing a livenessProbe, or configuring identical livenessProbe and readinessProbe without startupProbe protection.",
		Remediation:     "Configure a dedicated livenessProbe (and startupProbe for slow-starting apps) distinct from downstream dependency checks.",
		RequiredRes:     nil,
	}
	ruleProbePortMismatch = RuleMeta{
		ID:              "K6D-REL-003",
		Name:            "Probe Target Port Not Declared on Container",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileAudit,
		Description:     "Detects readiness/liveness/startup probes referencing a named port not declared in container ports or conflicting with declared ports.",
		Remediation:     "Declare the matching containerPort/name in spec.containers[].ports or fix the probe port.",
		RequiredRes:     nil,
	}
	ruleNakedPod = RuleMeta{
		ID:              "K6D-REL-009",
		Name:            "Naked Pod Without Controller",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects non-system Pods without controller OwnerReferences (excluding static mirror pods and IR probes) that will not self-heal on eviction.",
		Remediation:     "Manage the workload with a Deployment, StatefulSet, DaemonSet, or Job instead of a standalone Pod.",
		RequiredRes:     []ResourceKey{ResPods},
	}
)

type podAnalyzer struct{}

func (a *podAnalyzer) ID() string { return "pod" }
func (a *podAnalyzer) Description() string {
	return "Checks Pod scheduling, image pull, OOMKilled, CrashLoop, runtime/static config refs, and readiness"
}
func (a *podAnalyzer) RequiredResources() []ResourceKey { return []ResourceKey{ResPods} }
func (a *podAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResEvents, ResNodes, ResPVCs, ResConfigMaps, ResSecrets, ResResourceQuotas}
}

func (a *podAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		rulePodScheduling,
		rulePodImagePull,
		rulePodOOMKilled,
		rulePodCrashLoop,
		rulePodConfigError,
		rulePodNotReadyOrRestarts,
		rulePodMissingConfigRef,
		ruleMissingReadinessProbe,
		ruleMissingOrIdenticalLiveness,
		ruleProbePortMismatch,
		ruleNakedPod,
	}
}

func (a *podAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	if ac.Index.Snap == nil {
		return AnalyzerResult{}, nil
	}
	pods := ac.Index.Snap.Pods
	st := newStatTracker()
	var out []Finding

	enSched := ac.IsRuleEnabled(rulePodScheduling.ID)
	enImg := ac.IsRuleEnabled(rulePodImagePull.ID)
	enOOM := ac.IsRuleEnabled(rulePodOOMKilled.ID)
	enCrash := ac.IsRuleEnabled(rulePodCrashLoop.ID)
	enCfg := ac.IsRuleEnabled(rulePodConfigError.ID)
	enReady := ac.IsRuleEnabled(rulePodNotReadyOrRestarts.ID)
	enStaticRef := ac.IsRuleEnabled(rulePodMissingConfigRef.ID) && (ac.HasResource(ResConfigMaps) || ac.HasResource(ResSecrets))
	enReadiness := ac.IsRuleEnabled(ruleMissingReadinessProbe.ID)
	enLiveness := ac.IsRuleEnabled(ruleMissingOrIdenticalLiveness.ID)
	enProbePort := ac.IsRuleEnabled(ruleProbePortMismatch.ID)
	enNaked := ac.IsRuleEnabled(ruleNakedPod.ID)

	activePods := 0
	nakedEval := 0
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		activePods++
		events := ac.Index.EventsFor("Pod", p.Namespace, p.Name)
		podFindings := inspectPodRuntime(ac, p, events, enSched, enImg, enOOM, enCrash, enCfg, enReady)
		out = append(out, podFindings...)

		// K6D-REL-009: Naked Pod detection
		if enNaked && !k8s.IsSystemNamespace(p.Namespace) && p.Status.Phase != corev1.PodFailed && p.Labels[k8s.LabelIRProbe] != "true" {
			nakedEval++
			_, isMirror := p.Annotations["kubernetes.io/config.mirror"]
			if len(p.OwnerReferences) == 0 && !isMirror {
				f := ac.NewFinding(ruleNakedPod, SeverityWarning, "Naked Pod", k8s.KindPods, p.Namespace, p.Name)
				f.Title = "Standalone Pod Without Controller"
				f.RootCause = fmt.Sprintf("Pod %s/%s has no controller OwnerReferences and will not be recreated if evicted or its node fails", p.Namespace, p.Name)
				f.Suggestion = "Manage this Pod with a Deployment, StatefulSet, DaemonSet, or Job for automatic recovery"
				f.TUIHint = "Enter: Pod Details | y: Export YAML"
				f.Labels = p.Labels
				f.Annotations = p.Annotations
				out = append(out, f)
			}
		}

		// Static config reference preflight (skip if runtime K6D-AVAIL-007 already fired for this pod)
		if enStaticRef {
			hasCfgErr := false
			for _, pf := range podFindings {
				if pf.RuleID == rulePodConfigError.ID {
					hasCfgErr = true
					break
				}
			}
			if !hasCfgErr {
				missingDescs, missingRels := findMissingPodRefs(ac, p)
				if len(missingDescs) > 0 {
					f := ac.NewFinding(rulePodMissingConfigRef, SeverityWarning, "Missing ConfigRef", k8s.KindPods, p.Namespace, p.Name)
					f.Title = fmt.Sprintf("Missing %d Config/Secret Ref(s)", len(missingDescs))
					f.RootCause = fmt.Sprintf("Pod %s/%s references missing non-optional resources: %s", p.Namespace, p.Name, strings.Join(missingDescs, "; "))
					f.Suggestion = "Create the missing ConfigMap/Secret/keys or mark the reference optional: true"
					f.TUIHint = "Enter: Pod Details | y: Inspect YAML"
					f.Labels = p.Labels
					f.Annotations = p.Annotations
					f.Evidence = missingDescs
					f.Related = missingRels
					out = append(out, f)
				}
			}
		}
	}

	if activePods > 0 {
		if enSched {
			st.eval(ac, rulePodScheduling, k8s.KindPods, activePods)
		}
		if enImg {
			st.eval(ac, rulePodImagePull, k8s.KindPods, activePods)
		}
		if enOOM {
			st.eval(ac, rulePodOOMKilled, k8s.KindPods, activePods)
		}
		if enCrash {
			st.eval(ac, rulePodCrashLoop, k8s.KindPods, activePods)
		}
		if enCfg {
			st.eval(ac, rulePodConfigError, k8s.KindPods, activePods)
		}
		if enReady {
			st.eval(ac, rulePodNotReadyOrRestarts, k8s.KindPods, activePods)
		}
		if enStaticRef {
			st.eval(ac, rulePodMissingConfigRef, k8s.KindPods, activePods)
		}
	}
	if enNaked && nakedEval > 0 {
		st.eval(ac, ruleNakedPod, k8s.KindPods, nakedEval)
	}

	// Controller-deduplicated Probe baselines (K6D-REL-001, K6D-REL-002, K6D-REL-003)
	if enReadiness || enLiveness || enProbePort {
		subjects := collectAuditSubjects(ac, false)
		for _, sub := range subjects {
			if sub.Spec == nil {
				continue
			}
			for _, c := range sub.Spec.Containers {
				if enReadiness {
					st.eval(ac, ruleMissingReadinessProbe, sub.Kind, 1)
					if c.ReadinessProbe == nil {
						f := ac.NewFinding(ruleMissingReadinessProbe, SeverityWarning, "Missing Probe", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("Missing readinessProbe (%s)", c.Name)
						f.RootCause = fmt.Sprintf("Container %s in %s %s/%s has no readinessProbe; rolling updates may route traffic before startup finishes", c.Name, sub.Kind.DisplayName(), sub.Namespace, sub.Name)
						f.Suggestion = "Define a readinessProbe checking application readiness"
						f.TUIHint = "y: Inspect/Edit YAML"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						out = append(out, f)
					}
				}
				if enLiveness {
					st.eval(ac, ruleMissingOrIdenticalLiveness, sub.Kind, 1)
					if c.LivenessProbe == nil {
						f := ac.NewFinding(ruleMissingOrIdenticalLiveness, SeverityWarning, "Missing Probe", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("Missing livenessProbe (%s)", c.Name)
						f.RootCause = fmt.Sprintf("Container %s in %s %s/%s has no livenessProbe; hung/deadlocked processes will not auto-restart", c.Name, sub.Kind.DisplayName(), sub.Namespace, sub.Name)
						f.Suggestion = "Add a lightweight livenessProbe (and startupProbe if initialization is slow)"
						f.TUIHint = "y: Inspect/Edit YAML"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						out = append(out, f)
					} else if c.ReadinessProbe != nil && c.StartupProbe == nil && probesIdentical(c.LivenessProbe, c.ReadinessProbe) {
						f := ac.NewFinding(ruleMissingOrIdenticalLiveness, SeverityWarning, "Identical Probes", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("Identical liveness & readinessProbe without startupProbe (%s)", c.Name)
						f.RootCause = fmt.Sprintf("Container %s uses identical livenessProbe and readinessProbe without startupProbe protection, risking restart loops on slow startup or transient downstream outages", c.Name)
						f.Suggestion = "Separate livenessProbe from external dependency checks or add a startupProbe"
						f.TUIHint = "y: Inspect Probe Config"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						out = append(out, f)
					}
				}
				if enProbePort {
					st.eval(ac, ruleProbePortMismatch, sub.Kind, 1)
					if badPorts := checkContainerProbePorts(&c); len(badPorts) > 0 {
						f := ac.NewFinding(ruleProbePortMismatch, SeverityWarning, "Probe PortMismatch", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("Probe Port Mismatch (%s)", c.Name)
						f.RootCause = fmt.Sprintf("Container %s has probe port configuration errors: %s", c.Name, strings.Join(badPorts, "; "))
						f.Suggestion = "Ensure named probe ports exist in container.ports and numeric probe ports match declared containerPorts"
						f.TUIHint = "y: Inspect Ports & Probes"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						f.Evidence = badPorts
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

func inspectPodRuntime(ac *AnalysisContext, p *corev1.Pod, events []corev1.Event, enSched, enImg, enOOM, enCrash, enCfg, enReady bool) []Finding {
	var out []Finding
	oomWindow := ac.Thresholds.OOMRecentWindow
	if oomWindow <= 0 {
		oomWindow = time.Hour
	}
	highRestarts := ac.Thresholds.PodHighRestarts
	if highRestarts <= 0 {
		highRestarts = 3
	}

	// 1. Pending / Scheduling issues with cross-resource drill-down (PVC / Quota / Node Taints)
	if enSched && p.Status.Phase == corev1.PodPending {
		var schedCause string
		var schedReason string
		unscheduled := false
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
				unscheduled = true
				schedCause = cond.Message
				schedReason = cond.Reason
				break
			}
		}
		if !unscheduled && p.Spec.NodeName == "" && len(p.Status.ContainerStatuses) == 0 && len(p.Status.InitContainerStatuses) == 0 {
			grace := ac.Thresholds.PendingPodGracePeriod
			if grace <= 0 {
				grace = 2 * time.Minute
			}
			if !p.CreationTimestamp.IsZero() && time.Since(p.CreationTimestamp.Time) > grace {
				unscheduled = true
				schedCause = latestWarningMessage(events, "FailedScheduling")
			}
		}
		if unscheduled {
			if schedCause == "" {
				schedCause = latestWarningMessage(events, "FailedScheduling")
			}
			if schedCause == "" {
				schedCause = "Pod has not been scheduled to any node"
			}
			f := ac.NewFinding(rulePodScheduling, SeverityCritical, "Pod Scheduling", k8s.KindPods, p.Namespace, p.Name)
			f.Title = "Pending (FailedScheduling)"
			f.Suggestion = "Check node CPU/memory capacity, taints/tolerations, nodeSelector, ResourceQuotas, or unbound PVCs"
			f.TUIHint = "Enter: Pod Events & Relations | J: Jump to Related"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			if schedReason != "" {
				f.Evidence = append(f.Evidence, fmt.Sprintf("PodScheduled=False (%s)", schedReason))
			}

			// Cross-resource drilldown #1: Unbound PVCs referenced by this Pod
			var extraCauses []string
			for _, vol := range p.Spec.Volumes {
				if vol.PersistentVolumeClaim == nil || vol.PersistentVolumeClaim.ClaimName == "" {
					continue
				}
				pvcName := vol.PersistentVolumeClaim.ClaimName
				if pvc := ac.Index.PVCsByKey[p.Namespace+"/"+pvcName]; pvc != nil {
					if pvc.Status.Phase != corev1.ClaimBound {
						extraCauses = append(extraCauses, fmt.Sprintf("PVC %s is %s", pvc.Name, pvc.Status.Phase))
						f.Evidence = append(f.Evidence, fmt.Sprintf("Unbound PVC: %s/%s (%s)", pvc.Namespace, pvc.Name, pvc.Status.Phase))
						f.Related = append(f.Related, k8s.ResourceRef{
							Relation:  "Unbound PVC",
							Kind:      k8s.KindPVCs,
							Namespace: pvc.Namespace,
							Name:      pvc.Name,
							Status:    string(pvc.Status.Phase),
							Health:    k8s.HealthError,
						})
					}
				} else if ac.HasResource(ResPVCs) {
					extraCauses = append(extraCauses, fmt.Sprintf("Referenced PVC %s not found", pvcName))
					f.Evidence = append(f.Evidence, fmt.Sprintf("Missing PVC: %s/%s", p.Namespace, pvcName))
				}
			}

			// Cross-resource drilldown #2: Exhausted Namespace ResourceQuotas
			for _, rq := range ac.Index.QuotasByNS[p.Namespace] {
				for resName, hard := range rq.Status.Hard {
					used := rq.Status.Used[resName]
					if hard.MilliValue() > 0 && used.MilliValue() >= hard.MilliValue() {
						extraCauses = append(extraCauses, fmt.Sprintf("ResourceQuota %s exhausted (%s: %s/%s)", rq.Name, resName, used.String(), hard.String()))
						f.Evidence = append(f.Evidence, fmt.Sprintf("Exhausted Quota: %s (%s=%s/%s)", rq.Name, resName, used.String(), hard.String()))
						f.Related = append(f.Related, k8s.ResourceRef{
							Relation:  "Exhausted Quota",
							Kind:      k8s.KindResourceQuotas,
							Namespace: rq.Namespace,
							Name:      rq.Name,
							Status:    fmt.Sprintf("%s full", resName),
							Health:    k8s.HealthError,
						})
						break
					}
				}
			}

			if len(extraCauses) > 0 {
				f.RootCause = schedCause + " | Correlated: " + strings.Join(extraCauses, "; ")
			} else {
				f.RootCause = schedCause
			}
			out = append(out, f)
		}
	}

	// Check missing imagePullSecrets once per pod if image pull fails
	missingPullSecrets := func() []string {
		if !ac.HasResource(ResSecrets) || len(p.Spec.ImagePullSecrets) == 0 {
			return nil
		}
		var miss []string
		for _, ips := range p.Spec.ImagePullSecrets {
			if ips.Name != "" && ac.Index.SecretsByKey[p.Namespace+"/"+ips.Name] == nil {
				miss = append(miss, ips.Name)
			}
		}
		return miss
	}

	// 2. Init containers stuck or failing
	for _, ic := range p.Status.InitContainerStatuses {
		if enImg && ic.State.Waiting != nil && isImagePullReason(ic.State.Waiting.Reason) {
			cause := ic.State.Waiting.Message
			if evMsg := latestWarningMessage(events, "Failed"); evMsg != "" {
				cause = evMsg
			}
			f := ac.NewFinding(rulePodImagePull, SeverityCritical, "Image Pull", k8s.KindPods, p.Namespace, p.Name)
			f.Container = ic.Name
			f.Title = fmt.Sprintf("Init:%s (%s)", ic.State.Waiting.Reason, ic.Name)
			f.RootCause = fmt.Sprintf("Init container %s failed to pull %s: %s", ic.Name, ic.Image, cause)
			f.Suggestion = "Verify image repository/tag, node DNS/registry access, and imagePullSecrets"
			f.TUIHint = "Enter: Pod Details | y: Inspect YAML"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			f.Evidence = append(f.Evidence, "Image: "+ic.Image)
			if miss := missingPullSecrets(); len(miss) > 0 {
				f.RootCause += fmt.Sprintf(" (missing imagePullSecrets: %s)", strings.Join(miss, ", "))
				f.Evidence = append(f.Evidence, "Missing imagePullSecrets: "+strings.Join(miss, ", "))
			}
			out = append(out, f)
			continue
		}
		if enCrash && ic.State.Terminated != nil && ic.State.Terminated.ExitCode != 0 {
			f := ac.NewFinding(rulePodCrashLoop, SeverityCritical, "Init Failed", k8s.KindPods, p.Namespace, p.Name)
			f.Container = ic.Name
			f.Title = fmt.Sprintf("Init Failed (ExitCode %d)", ic.State.Terminated.ExitCode)
			f.RootCause = fmt.Sprintf("Init container %s exited abnormally: reason=%s %s", ic.Name, ic.State.Terminated.Reason, strings.TrimSpace(ic.State.Terminated.Message))
			f.Suggestion = "Inspect init container logs and verify startup dependencies"
			f.TUIHint = "l: Open init container logs | Enter: Events"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			f.Evidence = append(f.Evidence, fmt.Sprintf("InitContainer=%s ExitCode=%d Reason=%s", ic.Name, ic.State.Terminated.ExitCode, ic.State.Terminated.Reason))
			out = append(out, f)
		}
	}

	// 3. Regular containers
	for _, cs := range p.Status.ContainerStatuses {
		isHealthyNow := cs.State.Running != nil && cs.Ready
		memLim := containerMemoryLimit(p, cs.Name)

		// OOMKilled (confirmed current or recent termination)
		if enOOM && cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			f := ac.NewFinding(rulePodOOMKilled, SeverityCritical, "OOMKilled", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("OOMKilled (%s, restarts=%d)", cs.Name, cs.RestartCount)
			f.RootCause = fmt.Sprintf("Container %s exceeded memory limit (%s) and was killed by kernel (ExitCode %d)", cs.Name, memLim, cs.State.Terminated.ExitCode)
			f.Suggestion = "Increase resources.limits.memory and inspect previous container logs (--previous) for memory leaks"
			f.TUIHint = "l then p: Previous crash logs | y: Edit limits"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			f.Evidence = append(f.Evidence, fmt.Sprintf("Container=%s MemoryLimit=%s ExitCode=%d Restarts=%d", cs.Name, memLim, cs.State.Terminated.ExitCode, cs.RestartCount))
			out = append(out, f)
			continue
		}
		if enOOM {
			if last := cs.LastTerminationState.Terminated; last != nil && last.Reason == "OOMKilled" {
				recentOOM := last.FinishedAt.IsZero() || time.Since(last.FinishedAt.Time) <= oomWindow
				if !isHealthyNow {
					f := ac.NewFinding(rulePodOOMKilled, SeverityCritical, "OOMKilled", k8s.KindPods, p.Namespace, p.Name)
					f.Container = cs.Name
					f.Title = fmt.Sprintf("OOMKilled (%s, restarts=%d)", cs.Name, cs.RestartCount)
					f.RootCause = fmt.Sprintf("Container %s exceeded memory limit (%s) and was killed by kernel (ExitCode %d)", cs.Name, memLim, last.ExitCode)
					f.Suggestion = "Increase resources.limits.memory and inspect previous container logs (--previous) for memory leaks"
					f.TUIHint = "l then p: Previous crash logs | Enter: Details"
					f.Labels = p.Labels
					f.Annotations = p.Annotations
					f.Evidence = append(f.Evidence, fmt.Sprintf("Container=%s MemoryLimit=%s LastExit=%d Restarts=%d", cs.Name, memLim, last.ExitCode, cs.RestartCount))
					out = append(out, f)
					continue
				} else if recentOOM {
					f := ac.NewFinding(rulePodOOMKilled, SeverityWarning, "OOMKilled", k8s.KindPods, p.Namespace, p.Name)
					f.Container = cs.Name
					f.Title = fmt.Sprintf("Recent OOMKilled (%s, restarts=%d)", cs.Name, cs.RestartCount)
					f.RootCause = fmt.Sprintf("Container %s was recently OOMKilled (limit=%s, ExitCode %d) and has recovered", cs.Name, memLim, last.ExitCode)
					f.Suggestion = "Review memory usage headroom and inspect previous crash logs (--previous)"
					f.TUIHint = "l then p: Previous crash logs"
					f.Labels = p.Labels
					f.Annotations = p.Annotations
					f.Evidence = append(f.Evidence, fmt.Sprintf("Container=%s MemoryLimit=%s FinishedAt=%s", cs.Name, memLim, last.FinishedAt.Format(time.RFC3339)))
					out = append(out, f)
					continue
				}
			}
		}

		// ImagePullBackOff / ErrImagePull / InvalidImageName
		if enImg && cs.State.Waiting != nil && isImagePullReason(cs.State.Waiting.Reason) {
			cause := cs.State.Waiting.Message
			if evMsg := latestWarningMessage(events, "Failed"); evMsg != "" {
				cause = evMsg
			}
			f := ac.NewFinding(rulePodImagePull, SeverityCritical, "Image Pull", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("%s (%s)", cs.State.Waiting.Reason, cs.Name)
			f.RootCause = fmt.Sprintf("Failed to pull image %s: %s", cs.Image, cause)
			f.Suggestion = "Verify image name/tag, node DNS/registry connectivity, and imagePullSecrets"
			f.TUIHint = "Enter: Pod Details | y: Inspect image & secrets"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			f.Evidence = append(f.Evidence, "Image: "+cs.Image)
			if miss := missingPullSecrets(); len(miss) > 0 {
				f.RootCause += fmt.Sprintf(" (missing imagePullSecrets: %s)", strings.Join(miss, ", "))
				f.Evidence = append(f.Evidence, "Missing imagePullSecrets: "+strings.Join(miss, ", "))
			}
			out = append(out, f)
			continue
		}

		// CrashLoopBackOff
		if enCrash && cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			lastInfo := "Container repeatedly exits after startup"
			if cs.LastTerminationState.Terminated != nil {
				t := cs.LastTerminationState.Terminated
				lastInfo = fmt.Sprintf("Last exit code %d (Reason: %s) %s", t.ExitCode, t.Reason, strings.TrimSpace(t.Message))
			}
			f := ac.NewFinding(rulePodCrashLoop, SeverityCritical, "CrashLoop", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("CrashLoopBackOff (%s, restarts=%d)", cs.Name, cs.RestartCount)
			f.RootCause = strings.TrimSpace(lastInfo)
			f.Suggestion = "Inspect previous container logs (--previous), entrypoint arguments, and runtime configuration"
			f.TUIHint = "l then p: Previous crash logs | Enter: Events"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			f.Evidence = append(f.Evidence, fmt.Sprintf("Container=%s Restarts=%d", cs.Name, cs.RestartCount))
			out = append(out, f)
			continue
		}

		// CreateContainerConfigError / CreateContainerError / RunContainerError
		if enCfg && cs.State.Waiting != nil && (strings.Contains(cs.State.Waiting.Reason, "Error") || strings.Contains(cs.State.Waiting.Reason, "Invalid")) {
			f := ac.NewFinding(rulePodConfigError, SeverityCritical, "Container Config", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("%s (%s)", cs.State.Waiting.Reason, cs.Name)
			cause := cs.State.Waiting.Message
			missingDescs, missingRels := findMissingPodRefs(ac, p)
			if len(missingDescs) > 0 {
				if cause != "" {
					cause += " | Missing: " + strings.Join(missingDescs, "; ")
				} else {
					cause = "Missing referenced resources: " + strings.Join(missingDescs, "; ")
				}
				f.Evidence = append(f.Evidence, missingDescs...)
				f.Related = append(f.Related, missingRels...)
			}
			f.RootCause = cause
			f.Suggestion = "Verify referenced ConfigMaps, Secrets, volume mounts, and command arguments"
			f.TUIHint = "Enter: Pod Details & Relations | y: YAML"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			f.Evidence = append(f.Evidence, fmt.Sprintf("Container=%s Reason=%s", cs.Name, cs.State.Waiting.Reason))
			out = append(out, f)
			continue
		}

		// Terminated with non-zero exit code
		if enCrash && cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
			cause := fmt.Sprintf("Container %s terminated abnormally (Reason: %s, ExitCode %d)", cs.Name, cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
			if msg := strings.TrimSpace(cs.State.Terminated.Message); msg != "" {
				cause += ": " + msg
			}
			f := ac.NewFinding(rulePodCrashLoop, SeverityCritical, "Container Error", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("%s (ExitCode %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
			f.RootCause = cause
			f.Suggestion = "Inspect container logs and events to identify the non-zero exit failure cause"
			f.TUIHint = "l: Open container logs | Enter: Events"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			out = append(out, f)
			continue
		}

		// Running but not ready
		if enReady && cs.State.Running != nil && !cs.Ready {
			cause := latestWarningMessage(events, "Unhealthy")
			if cause == "" {
				cause = fmt.Sprintf("Container %s is running but readiness probe has not succeeded", cs.Name)
			}
			f := ac.NewFinding(rulePodNotReadyOrRestarts, SeverityWarning, "Probe NotReady", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("NotReady (%s)", cs.Name)
			f.RootCause = cause
			f.Suggestion = "Check readinessProbe port/path, startup time, and application health endpoint logs"
			f.TUIHint = "l: Container logs | Enter: Events"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			out = append(out, f)
			continue
		}

		// High restart count while running
		if enReady && cs.RestartCount >= highRestarts {
			last := ""
			if cs.LastTerminationState.Terminated != nil {
				last = fmt.Sprintf(" (last: %s, ExitCode %d)", cs.LastTerminationState.Terminated.Reason, cs.LastTerminationState.Terminated.ExitCode)
			}
			f := ac.NewFinding(rulePodNotReadyOrRestarts, SeverityWarning, "High Restarts", k8s.KindPods, p.Namespace, p.Name)
			f.Container = cs.Name
			f.Title = fmt.Sprintf("Container %s restarted %d times", cs.Name, cs.RestartCount)
			f.RootCause = fmt.Sprintf("Container has stability issues%s", last)
			f.Suggestion = "Inspect previous container logs (--previous) and review livenessProbe thresholds and resource limits"
			f.TUIHint = "l then p: Previous logs | y: Review probes & limits"
			f.Labels = p.Labels
			f.Annotations = p.Annotations
			out = append(out, f)
		}
	}

	// Failed pod phase with no container statuses (e.g. Evicted)
	if enCrash && len(out) == 0 && p.Status.Phase == corev1.PodFailed {
		f := ac.NewFinding(rulePodCrashLoop, SeverityCritical, "Pod Failed", k8s.KindPods, p.Namespace, p.Name)
		f.Title = fmt.Sprintf("Failed (%s)", p.Status.Reason)
		f.RootCause = p.Status.Message
		f.Suggestion = "If Evicted, check node disk/memory pressure and clean up failed pods"
		f.TUIHint = "Enter: Pod Details & Node relation"
		f.Labels = p.Labels
		f.Annotations = p.Annotations
		if p.Spec.NodeName != "" {
			f.Related = append(f.Related, k8s.ResourceRef{
				Relation: "Node",
				Kind:     k8s.KindNodes,
				Name:     p.Spec.NodeName,
				Status:   p.Status.Reason,
				Health:   k8s.HealthWarn,
			})
		}
		out = append(out, f)
	}

	return out
}

func findMissingPodRefs(ac *AnalysisContext, p *corev1.Pod) ([]string, []k8s.ResourceRef) {
	hasCM := ac.HasResource(ResConfigMaps)
	hasSec := ac.HasResource(ResSecrets)
	if !hasCM && !hasSec {
		return nil, nil
	}

	seen := make(map[string]bool)
	var descs []string
	var rels []k8s.ResourceRef
	addMissing := func(desc string, rel *k8s.ResourceRef) {
		if seen[desc] {
			return
		}
		seen[desc] = true
		descs = append(descs, desc)
		if rel != nil {
			rels = append(rels, *rel)
		}
	}

	checkCM := func(name, key string, optional *bool) {
		if !hasCM || name == "" || (optional != nil && *optional) {
			return
		}
		cm := ac.Index.ConfigMapsByKey[p.Namespace+"/"+name]
		if cm == nil {
			addMissing(fmt.Sprintf("ConfigMap/%s not found", name), nil)
		} else if key != "" && !cm.Keys[key] {
			addMissing(fmt.Sprintf("ConfigMap/%s missing key %q", name, key), &k8s.ResourceRef{
				Relation: "ConfigMap", Kind: k8s.KindConfigMaps, Namespace: p.Namespace, Name: name, Status: "missing key " + key, Health: k8s.HealthError,
			})
		}
	}
	checkSec := func(name, key string, optional *bool) {
		if !hasSec || name == "" || (optional != nil && *optional) {
			return
		}
		sec := ac.Index.SecretsByKey[p.Namespace+"/"+name]
		if sec == nil {
			addMissing(fmt.Sprintf("Secret/%s not found", name), nil)
		} else if key != "" && !sec.Keys[key] {
			addMissing(fmt.Sprintf("Secret/%s missing key %q", name, key), &k8s.ResourceRef{
				Relation: "Secret", Kind: k8s.KindSecrets, Namespace: p.Namespace, Name: name, Status: "missing key " + key, Health: k8s.HealthError,
			})
		}
	}

	allContainers := make([]corev1.Container, 0, len(p.Spec.InitContainers)+len(p.Spec.Containers))
	allContainers = append(allContainers, p.Spec.InitContainers...)
	allContainers = append(allContainers, p.Spec.Containers...)

	for _, c := range allContainers {
		for _, ef := range c.EnvFrom {
			if ef.ConfigMapRef != nil {
				checkCM(ef.ConfigMapRef.Name, "", ef.ConfigMapRef.Optional)
			}
			if ef.SecretRef != nil {
				checkSec(ef.SecretRef.Name, "", ef.SecretRef.Optional)
			}
		}
		for _, env := range c.Env {
			if env.ValueFrom == nil {
				continue
			}
			if env.ValueFrom.ConfigMapKeyRef != nil {
				checkCM(env.ValueFrom.ConfigMapKeyRef.Name, env.ValueFrom.ConfigMapKeyRef.Key, env.ValueFrom.ConfigMapKeyRef.Optional)
			}
			if env.ValueFrom.SecretKeyRef != nil {
				checkSec(env.ValueFrom.SecretKeyRef.Name, env.ValueFrom.SecretKeyRef.Key, env.ValueFrom.SecretKeyRef.Optional)
			}
		}
	}

	for _, vol := range p.Spec.Volumes {
		if vol.ConfigMap != nil {
			checkCM(vol.ConfigMap.Name, "", vol.ConfigMap.Optional)
			for _, item := range vol.ConfigMap.Items {
				checkCM(vol.ConfigMap.Name, item.Key, vol.ConfigMap.Optional)
			}
		}
		if vol.Secret != nil {
			checkSec(vol.Secret.SecretName, "", vol.Secret.Optional)
			for _, item := range vol.Secret.Items {
				checkSec(vol.Secret.SecretName, item.Key, vol.Secret.Optional)
			}
		}
		if vol.Projected != nil {
			for _, src := range vol.Projected.Sources {
				if src.ConfigMap != nil {
					checkCM(src.ConfigMap.Name, "", src.ConfigMap.Optional)
				}
				if src.Secret != nil {
					checkSec(src.Secret.Name, "", src.Secret.Optional)
				}
			}
		}
	}

	return descs, rels
}

func containerMemoryLimit(p *corev1.Pod, name string) string {
	for _, c := range p.Spec.Containers {
		if c.Name == name {
			if q, ok := c.Resources.Limits[corev1.ResourceMemory]; ok {
				return q.String()
			}
			return "unset"
		}
	}
	return "unset"
}

func isImagePullReason(reason string) bool {
	return reason == "ImagePullBackOff" || reason == "ErrImagePull" || reason == "InvalidImageName"
}

func probesIdentical(a, b *corev1.Probe) bool {
	if a == nil || b == nil {
		return false
	}
	if a.HTTPGet != nil && b.HTTPGet != nil {
		return a.HTTPGet.Path == b.HTTPGet.Path &&
			a.HTTPGet.Port.String() == b.HTTPGet.Port.String() &&
			a.HTTPGet.Scheme == b.HTTPGet.Scheme
	}
	if a.TCPSocket != nil && b.TCPSocket != nil {
		return a.TCPSocket.Port.String() == b.TCPSocket.Port.String()
	}
	if a.Exec != nil && b.Exec != nil {
		return strings.Join(a.Exec.Command, "\x00") == strings.Join(b.Exec.Command, "\x00")
	}
	if a.GRPC != nil && b.GRPC != nil {
		sA, sB := "", ""
		if a.GRPC.Service != nil {
			sA = *a.GRPC.Service
		}
		if b.GRPC.Service != nil {
			sB = *b.GRPC.Service
		}
		return a.GRPC.Port == b.GRPC.Port && sA == sB
	}
	return false
}

func checkContainerProbePorts(c *corev1.Container) []string {
	named := make(map[string]bool, len(c.Ports))
	nums := make(map[int32]bool, len(c.Ports))
	for _, p := range c.Ports {
		if p.Name != "" {
			named[p.Name] = true
		}
		if p.ContainerPort > 0 {
			nums[p.ContainerPort] = true
		}
	}
	var issues []string
	check := func(label string, probe *corev1.Probe) {
		if probe == nil {
			return
		}
		checkIntStr := func(portVal string, intVal int32, isStr bool) {
			if isStr && portVal != "" {
				if !named[portVal] {
					issues = append(issues, fmt.Sprintf("%s references undefined named port %q", label, portVal))
				}
			} else if !isStr && intVal > 0 && len(nums) > 0 && !nums[intVal] {
				issues = append(issues, fmt.Sprintf("%s targets port %d which is not in container.ports", label, intVal))
			}
		}
		if probe.HTTPGet != nil {
			checkIntStr(probe.HTTPGet.Port.StrVal, probe.HTTPGet.Port.IntVal, probe.HTTPGet.Port.StrVal != "")
		}
		if probe.TCPSocket != nil {
			checkIntStr(probe.TCPSocket.Port.StrVal, probe.TCPSocket.Port.IntVal, probe.TCPSocket.Port.StrVal != "")
		}
		if probe.GRPC != nil && probe.GRPC.Port > 0 && len(nums) > 0 && !nums[probe.GRPC.Port] {
			issues = append(issues, fmt.Sprintf("%s targets gRPC port %d which is not in container.ports", label, probe.GRPC.Port))
		}
	}
	check("readinessProbe", c.ReadinessProbe)
	check("livenessProbe", c.LivenessProbe)
	check("startupProbe", c.StartupProbe)
	return issues
}
