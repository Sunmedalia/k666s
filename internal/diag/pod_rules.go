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
		Description:     "Detects Pods unable to be scheduled onto any cluster node.",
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
		Description:     "Detects init or main containers stuck in ImagePullBackOff, ErrImagePull, or InvalidImageName.",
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
		Description:     "Detects CreateContainerConfigError, RunContainerError, or invalid container startup configuration.",
		Remediation:     "Verify referenced ConfigMaps, Secrets, volume mounts, and container command/entrypoint.",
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
)

type podAnalyzer struct{}

func (a *podAnalyzer) ID() string { return "pod" }
func (a *podAnalyzer) Description() string {
	return "Checks Pod scheduling, container image pulls, OOMKilled, CrashLoopBackOff, config errors, and readiness"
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
	}
}

func (a *podAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	pods := ac.Index.Snap.Pods
	st := newStatTracker()
	var out []Finding

	enSched := ac.IsRuleEnabled(rulePodScheduling.ID)
	enImg := ac.IsRuleEnabled(rulePodImagePull.ID)
	enOOM := ac.IsRuleEnabled(rulePodOOMKilled.ID)
	enCrash := ac.IsRuleEnabled(rulePodCrashLoop.ID)
	enCfg := ac.IsRuleEnabled(rulePodConfigError.ID)
	enReady := ac.IsRuleEnabled(rulePodNotReadyOrRestarts.ID)

	activePods := 0
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		activePods++
		events := ac.Index.EventsFor("Pod", p.Namespace, p.Name)
		out = append(out, inspectPodRuntime(ac, p, events, enSched, enImg, enOOM, enCrash, enCfg, enReady)...)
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

	// 1. Pending / Scheduling issues
	if enSched && p.Status.Phase == corev1.PodPending {
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
				cause := cond.Message
				if cause == "" {
					cause = latestWarningMessage(events, "FailedScheduling")
				}
				if cause == "" {
					cause = "Pod has not been scheduled to any node"
				}
				f := ac.NewFinding(rulePodScheduling, SeverityCritical, "Pod Scheduling", k8s.KindPods, p.Namespace, p.Name)
				f.Title = "Pending (FailedScheduling)"
				f.RootCause = cause
				f.Suggestion = "Check node CPU/memory capacity, taints/tolerations, nodeSelector, ResourceQuotas, or unbound PVCs"
				f.TUIHint = "Enter: Pod Events & Relations | J: Jump to Related"
				f.Labels = p.Labels
				f.Annotations = p.Annotations
				if cond.Reason != "" {
					f.Evidence = append(f.Evidence, fmt.Sprintf("PodScheduled=False (%s)", cond.Reason))
				}
				out = append(out, f)
				break
			}
		}
	}

	// 2. Init containers stuck or failing (inspect all init containers without early return)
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
			f.RootCause = cs.State.Waiting.Message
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
		out = append(out, f)
	}

	return out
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
