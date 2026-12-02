package diag

import (
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

func analyzePods(pods []corev1.Pod, evIndex map[string][]corev1.Event) []Finding {
	var out []Finding
	for _, p := range pods {
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		events := evIndex["Pod/"+p.Namespace+"/"+p.Name]
		out = append(out, inspectPod(&p, events)...)
	}
	return out
}

func inspectPod(p *corev1.Pod, events []corev1.Event) []Finding {
	var out []Finding

	// 1. Pending / Scheduling issues
	if p.Status.Phase == corev1.PodPending {
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
				cause := cond.Message
				if cause == "" {
					cause = latestWarningMessage(events, "FailedScheduling")
				}
				if cause == "" {
					cause = "Pod has not been scheduled to any node"
				}
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "Pod Scheduling",
					Kind:       k8s.KindPods,
					Namespace:  p.Namespace,
					Name:       p.Name,
					Title:      "Pending (FailedScheduling)",
					RootCause:  cause,
					Suggestion: "Check node CPU/memory capacity, taints/tolerations, nodeSelector, or unbound PVCs",
				})
				return out
			}
		}
	}

	// 2. Init containers stuck or failing
	for _, ic := range p.Status.InitContainerStatuses {
		if ic.State.Waiting != nil && isImagePullReason(ic.State.Waiting.Reason) {
			cause := ic.State.Waiting.Message
			if evMsg := latestWarningMessage(events, "Failed"); evMsg != "" {
				cause = evMsg
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "Image Pull",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("Init:%s (%s)", ic.State.Waiting.Reason, ic.Name),
				RootCause:  fmt.Sprintf("Init container %s failed to pull %s: %s", ic.Name, ic.Image, cause),
				Suggestion: "Verify image repository/tag, node DNS/registry access, or imagePullSecrets",
			})
			return out
		}
		if ic.State.Terminated != nil && ic.State.Terminated.ExitCode != 0 {
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "Init Failed",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("Init Failed (ExitCode %d)", ic.State.Terminated.ExitCode),
				RootCause:  fmt.Sprintf("Init container %s exited abnormally: reason=%s %s", ic.Name, ic.State.Terminated.Reason, strings.TrimSpace(ic.State.Terminated.Message)),
				Suggestion: "Press 'l' and switch to the init container to inspect logs",
			})
			return out
		}
	}

	// 3. Regular containers
	for _, cs := range p.Status.ContainerStatuses {
		isHealthyNow := cs.State.Running != nil && cs.Ready

		// OOMKilled (distinguish confirmed OOMKilled vs generic SIGKILL / stale historical restarts)
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "OOMKilled",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("OOMKilled (%s, restarts=%d)", cs.Name, cs.RestartCount),
				RootCause:  fmt.Sprintf("Container %s exceeded memory limit and was killed by kernel (ExitCode %d)", cs.Name, cs.State.Terminated.ExitCode),
				Suggestion: "Increase resources.limits.memory or press 'l' then 'p' to check previous logs for memory leaks",
			})
			continue
		}
		if last := cs.LastTerminationState.Terminated; last != nil && last.Reason == "OOMKilled" {
			// If container is currently Running & Ready, only warn if OOM happened recently (<1h);
			// if container is not healthy (e.g. CrashLoopBackOff), report Critical.
			recentOOM := last.FinishedAt.IsZero() || time.Since(last.FinishedAt.Time) <= time.Hour
			if !isHealthyNow {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "OOMKilled",
					Kind:       k8s.KindPods,
					Namespace:  p.Namespace,
					Name:       p.Name,
					Title:      fmt.Sprintf("OOMKilled (%s, restarts=%d)", cs.Name, cs.RestartCount),
					RootCause:  fmt.Sprintf("Container %s exceeded memory limit and was killed by kernel (ExitCode %d)", cs.Name, last.ExitCode),
					Suggestion: "Increase resources.limits.memory or press 'l' then 'p' to check previous logs for memory leaks",
				})
				continue
			} else if recentOOM {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "OOMKilled",
					Kind:       k8s.KindPods,
					Namespace:  p.Namespace,
					Name:       p.Name,
					Title:      fmt.Sprintf("Recent OOMKilled (%s, restarts=%d)", cs.Name, cs.RestartCount),
					RootCause:  fmt.Sprintf("Container %s was recently OOMKilled (ExitCode %d) and has recovered", cs.Name, last.ExitCode),
					Suggestion: "Review memory usage headroom and press 'l' then 'p' to inspect previous crash logs",
				})
				continue
			}
		}

		// ImagePullBackOff / ErrImagePull
		if cs.State.Waiting != nil && isImagePullReason(cs.State.Waiting.Reason) {
			cause := cs.State.Waiting.Message
			if evMsg := latestWarningMessage(events, "Failed"); evMsg != "" {
				cause = evMsg
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "Image Pull",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("%s (%s)", cs.State.Waiting.Reason, cs.Name),
				RootCause:  fmt.Sprintf("Failed to pull image %s: %s", cs.Image, cause),
				Suggestion: "Verify image name/tag, node DNS/registry connectivity, and imagePullSecrets",
			})
			continue
		}

		// CrashLoopBackOff
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			lastInfo := "Container repeatedly exits after startup"
			if cs.LastTerminationState.Terminated != nil {
				t := cs.LastTerminationState.Terminated
				lastInfo = fmt.Sprintf("Last exit code %d (Reason: %s) %s", t.ExitCode, t.Reason, strings.TrimSpace(t.Message))
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "CrashLoop",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("CrashLoopBackOff (%s, restarts=%d)", cs.Name, cs.RestartCount),
				RootCause:  strings.TrimSpace(lastInfo),
				Suggestion: "Press 'l' to open logs then press 'p' for previous crash logs (--previous)",
			})
			continue
		}

		// CreateContainerConfigError / CreateContainerError / RunContainerError
		if cs.State.Waiting != nil && (strings.Contains(cs.State.Waiting.Reason, "Error") || strings.Contains(cs.State.Waiting.Reason, "Invalid")) {
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "Container Config",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("%s (%s)", cs.State.Waiting.Reason, cs.Name),
				RootCause:  cs.State.Waiting.Message,
				Suggestion: "Verify referenced ConfigMaps, Secrets, volume mounts, and command arguments",
			})
			continue
		}

		// Terminated with non-zero exit code
		if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
			cause := fmt.Sprintf("Container %s terminated abnormally (Reason: %s, ExitCode %d)", cs.Name, cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
			if msg := strings.TrimSpace(cs.State.Terminated.Message); msg != "" {
				cause += ": " + msg
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "Container Error",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("%s (ExitCode %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode),
				RootCause:  cause,
				Suggestion: "Press 'l' to inspect container logs for the failure cause",
			})
			continue
		}

		// Running but not ready
		if cs.State.Running != nil && !cs.Ready {
			cause := latestWarningMessage(events, "Unhealthy")
			if cause == "" {
				cause = fmt.Sprintf("Container %s is running but readiness probe has not succeeded", cs.Name)
			}
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "Probe NotReady",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("NotReady (%s)", cs.Name),
				RootCause:  cause,
				Suggestion: "Check readinessProbe port/path and startup time; press 'l' to inspect logs",
			})
			continue
		}

		// High restart count while running
		if cs.RestartCount >= 3 {
			last := ""
			if cs.LastTerminationState.Terminated != nil {
				last = fmt.Sprintf(" (last: %s, ExitCode %d)", cs.LastTerminationState.Terminated.Reason, cs.LastTerminationState.Terminated.ExitCode)
			}
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "High Restarts",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("Container %s restarted %d times", cs.Name, cs.RestartCount),
				RootCause:  fmt.Sprintf("Container has stability issues%s", last),
				Suggestion: "Press 'l' then 'p' to check previous logs and review livenessProbe/limits",
			})
		}
	}

	// Failed pod phase with no container statuses (e.g. Evicted)
	if len(out) == 0 && p.Status.Phase == corev1.PodFailed {
		out = append(out, Finding{
			Severity:   SeverityCritical,
			Category:   "Pod Failed",
			Kind:       k8s.KindPods,
			Namespace:  p.Namespace,
			Name:       p.Name,
			Title:      fmt.Sprintf("Failed (%s)", p.Status.Reason),
			RootCause:  p.Status.Message,
			Suggestion: "If Evicted, check node disk/memory pressure and clean up failed pods",
		})
	}

	return out
}

func isImagePullReason(reason string) bool {
	return reason == "ImagePullBackOff" || reason == "ErrImagePull" || reason == "InvalidImageName"
}
