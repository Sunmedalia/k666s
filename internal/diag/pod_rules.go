package diag

import (
	"fmt"
	"strings"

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
		podIssues := inspectPod(&p, events)
		out = append(out, podIssues...)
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
					cause = "Pod 尚未被调度到任何节点"
				}
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "Pod 调度失败",
					Kind:       k8s.KindPods,
					Namespace:  p.Namespace,
					Name:       p.Name,
					Title:      "Pending (FailedScheduling)",
					RootCause:  cause,
					Suggestion: "检查节点剩余 CPU/内存资源、污点容忍(Taints/Tolerations)、NodeSelector 或 PVC 绑定状态",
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
				Category:   "镜像拉取失败",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("Init:%s (%s)", ic.State.Waiting.Reason, ic.Name),
				RootCause:  fmt.Sprintf("Init 容器 %s 镜像 %s 拉取失败: %s", ic.Name, ic.Image, cause),
				Suggestion: "核对镜像地址与 Tag、检查节点网络/DNS/镜像源，或补充 imagePullSecrets",
			})
			return out
		}
		if ic.State.Terminated != nil && ic.State.Terminated.ExitCode != 0 {
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "Init 容器异常",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("Init 失败 (ExitCode %d)", ic.State.Terminated.ExitCode),
				RootCause:  fmt.Sprintf("Init 容器 %s 异常退出: reason=%s %s", ic.Name, ic.State.Terminated.Reason, ic.State.Terminated.Message),
				Suggestion: "按 l 键切换到 Init 容器查看日志排查前置依赖问题",
			})
			return out
		}
	}

	// 3. Regular containers
	for _, cs := range p.Status.ContainerStatuses {
		// OOMKilled check (either current or last termination)
		if (cs.State.Terminated != nil && (cs.State.Terminated.Reason == "OOMKilled" || cs.State.Terminated.ExitCode == 137)) ||
			(cs.LastTerminationState.Terminated != nil && (cs.LastTerminationState.Terminated.Reason == "OOMKilled" || cs.LastTerminationState.Terminated.ExitCode == 137)) {
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "内存溢出 OOM",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("OOMKilled (%s, 重启 %d 次)", cs.Name, cs.RestartCount),
				RootCause:  fmt.Sprintf("容器 %s 触发内存上限被内核强杀 (ExitCode 137)", cs.Name),
				Suggestion: "调大容器 resources.limits.memory，或按 l + p 查看上次崩溃前日志排查内存泄漏",
			})
			continue
		}

		// ImagePullBackOff / ErrImagePull
		if cs.State.Waiting != nil && isImagePullReason(cs.State.Waiting.Reason) {
			cause := cs.State.Waiting.Message
			if evMsg := latestWarningMessage(events, "Failed"); evMsg != "" {
				cause = evMsg
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "镜像拉取失败",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("%s (%s)", cs.State.Waiting.Reason, cs.Name),
				RootCause:  fmt.Sprintf("镜像 %s 拉取失败: %s", cs.Image, cause),
				Suggestion: "检查镜像名与 Tag 是否存在、节点 DNS/镜像仓库连通性以及 imagePullSecrets 配置",
			})
			continue
		}

		// CrashLoopBackOff
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			lastInfo := "应用启动后持续退出"
			if cs.LastTerminationState.Terminated != nil {
				t := cs.LastTerminationState.Terminated
				lastInfo = fmt.Sprintf("上次退出码 %d (Reason: %s) %s", t.ExitCode, t.Reason, strings.TrimSpace(t.Message))
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "容器崩溃循环",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("CrashLoopBackOff (%s, 重启 %d 次)", cs.Name, cs.RestartCount),
				RootCause:  lastInfo,
				Suggestion: "选中此项按 l 打开日志后按 p 查看崩溃前日志 (--previous)，排查启动报错或配置缺失",
			})
			continue
		}

		// CreateContainerConfigError / CreateContainerError / RunContainerError
		if cs.State.Waiting != nil && (strings.Contains(cs.State.Waiting.Reason, "Error") || strings.Contains(cs.State.Waiting.Reason, "Invalid")) {
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "容器配置错误",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("%s (%s)", cs.State.Waiting.Reason, cs.Name),
				RootCause:  cs.State.Waiting.Message,
				Suggestion: "检查 Pod 引用的 ConfigMap、Secret、挂载卷或启动命令参数是否正确",
			})
			continue
		}

		// Terminated with non-zero exit code
		if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
			cause := fmt.Sprintf("容器 %s 异常终止 (Reason: %s, ExitCode %d)", cs.Name, cs.State.Terminated.Reason, cs.State.Terminated.ExitCode)
			if msg := strings.TrimSpace(cs.State.Terminated.Message); msg != "" {
				cause += ": " + msg
			}
			out = append(out, Finding{
				Severity:   SeverityCritical,
				Category:   "容器异常退出",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("%s (ExitCode %d)", cs.State.Terminated.Reason, cs.State.Terminated.ExitCode),
				RootCause:  cause,
				Suggestion: "按 l 查看容器日志定位退出原因",
			})
			continue
		}

		// Running but not ready
		if cs.State.Running != nil && !cs.Ready {
			cause := latestWarningMessage(events, "Unhealthy")
			if cause == "" {
				cause = fmt.Sprintf("容器 %s 正在运行但 Readiness 探针未通过", cs.Name)
			}
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "探针未就绪",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("NotReady (%s)", cs.Name),
				RootCause:  cause,
				Suggestion: "检查 ReadinessProbe 端口/路径及应用启动耗时，按 l 查看应用日志",
			})
			continue
		}

		// High restart count while running
		if cs.RestartCount >= 3 {
			last := ""
			if cs.LastTerminationState.Terminated != nil {
				last = fmt.Sprintf("（上次原因: %s, ExitCode %d）", cs.LastTerminationState.Terminated.Reason, cs.LastTerminationState.Terminated.ExitCode)
			}
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "高频重启",
				Kind:       k8s.KindPods,
				Namespace:  p.Namespace,
				Name:       p.Name,
				Title:      fmt.Sprintf("容器 %s 已重启 %d 次", cs.Name, cs.RestartCount),
				RootCause:  fmt.Sprintf("容器存在稳定性隐患%s", last),
				Suggestion: "按 l + p 对比历史日志并检查 Liveness 探针和资源限制",
			})
		}
	}

	// Failed pod phase with no container statuses (e.g. Evicted)
	if len(out) == 0 && p.Status.Phase == corev1.PodFailed {
		out = append(out, Finding{
			Severity:   SeverityCritical,
			Category:   "Pod 失败",
			Kind:       k8s.KindPods,
			Namespace:  p.Namespace,
			Name:       p.Name,
			Title:      fmt.Sprintf("Failed (%s)", p.Status.Reason),
			RootCause:  p.Status.Message,
			Suggestion: "若为 Evicted 请检查节点磁盘/内存压力并清理失效 Pod",
		})
	}

	return out
}

func isImagePullReason(reason string) bool {
	return reason == "ImagePullBackOff" || reason == "ErrImagePull" || reason == "InvalidImageName"
}
