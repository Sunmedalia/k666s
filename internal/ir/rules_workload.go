package ir

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

var (
	rawIPImageRe = regexp.MustCompile(`^(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/`)
	suspiciousCmdPatterns = []struct {
		pattern *regexp.Regexp
		label   string
		mitre   string
		sev     Severity
	}{
		{regexp.MustCompile(`(?i)(curl|wget)\s+[^|]+\|\s*(ba)?sh`), "Download-and-execute pipe (curl/wget | sh)", "T1059.004 Unix Shell", SeverityCritical},
		{regexp.MustCompile(`(?i)/dev/tcp/|nc\s+-[a-z]*e|ncat\s+-[a-z]*e|bash\s+-i\s+>&|mkfifo\s+/tmp`), "Reverse shell command pattern", "T1059.004 Unix Shell", SeverityCritical},
		{regexp.MustCompile(`(?i)xmrig|stratum\+tcp|kdevtmpfsi|kinsing|minerd|cpuminer|cryptonight`), "Cryptominer indicator in command/args", "T1496 Resource Hijacking", SeverityCritical},
		{regexp.MustCompile(`(?i)base64\s+-d.*\|\s*(ba)?sh|python[23]?\s+-c\s+['"].*socket|perl\s+-e\s+['"].*socket`), "Encoded or scripted reverse-shell execution", "T1027 Obfuscated Execution", SeverityHigh},
		{regexp.MustCompile(`(?i)chmod\s+\+x\s+/(tmp|dev/shm|var/tmp)/`), "Staged executable in temporary directory", "T1105 Ingress Tool Transfer", SeverityHigh},
	}

	sensitiveHostPaths = map[string]struct {
		sev  Severity
		desc string
	}{
		"/":                                   {SeverityCritical, "Full host root filesystem mount"},
		"/etc":                                {SeverityCritical, "Host /etc configuration directory"},
		"/etc/kubernetes":                     {SeverityCritical, "Kubernetes control-plane manifests & PKI"},
		"/root":                               {SeverityCritical, "Host root home directory & SSH keys"},
		"/var/run/docker.sock":                {SeverityCritical, "Docker daemon socket (trivial container escape)"},
		"/run/docker.sock":                    {SeverityCritical, "Docker daemon socket (trivial container escape)"},
		"/run/containerd/containerd.sock":     {SeverityCritical, "containerd runtime socket (container escape)"},
		"/var/run/containerd/containerd.sock": {SeverityCritical, "containerd runtime socket (container escape)"},
		"/var/run/crio/crio.sock":             {SeverityCritical, "CRI-O runtime socket (container escape)"},
		"/proc":                               {SeverityCritical, "Host /proc filesystem"},
		"/sys":                                {SeverityHigh, "Host /sys filesystem"},
		"/var/log":                            {SeverityMedium, "Host /var/log directory (log tampering/token leak)"},
		"/var/lib/kubelet":                    {SeverityHigh, "Kubelet state & pod volumes"},
	}

	dangerousCaps = map[string]Severity{
		"SYS_ADMIN":       SeverityCritical,
		"SYS_PTRACE":      SeverityCritical,
		"SYS_MODULE":      SeverityCritical,
		"DAC_READ_SEARCH": SeverityCritical,
		"ALL":             SeverityCritical,
		"NET_ADMIN":       SeverityHigh,
		"NET_RAW":         SeverityMedium,
		"SYS_RAWIO":       SeverityCritical,
		"DAC_OVERRIDE":    SeverityHigh,
	}

	expectedControlPlaneStaticPrefixes = []string{
		"kube-apiserver-",
		"kube-controller-manager-",
		"kube-scheduler-",
		"etcd-",
	}
)

func analyzeWorkloadsAndPods(snap *k8s.IRSnapshot, highPrivSAs map[string]string) []IRFinding {
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil
	}
	var out []IRFinding
	cluster := snap.ClusterName

	// Index ServiceAccount automountServiceAccountToken defaults
	saAutoMount := make(map[string]bool, len(snap.ServiceAccounts))
	for _, sa := range snap.ServiceAccounts {
		if sa.AutomountServiceAccountToken != nil {
			saAutoMount[sa.Namespace+"/"+sa.Name] = *sa.AutomountServiceAccountToken
		}
	}

	for _, p := range snap.Pods {
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		isKnownSys := isExpectedSystemPod(&p)
		isStatic := isStaticMirrorPod(&p)

		// 1. Rogue Static Pod detection (classic node-level persistence!)
		if isStatic && !isExpectedControlPlaneStaticPod(&p) {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityCritical,
				Category:    "Persistence",
				MITRE:       "T1543 Static Pod Persistence",
				Kind:        k8s.KindPods,
				Namespace:   p.Namespace,
				Name:        p.Name,
				NodeName:    p.Spec.NodeName,
				Title:       "Unexpected Static Pod on node " + p.Spec.NodeName,
				Evidence:    fmt.Sprintf("Mirror pod %s/%s (node=%s, images=%s) is not a standard control-plane static pod", p.Namespace, p.Name, p.Spec.NodeName, joinPodImages(&p)),
				Remediation: fmt.Sprintf("Inspect /etc/kubernetes/manifests on node %s immediately; run 'k666s ir hunt --nodes %s --deep-node'", p.Spec.NodeName, p.Spec.NodeName),
				Timestamp:   p.CreationTimestamp.Time,
			})
		}

		// 2. Naked / Standalone Pods (no OwnerReferences & not static)
		if len(p.OwnerReferences) == 0 && !isStatic && !isSystemNS(p.Namespace) && p.Labels[k8s.LabelIRProbe] != "true" {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityMedium,
				Category:    "SuspiciousWorkload",
				MITRE:       "T1610 Deploy Container",
				Kind:        k8s.KindPods,
				Namespace:   p.Namespace,
				Name:        p.Name,
				NodeName:    p.Spec.NodeName,
				Title:       "Standalone (naked) Pod without controller owner",
				Evidence:    fmt.Sprintf("Pod %s/%s on node %s has no OwnerReferences (images=%s)", p.Namespace, p.Name, p.Spec.NodeName, joinPodImages(&p)),
				Remediation: "Verify who created this ad-hoc Pod; collect evidence before deleting if unauthorized",
				Timestamp:   p.CreationTimestamp.Time,
			})
		}

		// 3. Ephemeral debug containers attached to a Pod
		if len(p.Spec.EphemeralContainers) > 0 {
			var names []string
			for _, ec := range p.Spec.EphemeralContainers {
				names = append(names, fmt.Sprintf("%s(%s)", ec.Name, ec.Image))
			}
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityHigh,
				Category:    "Execution",
				MITRE:       "T1609 Container Admin Command",
				Kind:        k8s.KindPods,
				Namespace:   p.Namespace,
				Name:        p.Name,
				NodeName:    p.Spec.NodeName,
				Title:       "Ephemeral debug container attached",
				Evidence:    fmt.Sprintf("Ephemeral containers: %s", strings.Join(names, ", ")),
				Remediation: "Confirm whether an authorized operator attached kubectl debug; inspect processes & logs",
				Timestamp:   p.CreationTimestamp.Time,
			})
		}

		// 4. Host namespace sharing (hostPID / hostIPC / hostNetwork)
		if !isKnownSys {
			var hostFlags []string
			if p.Spec.HostPID {
				hostFlags = append(hostFlags, "hostPID")
			}
			if p.Spec.HostIPC {
				hostFlags = append(hostFlags, "hostIPC")
			}
			if p.Spec.HostNetwork {
				hostFlags = append(hostFlags, "hostNetwork")
			}
			if len(hostFlags) > 0 {
				sev := SeverityHigh
				if p.Spec.HostPID {
					sev = SeverityCritical
				}
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    sev,
					Category:    "Escape",
					MITRE:       "T1611 Escape to Host",
					Kind:        k8s.KindPods,
					Namespace:   p.Namespace,
					Name:        p.Name,
					NodeName:    p.Spec.NodeName,
					Title:       "Pod shares host namespace (" + strings.Join(hostFlags, ", ") + ")",
					Evidence:    fmt.Sprintf("Pod %s/%s on node %s enables %s", p.Namespace, p.Name, p.Spec.NodeName, strings.Join(hostFlags, "+")),
					Remediation: "Restrict hostPID/hostIPC/hostNetwork via PodSecurity Admission; inspect pod runtime activity",
					Timestamp:   p.CreationTimestamp.Time,
				})
			}
		}

		// 5. Sensitive hostPath mounts
		if !isKnownSys {
			for _, vol := range p.Spec.Volumes {
				if vol.HostPath == nil {
					continue
				}
				if sev, desc, risky := classifyHostPath(vol.HostPath.Path); risky {
					out = append(out, IRFinding{
						Cluster:     cluster,
						Severity:    sev,
						Category:    "Escape",
						MITRE:       "T1611 Escape to Host",
						Kind:        k8s.KindPods,
						Namespace:   p.Namespace,
						Name:        p.Name,
						NodeName:    p.Spec.NodeName,
						Title:       fmt.Sprintf("Sensitive hostPath mount: %s", vol.HostPath.Path),
						Evidence:    fmt.Sprintf("Volume %q mounts host path %q (%s) on node %s", vol.Name, vol.HostPath.Path, desc, p.Spec.NodeName),
						Remediation: "Remove sensitive hostPath volume; verify no files were tampered on node " + p.Spec.NodeName,
						Timestamp:   p.CreationTimestamp.Time,
					})
				}
			}
		}

		// 6. Container-level checks: privileged, dangerous caps, raw-IP images, suspicious command/args
		// Includes init, regular, and ephemeral containers.
		allConts := make([]corev1.Container, 0, len(p.Spec.InitContainers)+len(p.Spec.Containers)+len(p.Spec.EphemeralContainers))
		allConts = append(allConts, p.Spec.InitContainers...)
		allConts = append(allConts, p.Spec.Containers...)
		for _, ec := range p.Spec.EphemeralContainers {
			allConts = append(allConts, corev1.Container{
				Name:            ec.Name,
				Image:           ec.Image,
				Command:         ec.Command,
				Args:            ec.Args,
				SecurityContext: ec.SecurityContext,
			})
		}
		for _, c := range allConts {
			if !isKnownSys && c.SecurityContext != nil {
				if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
					out = append(out, IRFinding{
						Cluster:     cluster,
						Severity:    SeverityCritical,
						Category:    "Escape",
						MITRE:       "T1611 Escape to Host",
						Kind:        k8s.KindPods,
						Namespace:   p.Namespace,
						Name:        p.Name,
						NodeName:    p.Spec.NodeName,
						Title:       fmt.Sprintf("Privileged container (%s)", c.Name),
						Evidence:    fmt.Sprintf("Container %s (image=%s) runs with securityContext.privileged=true on node %s", c.Name, c.Image, p.Spec.NodeName),
						Remediation: "Quarantine Pod if unexpected ('Q') and audit node " + p.Spec.NodeName + " for host escape",
						Timestamp:   p.CreationTimestamp.Time,
					})
				}
				if c.SecurityContext.Capabilities != nil {
					var badCaps []string
					maxSev := SeverityLow
					for _, capName := range c.SecurityContext.Capabilities.Add {
						upper := strings.ToUpper(strings.TrimPrefix(string(capName), "CAP_"))
						if sev, ok := dangerousCaps[upper]; ok {
							badCaps = append(badCaps, upper)
							if sev < maxSev {
								maxSev = sev
							}
						}
					}
					if len(badCaps) > 0 {
						out = append(out, IRFinding{
							Cluster:     cluster,
							Severity:    maxSev,
							Category:    "Escape",
							MITRE:       "T1611 Escape to Host",
							Kind:        k8s.KindPods,
							Namespace:   p.Namespace,
							Name:        p.Name,
							NodeName:    p.Spec.NodeName,
							Title:       fmt.Sprintf("Dangerous Linux capabilities (%s)", strings.Join(badCaps, ",")),
							Evidence:    fmt.Sprintf("Container %s adds capabilities [%s]", c.Name, strings.Join(badCaps, ", ")),
							Remediation: "Drop ALL capabilities and grant only minimal required capabilities",
							Timestamp:   p.CreationTimestamp.Time,
						})
					}
				}
			}

			// Raw IP registry image check (applies to ALL pods!)
			if rawIPImageRe.MatchString(c.Image) {
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    SeverityHigh,
					Category:    "SuspiciousWorkload",
					MITRE:       "T1525 Implant Internal Image",
					Kind:        k8s.KindPods,
					Namespace:   p.Namespace,
					Name:        p.Name,
					NodeName:    p.Spec.NodeName,
					Title:       "Container image pulled from raw IP registry",
					Evidence:    fmt.Sprintf("Container %s uses raw-IP image %q", c.Name, c.Image),
					Remediation: "Verify image provenance and digest; block untrusted registries via admission policy",
					Timestamp:   p.CreationTimestamp.Time,
				})
			}

			// Command / Args / Env intrusion signature check (applies to ALL pods!)
			cmdStr := strings.TrimSpace(strings.Join(append(append([]string{}, c.Command...), c.Args...), " "))
			if cmdStr != "" {
				for _, pat := range suspiciousCmdPatterns {
					if pat.pattern.MatchString(cmdStr) {
						out = append(out, IRFinding{
							Cluster:     cluster,
							Severity:    pat.sev,
							Category:    "Execution",
							MITRE:       pat.mitre,
							Kind:        k8s.KindPods,
							Namespace:   p.Namespace,
							Name:        p.Name,
							NodeName:    p.Spec.NodeName,
							Title:       pat.label,
							Evidence:    fmt.Sprintf("Container %s cmd/args: %s", c.Name, truncateEvidence(cmdStr, 180)),
							Remediation: "Collect evidence ('B'), quarantine Pod ('Q'), and run Live Hunt ('H') for lateral movement",
							Timestamp:   p.CreationTimestamp.Time,
						})
						break
					}
				}
			}
		}

		// 7. High-privilege ServiceAccount mounted into non-system Pod
		if !isSystemNS(p.Namespace) {
			saName := p.Spec.ServiceAccountName
			if saName == "" {
				saName = "default"
			}
			automount := true
			if p.Spec.AutomountServiceAccountToken != nil {
				automount = *p.Spec.AutomountServiceAccountToken
			} else if saVal, ok := saAutoMount[p.Namespace+"/"+saName]; ok {
				automount = saVal
			}
			if automount {
				if reason, ok := highPrivSAs[p.Namespace+"/"+saName]; ok {
					out = append(out, IRFinding{
						Cluster:     cluster,
						Severity:    SeverityHigh,
						Category:    "PrivEsc",
						MITRE:       "T1528 Steal Application Access Token",
						Kind:        k8s.KindPods,
						Namespace:   p.Namespace,
						Name:        p.Name,
						NodeName:    p.Spec.NodeName,
						Title:       fmt.Sprintf("Pod mounts high-privilege SA token (%s)", saName),
						Evidence:    fmt.Sprintf("Pod %s/%s automounts SA %s/%s (%s)", p.Namespace, p.Name, p.Namespace, saName, reason),
						Remediation: "Set automountServiceAccountToken: false or scope down the ServiceAccount's RBAC permissions",
						Timestamp:   p.CreationTimestamp.Time,
					})
				}
			}
		}
	}

	return out
}

func classifyHostPath(p string) (Severity, string, bool) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return SeverityInfo, "", false
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if info, ok := sensitiveHostPaths[cleaned]; ok {
		return info.sev, info.desc, true
	}
	for prefix, info := range sensitiveHostPaths {
		if prefix == "/" {
			continue
		}
		if strings.HasPrefix(cleaned, prefix+"/") {
			return info.sev, info.desc, true
		}
	}
	return SeverityInfo, "", false
}

func isStaticMirrorPod(p *corev1.Pod) bool {
	if p.Annotations["kubernetes.io/config.source"] == "file" || p.Annotations["kubernetes.io/config.mirror"] != "" {
		return true
	}
	for _, ref := range p.OwnerReferences {
		if ref.Kind == "Node" {
			return true
		}
	}
	return false
}

func isExpectedControlPlaneStaticPod(p *corev1.Pod) bool {
	if p.Namespace != "kube-system" {
		return false
	}
	for _, pref := range expectedControlPlaneStaticPrefixes {
		if strings.HasPrefix(p.Name, pref) {
			return true
		}
	}
	return false
}

func isExpectedSystemPod(p *corev1.Pod) bool {
	if p.Labels[k8s.LabelIRProbe] == "true" {
		return true
	}
	if !isSystemNS(p.Namespace) {
		return false
	}
	if isStaticMirrorPod(p) {
		return isExpectedControlPlaneStaticPod(p)
	}
	// Require controller ownership for non-static system pods so an attacker's naked pod
	// named "coredns-backdoor" in kube-system cannot bypass escape detection.
	if len(p.OwnerReferences) == 0 {
		return false
	}
	for _, pref := range []string{
		"kube-apiserver-", "kube-controller-manager-", "kube-scheduler-", "etcd-",
		"kube-proxy-", "coredns-", "kube-flannel-", "calico-", "cilium-", "metrics-server-",
	} {
		if strings.HasPrefix(p.Name, pref) {
			return true
		}
	}
	return false
}

func isSystemNS(ns string) bool {
	return k8s.IsSystemNamespace(ns)
}

func joinPodImages(p *corev1.Pod) string {
	var imgs []string
	for _, c := range p.Spec.Containers {
		imgs = append(imgs, c.Image)
	}
	return strings.Join(imgs, ", ")
}

func truncateEvidence(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	rs := []rune(s)
	if len(rs) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(rs[:maxLen])
	}
	return string(rs[:maxLen-3]) + "..."
}
