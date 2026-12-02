package rules

import (
	"path"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// HostPathRisk describes a sensitive host filesystem mount risk.
type HostPathRisk struct {
	Severity Severity
	Desc     string
}

var sensitiveHostPaths = map[string]HostPathRisk{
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

// DangerousCapabilities maps Linux capability names (without CAP_ prefix) to escape severity.
var DangerousCapabilities = map[string]Severity{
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

// ClassifyHostPath normalizes a hostPath (including traversal/double-slash cleanup) and checks
// whether it matches a known container-escape or host-secret mount path.
func ClassifyHostPath(p string) (Severity, string, bool) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return SeverityInfo, "", false
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if info, ok := sensitiveHostPaths[cleaned]; ok {
		return info.Severity, info.Desc, true
	}
	for prefix, info := range sensitiveHostPaths {
		if prefix == "/" {
			continue
		}
		if strings.HasPrefix(cleaned, prefix+"/") {
			return info.Severity, info.Desc, true
		}
	}
	return SeverityInfo, "", false
}

// ClassifyCapability checks whether a Linux capability name (with or without CAP_ prefix) is dangerous.
func ClassifyCapability(capName string) (Severity, string, bool) {
	upper := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(capName), "CAP_"))
	sev, ok := DangerousCapabilities[upper]
	return sev, upper, ok
}

// PodEscapeProfile summarizes runtime container-escape vectors present on a Pod (RBAC-015).
type PodEscapeProfile struct {
	CanEscape      bool
	Severity       Severity
	Weight         int      // 1 for trivial escape (privileged / socket / root mount), 2 for hostPID / caps
	Vectors        []string // concise human-readable reasons
	HasPrivileged  bool
	HasHostPID     bool
	HasHostNetwork bool
	HasHostPath    bool
	HasDangerCaps  bool
}

// AnalyzePodEscape inspects a Pod's security context, host namespaces, and hostPath volumes.
func AnalyzePodEscape(p *corev1.Pod) PodEscapeProfile {
	prof := PodEscapeProfile{
		Severity: SeverityInfo,
		Weight:   2,
	}
	if p == nil {
		return prof
	}
	addVec := func(sev Severity, weight int, vec string) {
		prof.CanEscape = true
		prof.Vectors = append(prof.Vectors, vec)
		if sev < prof.Severity {
			prof.Severity = sev
		}
		if weight < prof.Weight {
			prof.Weight = weight
		}
	}

	if p.Spec.HostPID {
		prof.HasHostPID = true
		addVec(SeverityCritical, 2, "hostPID=true")
	}
	if p.Spec.HostNetwork {
		prof.HasHostNetwork = true
	}
	for _, vol := range p.Spec.Volumes {
		if vol.HostPath == nil {
			continue
		}
		if sev, _, risky := ClassifyHostPath(vol.HostPath.Path); risky && sev <= SeverityHigh {
			prof.HasHostPath = true
			w := 2
			if sev == SeverityCritical {
				w = 1
			}
			addVec(sev, w, "hostPath:"+vol.HostPath.Path)
		}
	}

	checkSC := func(cname string, sc *corev1.SecurityContext) {
		if sc == nil {
			return
		}
		if sc.Privileged != nil && *sc.Privileged {
			prof.HasPrivileged = true
			addVec(SeverityCritical, 1, "privileged("+cname+")")
		}
		if sc.Capabilities != nil {
			for _, capName := range sc.Capabilities.Add {
				if sev, upper, bad := ClassifyCapability(string(capName)); bad && sev == SeverityCritical {
					prof.HasDangerCaps = true
					addVec(SeverityCritical, 1, "cap:"+upper+"("+cname+")")
				}
			}
		}
	}
	for _, c := range p.Spec.InitContainers {
		checkSC(c.Name, c.SecurityContext)
	}
	for _, c := range p.Spec.Containers {
		checkSC(c.Name, c.SecurityContext)
	}
	for _, ec := range p.Spec.EphemeralContainers {
		checkSC(ec.Name, ec.SecurityContext)
	}

	return prof
}

// CloudIAMAnnotation holds a detected cloud workload identity binding on a ServiceAccount (RBAC-016).
type CloudIAMAnnotation struct {
	Provider string // "AWS", "GCP", "Azure"
	Key      string
	Identity string
}

// DetectCloudIAMAnnotations inspects ServiceAccount annotations for EKS IRSA, GKE Workload Identity,
// or AKS Workload Identity without any cloud SDK dependency.
func DetectCloudIAMAnnotations(annotations map[string]string) []CloudIAMAnnotation {
	if len(annotations) == 0 {
		return nil
	}
	var out []CloudIAMAnnotation
	if arn := strings.TrimSpace(annotations["eks.amazonaws.com/role-arn"]); arn != "" {
		out = append(out, CloudIAMAnnotation{Provider: "AWS", Key: "eks.amazonaws.com/role-arn", Identity: arn})
	}
	if gsa := strings.TrimSpace(annotations["iam.gke.io/gcp-service-account"]); gsa != "" {
		out = append(out, CloudIAMAnnotation{Provider: "GCP", Key: "iam.gke.io/gcp-service-account", Identity: gsa})
	}
	if cid := strings.TrimSpace(annotations["azure.workload.identity/client-id"]); cid != "" {
		out = append(out, CloudIAMAnnotation{Provider: "Azure", Key: "azure.workload.identity/client-id", Identity: cid})
	}
	return out
}
