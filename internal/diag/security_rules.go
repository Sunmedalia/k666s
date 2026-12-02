package diag

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

var (
	ruleSecPrivilegedOrHostNS = RuleMeta{
		ID:              "K6D-SEC-001",
		Name:            "Privileged Container or Host Namespace Sharing",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   9,
		MinProfile:      ProfileAudit,
		Description:     "Detects non-system workloads running privileged containers or sharing hostPID, hostIPC, or hostNetwork.",
		Remediation:     "Remove privileged: true and host namespace sharing; run 'k666s ir scan' for threat hunting.",
		RequiredRes:     nil,
	}
	ruleSecRunAsRootOrPrivEsc = RuleMeta{
		ID:              "K6D-SEC-002",
		Name:            "Container Running as Root or Allowing Privilege Escalation",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileAudit,
		Description:     "Detects non-system containers without runAsNonRoot: true (or explicit runAsUser: 0) or without allowPrivilegeEscalation: false.",
		Remediation:     "Set securityContext.runAsNonRoot: true and securityContext.allowPrivilegeEscalation: false.",
		RequiredRes:     nil,
	}
	ruleSecCapabilities = RuleMeta{
		ID:              "K6D-SEC-003",
		Name:            "Insecure Linux Capabilities",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects non-system containers that fail to drop ALL Linux capabilities or explicitly add dangerous capabilities.",
		Remediation:     "Set securityContext.capabilities.drop: [ALL] and add only minimal required capabilities.",
		RequiredRes:     nil,
	}
	ruleSecReadOnlyAndSeccomp = RuleMeta{
		ID:              "K6D-SEC-004",
		Name:            "Missing ReadOnlyRootFilesystem or Seccomp Profile",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileStrict,
		Description:     "Detects containers missing readOnlyRootFilesystem: true or missing RuntimeDefault/Localhost seccompProfile.",
		Remediation:     "Enable readOnlyRootFilesystem: true (mount emptyDir for writable paths) and set seccompProfile.type: RuntimeDefault.",
		RequiredRes:     nil,
	}
	ruleSecImageTagPolicy = RuleMeta{
		ID:              "K6D-SEC-005",
		Name:            "Mutable Image Tag (:latest / Untagged) or Pull Policy",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects container images using :latest or no tag (without digest), or incompatible imagePullPolicy.",
		Remediation:     "Pin container images to immutable semantic version tags or @sha256 digests.",
		RequiredRes:     nil,
	}
)

var dangerousCapabilities = map[string]bool{
	"ALL":             true,
	"SYS_ADMIN":       true,
	"NET_ADMIN":       true,
	"SYS_PTRACE":      true,
	"SYS_MODULE":      true,
	"DAC_OVERRIDE":    true,
	"DAC_READ_SEARCH": true,
	"NET_RAW":         true,
	"SYS_RAWIO":       true,
	"SYS_CHROOT":      true,
	"SETUID":          true,
	"SETGID":          true,
	"BPF":             true,
	"PERFMON":         true,
	"SYS_BOOT":        true,
	"MKNOD":           true,
	"LINUX_IMMUTABLE": true,
}

type securityAnalyzer struct{}

func (a *securityAnalyzer) ID() string { return "security" }
func (a *securityAnalyzer) Description() string {
	return "Checks workload PodSecurityContext hygiene, Linux capabilities, seccomp, and container image tag standards"
}
func (a *securityAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *securityAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResDeployments, ResStatefulSets, ResDaemonSets, ResPods}
}
func (a *securityAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleSecPrivilegedOrHostNS,
		ruleSecRunAsRootOrPrivEsc,
		ruleSecCapabilities,
		ruleSecReadOnlyAndSeccomp,
		ruleSecImageTagPolicy,
	}
}

func (a *securityAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	st := newStatTracker()
	var out []Finding

	en001 := ac.IsRuleEnabled(ruleSecPrivilegedOrHostNS.ID)
	en002 := ac.IsRuleEnabled(ruleSecRunAsRootOrPrivEsc.ID)
	en003 := ac.IsRuleEnabled(ruleSecCapabilities.ID)
	en004 := ac.IsRuleEnabled(ruleSecReadOnlyAndSeccomp.ID)
	en005 := ac.IsRuleEnabled(ruleSecImageTagPolicy.ID)
	if !en001 && !en002 && !en003 && !en004 && !en005 {
		return AnalyzerResult{}, nil
	}

	subjects := collectAuditSubjects(ac, false)
	for _, sub := range subjects {
		if sub.Spec == nil {
			continue
		}
		spec := sub.Spec

		// K6D-SEC-001: Privileged container or hostPID / hostIPC / hostNetwork
		if en001 {
			st.eval(ac, ruleSecPrivilegedOrHostNS, sub.Kind, 1)
			var flags []string
			if spec.HostPID {
				flags = append(flags, "hostPID=true")
			}
			if spec.HostIPC {
				flags = append(flags, "hostIPC=true")
			}
			if spec.HostNetwork {
				flags = append(flags, "hostNetwork=true")
			}
			var privCont string
			for _, c := range allPodSpecContainers(spec) {
				if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
					flags = append(flags, fmt.Sprintf("privileged=true (%s)", c.Name))
					if privCont == "" {
						privCont = c.Name
					}
				}
			}
			if len(flags) > 0 {
				f := ac.NewFinding(ruleSecPrivilegedOrHostNS, SeverityCritical, "Security Privileged", sub.Kind, sub.Namespace, sub.Name)
				f.Container = privCont
				f.Title = "Elevated Host/Privileged Access (" + strings.Join(flags, ", ") + ")"
				f.RootCause = fmt.Sprintf("%s %s/%s runs with elevated host privileges: %s", sub.Kind.DisplayName(), sub.Namespace, sub.Name, strings.Join(flags, ", "))
				f.Suggestion = "Disable privileged mode and host namespaces; run 'k666s ir scan' for forensic threat triage if unexpected"
				f.TUIHint = "0: IR Threat Hunt | y: Inspect SecurityContext"
				f.Labels = sub.Labels
				f.Annotations = sub.Annotations
				f.Evidence = flags
				out = append(out, f)
			}
		}

		podSC := spec.SecurityContext
		podNonRoot := podSC != nil && podSC.RunAsNonRoot != nil && *podSC.RunAsNonRoot
		podRunAsUserZero := podSC != nil && podSC.RunAsUser != nil && *podSC.RunAsUser == 0
		podHasSeccomp := podSC != nil && podSC.SeccompProfile != nil &&
			(podSC.SeccompProfile.Type == corev1.SeccompProfileTypeRuntimeDefault || podSC.SeccompProfile.Type == corev1.SeccompProfileTypeLocalhost)

		for _, c := range allPodSpecContainers(spec) {
			sc := c.SecurityContext

			// K6D-SEC-002: Running as root or allowPrivilegeEscalation not false
			if en002 {
				st.eval(ac, ruleSecRunAsRootOrPrivEsc, sub.Kind, 1)
				var issues []string
				contNonRoot := sc != nil && sc.RunAsNonRoot != nil && *sc.RunAsNonRoot
				contNonZeroUID := sc != nil && sc.RunAsUser != nil && *sc.RunAsUser != 0
				contExplicitRoot := sc != nil && ((sc.RunAsNonRoot != nil && !*sc.RunAsNonRoot) || (sc.RunAsUser != nil && *sc.RunAsUser == 0))
				if contExplicitRoot || (podRunAsUserZero && !contNonRoot && !contNonZeroUID) {
					issues = append(issues, "explicit root UID=0")
				} else if !contNonRoot && !podNonRoot {
					issues = append(issues, "runAsNonRoot not set")
				}
				if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
					issues = append(issues, "allowPrivilegeEscalation != false")
				}
				if len(issues) > 0 {
					f := ac.NewFinding(ruleSecRunAsRootOrPrivEsc, SeverityWarning, "Security Root/PrivEsc", sub.Kind, sub.Namespace, sub.Name)
					f.Container = c.Name
					f.Title = fmt.Sprintf("Root/PrivEsc Risk (%s: %s)", c.Name, strings.Join(issues, ", "))
					f.RootCause = fmt.Sprintf("Container %s lacks non-root / privilege escalation hardening: %s", c.Name, strings.Join(issues, "; "))
					f.Suggestion = "Set securityContext.runAsNonRoot: true and securityContext.allowPrivilegeEscalation: false"
					f.TUIHint = "y: Inspect SecurityContext YAML"
					f.Labels = sub.Labels
					f.Annotations = sub.Annotations
					f.Evidence = issues
					out = append(out, f)
				}
			}

			// K6D-SEC-003: Capabilities drop ALL / dangerous caps
			if en003 {
				st.eval(ac, ruleSecCapabilities, sub.Kind, 1)
				dropsAll := false
				var badAdded []string
				if sc != nil && sc.Capabilities != nil {
					for _, d := range sc.Capabilities.Drop {
						if strings.EqualFold(string(d), "ALL") {
							dropsAll = true
							break
						}
					}
					for _, a := range sc.Capabilities.Add {
						up := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(string(a))), "CAP_")
						if dangerousCapabilities[up] {
							badAdded = append(badAdded, up)
						}
					}
				}
				if !dropsAll || len(badAdded) > 0 {
					var issues []string
					if !dropsAll {
						issues = append(issues, "does not drop ALL capabilities")
					}
					if len(badAdded) > 0 {
						issues = append(issues, "adds dangerous capabilities: "+strings.Join(badAdded, ", "))
					}
					f := ac.NewFinding(ruleSecCapabilities, SeverityWarning, "Security Capabilities", sub.Kind, sub.Namespace, sub.Name)
					f.Container = c.Name
					f.Title = fmt.Sprintf("Capabilities Hardening (%s)", c.Name)
					f.RootCause = fmt.Sprintf("Container %s %s", c.Name, strings.Join(issues, "; "))
					f.Suggestion = "Configure securityContext.capabilities.drop: [\"ALL\"] and avoid dangerous kernel capabilities"
					f.TUIHint = "y: Inspect Capabilities YAML"
					f.Labels = sub.Labels
					f.Annotations = sub.Annotations
					f.Evidence = issues
					out = append(out, f)
				}
			}

			// K6D-SEC-004: readOnlyRootFilesystem + seccompProfile (strict profile)
			if en004 {
				st.eval(ac, ruleSecReadOnlyAndSeccomp, sub.Kind, 1)
				var missing []string
				if sc == nil || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
					missing = append(missing, "readOnlyRootFilesystem!=true")
				}
				contSeccomp := sc != nil && sc.SeccompProfile != nil &&
					(sc.SeccompProfile.Type == corev1.SeccompProfileTypeRuntimeDefault || sc.SeccompProfile.Type == corev1.SeccompProfileTypeLocalhost)
				if !contSeccomp && !podHasSeccomp {
					missing = append(missing, "seccompProfile unset")
				}
				if len(missing) > 0 {
					f := ac.NewFinding(ruleSecReadOnlyAndSeccomp, SeverityInfo, "Security Hardening", sub.Kind, sub.Namespace, sub.Name)
					f.Container = c.Name
					f.Title = fmt.Sprintf("Hardening Baseline (%s: %s)", c.Name, strings.Join(missing, ", "))
					f.RootCause = fmt.Sprintf("Container %s lacks strict container hardening: %s", c.Name, strings.Join(missing, "; "))
					f.Suggestion = "Set readOnlyRootFilesystem: true and seccompProfile.type: RuntimeDefault"
					f.TUIHint = "y: Inspect SecurityContext YAML"
					f.Labels = sub.Labels
					f.Annotations = sub.Annotations
					f.Evidence = missing
					out = append(out, f)
				}
			}

			// K6D-SEC-005: Image tag (:latest / untagged) & pull policy
			if en005 {
				st.eval(ac, ruleSecImageTagPolicy, sub.Kind, 1)
				if issue := checkImageTagAndPolicy(c.Image, c.ImagePullPolicy); issue != "" {
					f := ac.NewFinding(ruleSecImageTagPolicy, SeverityWarning, "Image Policy", sub.Kind, sub.Namespace, sub.Name)
					f.Container = c.Name
					f.Title = fmt.Sprintf("Image Hygiene (%s)", c.Name)
					f.RootCause = fmt.Sprintf("Container %s uses image %q: %s", c.Name, c.Image, issue)
					f.Suggestion = "Pin images to an immutable version tag or @sha256 digest and set imagePullPolicy: IfNotPresent (or Always for mutable tags)"
					f.TUIHint = "Space: Inspect Images | y: YAML"
					f.Labels = sub.Labels
					f.Annotations = sub.Annotations
					f.Evidence = []string{"Image: " + c.Image, "PullPolicy: " + string(c.ImagePullPolicy)}
					out = append(out, f)
				}
			}
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

func allPodSpecContainers(spec *corev1.PodSpec) []corev1.Container {
	out := make([]corev1.Container, 0, len(spec.InitContainers)+len(spec.Containers)+len(spec.EphemeralContainers))
	out = append(out, spec.InitContainers...)
	out = append(out, spec.Containers...)
	for _, ec := range spec.EphemeralContainers {
		out = append(out, corev1.Container{
			Name:            ec.Name,
			Image:           ec.Image,
			ImagePullPolicy: ec.ImagePullPolicy,
			SecurityContext: ec.SecurityContext,
		})
	}
	return out
}

func checkImageTagAndPolicy(image string, policy corev1.PullPolicy) string {
	img := strings.TrimSpace(image)
	if img == "" {
		return ""
	}
	// Digest-pinned images (repo@sha256:...) are immutable.
	if strings.Contains(img, "@sha256:") || strings.Contains(img, "@sha512:") {
		return ""
	}
	// Separate tag after last '/' to avoid mistaking registry port (localhost:5000/app) for a tag.
	lastSlash := strings.LastIndex(img, "/")
	afterSlash := img
	if lastSlash >= 0 {
		afterSlash = img[lastSlash+1:]
	}
	colon := strings.LastIndex(afterSlash, ":")
	if colon < 0 {
		return "image has no explicit tag (defaults to mutable :latest)"
	}
	tag := afterSlash[colon+1:]
	if tag == "" || tag == "latest" {
		if policy == corev1.PullNever {
			return "image uses mutable :latest tag with imagePullPolicy=Never"
		}
		return "image uses mutable :latest tag (unreproducible rollouts)"
	}
	return ""
}
