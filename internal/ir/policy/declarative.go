package policy

import (
	"fmt"
	"regexp"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

type cmdSignature struct {
	re    *regexp.Regexp
	label string
	mitre string
	sev   string
}

var builtinCmdSignatures = []cmdSignature{
	{regexp.MustCompile(`(?i)(curl|wget)\s+[^|]+\|\s*(ba)?sh`), "Download-and-execute pipe (curl/wget | sh)", "T1059.004 Unix Shell", "CRITICAL"},
	{regexp.MustCompile(`(?i)/dev/tcp/|nc\s+-[a-z]*e|ncat\s+-[a-z]*e|bash\s+-i\s+>&|mkfifo\s+/tmp`), "Reverse shell command pattern", "T1059.004 Unix Shell", "CRITICAL"},
	{regexp.MustCompile(`(?i)xmrig|stratum\+tcp|kdevtmpfsi|kinsing|minerd|cpuminer|cryptonight`), "Cryptominer indicator in command/args", "T1496 Resource Hijacking", "CRITICAL"},
	{regexp.MustCompile(`(?i)base64\s+-d.*\|\s*(ba)?sh|python[23]?\s+-c\s+['"].*socket|perl\s+-e\s+['"].*socket`), "Encoded or scripted reverse-shell execution", "T1027 Obfuscated Execution", "HIGH"},
	{regexp.MustCompile(`(?i)chmod\s+\+x\s+/(tmp|dev/shm|var/tmp)/`), "Staged executable in temporary directory", "T1105 Ingress Tool Transfer", "HIGH"},
}

// DeclarativeEvaluator evaluates YAML declarative matchers and high-precision built-in checks.
type DeclarativeEvaluator struct{}

func NewDeclarativeEvaluator() *DeclarativeEvaluator {
	return &DeclarativeEvaluator{}
}

func (d *DeclarativeEvaluator) Name() string { return "declarative" }

func (d *DeclarativeEvaluator) Supports(rule *SecurityRule) bool {
	if rule == nil {
		return false
	}
	return rule.EffectiveEngine() == "declarative" && rule.Spec.Match.Declarative != nil
}

func (d *DeclarativeEvaluator) Compile(rule *SecurityRule) error {
	if rule == nil {
		return fmt.Errorf("declarative rule is nil")
	}
	if rule.Spec.Match.Declarative == nil {
		return fmt.Errorf("declarative rule %q missing declarative matcher", rule.Metadata.ID)
	}
	return validateDeclarativeMatcher(rule.Spec.Match.Declarative)
}

func validateDeclarativeMatcher(m *DeclarativeMatcher) error {
	if m == nil {
		return fmt.Errorf("nil declarative matcher")
	}
	if m.Regex != "" {
		if _, err := getCachedRegex(m.Regex); err != nil {
			return fmt.Errorf("invalid regex %q: %w", m.Regex, err)
		}
	}
	if m.BuiltinCheck != "" {
		if _, ok := knownBuiltinChecks[m.BuiltinCheck]; !ok {
			return fmt.Errorf("unknown builtinCheck %q", m.BuiltinCheck)
		}
		return nil
	}
	if m.AnyContainer != nil {
		if err := validateDeclarativeMatcher(m.AnyContainer); err != nil {
			return err
		}
	}
	if m.AnyVolume != nil {
		if err := validateDeclarativeMatcher(m.AnyVolume); err != nil {
			return err
		}
	}
	for _, sub := range m.AllOf {
		if err := validateDeclarativeMatcher(sub); err != nil {
			return err
		}
	}
	for _, sub := range m.AnyOf {
		if err := validateDeclarativeMatcher(sub); err != nil {
			return err
		}
	}
	if m.Not != nil {
		if err := validateDeclarativeMatcher(m.Not); err != nil {
			return err
		}
	}
	return nil
}

var knownBuiltinChecks = map[string]bool{
	"pod_rogue_static":          true,
	"pod_naked":                 true,
	"pod_ephemeral_containers":  true,
	"pod_host_namespaces":       true,
	"pod_sensitive_hostpath":    true,
	"pod_privileged_container":  true,
	"pod_dangerous_caps":        true,
	"pod_raw_ip_image":          true,
	"pod_suspicious_cmd_or_env": true,
	"pod_hardcoded_secret_env":  true,
	"pod_high_priv_sa":          true,
	"rbac_anonymous_binding":    true,
	"rbac_cluster_admin_tamper": true,
	"rbac_high_priv_binding":    true,
	"rbac_indirect_privesc":     true,
	"rbac_aggregated_role":      true,
	"webhook_audit":             true,
	"cronjob_risk":              true,
	"daemonset_risk":            true,
	"service_external_ips":      true,
	"service_exposed":           true,
	"ingress_no_tls":            true,
	"namespace_no_netpol":       true,
}

func (d *DeclarativeEvaluator) Evaluate(rule *SecurityRule, input *EvalInput) ([]RuleMatchResult, error) {
	if rule == nil || input == nil || rule.Spec.Match.Declarative == nil {
		return nil, nil
	}
	m := rule.Spec.Match.Declarative
	if m.BuiltinCheck != "" {
		return evalBuiltinCheck(m.BuiltinCheck, rule, input), nil
	}
	if evalGenericMatcher(m, input.Object) {
		target := input.Name
		if input.Namespace != "" {
			target = input.Namespace + "/" + input.Name
		}
		ev := fmt.Sprintf("%s %s matched declarative rule %s (%s)", input.Kind, target, rule.Metadata.ID, rule.Metadata.Title)
		return []RuleMatchResult{{Matched: true, Evidence: ev, Confidence: rule.Metadata.Confidence}}, nil
	}
	return nil, nil
}

func evalGenericMatcher(m *DeclarativeMatcher, obj map[string]any) bool {
	if m == nil {
		return false
	}
	// Evaluate ALL populated clauses with strict AND semantics (never short-circuit-return true on the first clause).
	hasClause := false

	if len(m.AllOf) > 0 {
		hasClause = true
		for _, sub := range m.AllOf {
			if !evalGenericMatcher(sub, obj) {
				return false
			}
		}
	}
	if len(m.AnyOf) > 0 {
		hasClause = true
		matched := false
		for _, sub := range m.AnyOf {
			if evalGenericMatcher(sub, obj) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if m.Not != nil {
		hasClause = true
		if evalGenericMatcher(m.Not, obj) {
			return false
		}
	}
	if m.AnyContainer != nil {
		hasClause = true
		ps := findPodSpecMap(obj)
		if ps == nil {
			return false
		}
		matched := false
		for _, f := range []string{"initContainers", "containers", "ephemeralContainers"} {
			for _, rawC := range extractSlice(ps[f]) {
				if cm := extractMap(rawC); cm != nil && evalGenericMatcher(m.AnyContainer, cm) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	if m.AnyVolume != nil {
		hasClause = true
		ps := findPodSpecMap(obj)
		if ps == nil {
			return false
		}
		matched := false
		for _, rawV := range extractSlice(ps["volumes"]) {
			if vm := extractMap(rawV); vm != nil && evalGenericMatcher(m.AnyVolume, vm) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if m.Field != "" {
		hasClause = true
		val, found := lookupFieldPath(obj, m.Field)
		hasValueOp := m.Equals != nil || m.NotEquals != nil || m.Contains != "" || m.Regex != "" || len(m.In) > 0
		if m.Exists != nil {
			if found != *m.Exists {
				return false
			}
			if !*m.Exists && !hasValueOp {
				return true
			}
		}
		if !found {
			return false
		}
		if m.Equals != nil && fmt.Sprintf("%v", val) != fmt.Sprintf("%v", m.Equals) {
			return false
		}
		if m.NotEquals != nil && fmt.Sprintf("%v", val) == fmt.Sprintf("%v", m.NotEquals) {
			return false
		}
		if m.Contains != "" && !strings.Contains(fmt.Sprintf("%v", val), m.Contains) {
			return false
		}
		if m.Regex != "" {
			re, err := getCachedRegex(m.Regex)
			if err != nil || !re.MatchString(fmt.Sprintf("%v", val)) {
				return false
			}
		}
		if len(m.In) > 0 {
			s := fmt.Sprintf("%v", val)
			inMatch := false
			for _, candidate := range m.In {
				if s == candidate {
					inMatch = true
					break
				}
			}
			if !inMatch {
				return false
			}
		}
	}
	return hasClause
}

func lookupFieldPath(obj map[string]any, fieldPath string) (any, bool) {
	if obj == nil || fieldPath == "" {
		return nil, false
	}
	parts := strings.Split(fieldPath, ".")
	var cur any = obj
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[p]
		if !exists || next == nil {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func evalBuiltinCheck(check string, rule *SecurityRule, input *EvalInput) []RuleMatchResult {
	switch check {
	case "pod_rogue_static":
		return checkPodRogueStatic(input)
	case "pod_naked":
		return checkPodNaked(input)
	case "pod_ephemeral_containers":
		return checkPodEphemeralContainers(input)
	case "pod_host_namespaces":
		return checkPodHostNamespaces(input)
	case "pod_sensitive_hostpath":
		return checkPodSensitiveHostPath(input)
	case "pod_privileged_container":
		return checkPodPrivilegedContainer(input)
	case "pod_dangerous_caps":
		return checkPodDangerousCaps(input)
	case "pod_raw_ip_image":
		return checkPodRawIPImage(input)
	case "pod_suspicious_cmd_or_env":
		return checkPodSuspiciousCmdOrEnv(input)
	case "pod_hardcoded_secret_env":
		return checkPodHardcodedSecretEnv(input)
	case "pod_high_priv_sa":
		return checkPodHighPrivSA(input)
	case "rbac_anonymous_binding":
		return checkRBACAnonymousBinding(input)
	case "rbac_cluster_admin_tamper":
		return checkRBACClusterAdminTamper(input)
	case "rbac_high_priv_binding":
		return checkRBACHighPrivBinding(input)
	case "rbac_indirect_privesc":
		return checkRBACIndirectPrivEsc(input)
	case "rbac_aggregated_role":
		return checkRBACAggregatedRole(input)
	case "webhook_audit":
		return checkWebhookAudit(input)
	case "cronjob_risk":
		return checkCronJobRisk(input)
	case "daemonset_risk":
		return checkDaemonSetRisk(input)
	case "service_external_ips":
		return checkServiceExternalIPs(input)
	case "service_exposed":
		return checkServiceExposed(input)
	case "ingress_no_tls":
		return checkIngressNoTLS(input)
	case "namespace_no_netpol":
		return checkNamespaceNoNetPol(input)
	default:
		return nil
	}
}

func allPodContainers(p *corev1.Pod) []corev1.Container {
	all := make([]corev1.Container, 0, len(p.Spec.InitContainers)+len(p.Spec.Containers)+len(p.Spec.EphemeralContainers))
	all = append(all, p.Spec.InitContainers...)
	all = append(all, p.Spec.Containers...)
	for _, ec := range p.Spec.EphemeralContainers {
		all = append(all, corev1.Container{
			Name:            ec.Name,
			Image:           ec.Image,
			Command:         ec.Command,
			Args:            ec.Args,
			Env:             ec.Env,
			SecurityContext: ec.SecurityContext,
		})
	}
	return all
}

func joinPodImages(p *corev1.Pod) string {
	imgs := make([]string, 0, len(p.Spec.Containers))
	for _, c := range p.Spec.Containers {
		imgs = append(imgs, c.Image)
	}
	return strings.Join(imgs, ", ")
}

// IsStaticMirrorPod reports whether a Pod is a kubelet static mirror pod.
func IsStaticMirrorPod(p *corev1.Pod) bool {
	if p == nil {
		return false
	}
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

// IsExpectedControlPlaneStaticPod reports whether a static pod matches standard control-plane components.
func IsExpectedControlPlaneStaticPod(p *corev1.Pod) bool {
	if p == nil || p.Namespace != "kube-system" {
		return false
	}
	for _, pref := range ExpectedControlPlaneStaticPrefixes {
		if strings.HasPrefix(p.Name, pref) {
			return true
		}
	}
	return false
}

// IsExpectedSystemPod reports whether a Pod is a standard controller-managed cluster infrastructure component.
func IsExpectedSystemPod(p *corev1.Pod) bool {
	if p == nil {
		return false
	}
	if p.Labels[k8s.LabelIRProbe] == "true" {
		return true
	}
	if !k8s.IsSystemNamespace(p.Namespace) {
		return false
	}
	if IsStaticMirrorPod(p) {
		return IsExpectedControlPlaneStaticPod(p)
	}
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

func checkPodRogueStatic(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded {
		return nil
	}
	if IsStaticMirrorPod(p) && !IsExpectedControlPlaneStaticPod(p) {
		return []RuleMatchResult{{
			Matched:     true,
			Severity:    "CRITICAL",
			Title:       "Unexpected Static Pod on node " + p.Spec.NodeName,
			Evidence:    fmt.Sprintf("Mirror pod %s/%s (node=%s, images=%s) is not a standard control-plane static pod", p.Namespace, p.Name, p.Spec.NodeName, joinPodImages(p)),
			Remediation: fmt.Sprintf("Inspect /etc/kubernetes/manifests on node %s immediately; run 'k666s ir hunt --nodes %s --deep-node'", p.Spec.NodeName, p.Spec.NodeName),
			Confidence:  "HIGH",
		}}
	}
	return nil
}

func checkPodNaked(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded {
		return nil
	}
	if len(p.OwnerReferences) == 0 && !IsStaticMirrorPod(p) && !k8s.IsSystemNamespace(p.Namespace) && p.Labels[k8s.LabelIRProbe] != "true" {
		return []RuleMatchResult{{
			Matched:    true,
			Evidence:   fmt.Sprintf("Pod %s/%s on node %s has no OwnerReferences (images=%s)", p.Namespace, p.Name, p.Spec.NodeName, joinPodImages(p)),
			Confidence: "MEDIUM",
		}}
	}
	return nil
}

func checkPodEphemeralContainers(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || len(p.Spec.EphemeralContainers) == 0 {
		return nil
	}
	var names []string
	allK666s := true
	for _, ec := range p.Spec.EphemeralContainers {
		names = append(names, fmt.Sprintf("%s(%s)", ec.Name, ec.Image))
		if !strings.HasPrefix(ec.Name, "k666s-ir-dbg-") {
			allK666s = false
		}
	}
	if allK666s {
		// Never blindly whitelist k666s-ir-dbg-* in case an attacker spoofs the prefix;
		// downgrade to LOW and require Audit Log verification of the actor.
		return []RuleMatchResult{{
			Matched:     true,
			Severity:    "LOW",
			Title:       "k666s IR ephemeral debug container recorded",
			Evidence:    fmt.Sprintf("Ephemeral containers: %s (verify operator identity in K8s Audit Log)", strings.Join(names, ", ")),
			Remediation: "Correlate ephemeral container creation actor in Audit Log to ensure authorized IR usage",
			Confidence:  "LOW",
		}}
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   "HIGH",
		Evidence:   fmt.Sprintf("Ephemeral containers: %s", strings.Join(names, ", ")),
		Confidence: "HIGH",
	}}
}

func checkPodHostNamespaces(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || input.IsKnownSystemPod {
		return nil
	}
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
	if len(hostFlags) == 0 {
		return nil
	}
	sev := "HIGH"
	if p.Spec.HostPID {
		sev = "CRITICAL"
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   sev,
		Title:      "Pod shares host namespace (" + strings.Join(hostFlags, ", ") + ")",
		Evidence:   fmt.Sprintf("Pod %s/%s on node %s enables %s", p.Namespace, p.Name, p.Spec.NodeName, strings.Join(hostFlags, "+")),
		Confidence: "HIGH",
	}}
}

func checkPodSensitiveHostPath(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || input.IsKnownSystemPod {
		return nil
	}
	var out []RuleMatchResult
	for _, vol := range p.Spec.Volumes {
		if vol.HostPath == nil {
			continue
		}
		if sev, desc, risky := ClassifyHostPath(vol.HostPath.Path); risky {
			out = append(out, RuleMatchResult{
				Matched:     true,
				Severity:    sev,
				Title:       fmt.Sprintf("Sensitive hostPath mount: %s", vol.HostPath.Path),
				Evidence:    fmt.Sprintf("Volume %q mounts host path %q (%s) on node %s", vol.Name, vol.HostPath.Path, desc, p.Spec.NodeName),
				Remediation: "Remove sensitive hostPath volume; verify no files were tampered on node " + p.Spec.NodeName,
				Confidence:  "HIGH",
			})
		}
	}
	return out
}

func checkPodPrivilegedContainer(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || input.IsKnownSystemPod {
		return nil
	}
	var out []RuleMatchResult
	for _, c := range allPodContainers(p) {
		if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			out = append(out, RuleMatchResult{
				Matched:       true,
				Severity:      "CRITICAL",
				ContainerName: c.Name,
				Title:         fmt.Sprintf("Privileged container (%s)", c.Name),
				Evidence:      fmt.Sprintf("Container %s (image=%s) runs with securityContext.privileged=true on node %s", c.Name, c.Image, p.Spec.NodeName),
				Remediation:   "Quarantine Pod if unexpected ('Q') and audit node " + p.Spec.NodeName + " for host escape",
				Confidence:    "HIGH",
			})
		}
	}
	return out
}

func checkPodDangerousCaps(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || input.IsKnownSystemPod {
		return nil
	}
	var out []RuleMatchResult
	for _, c := range allPodContainers(p) {
		if c.SecurityContext == nil || c.SecurityContext.Capabilities == nil {
			continue
		}
		var badCaps []string
		maxRank := sevRank("LOW")
		maxSev := "LOW"
		for _, capName := range c.SecurityContext.Capabilities.Add {
			upper := strings.ToUpper(strings.TrimPrefix(string(capName), "CAP_"))
			if sev, ok := DangerousCaps[upper]; ok {
				badCaps = append(badCaps, upper)
				if r := sevRank(sev); r < maxRank {
					maxRank = r
					maxSev = sev
				}
			}
		}
		if len(badCaps) > 0 {
			out = append(out, RuleMatchResult{
				Matched:       true,
				Severity:      maxSev,
				ContainerName: c.Name,
				Title:         fmt.Sprintf("Dangerous Linux capabilities (%s)", strings.Join(badCaps, ",")),
				Evidence:      fmt.Sprintf("Container %s adds capabilities [%s]", c.Name, strings.Join(badCaps, ", ")),
				Confidence:    "HIGH",
			})
		}
	}
	return out
}

func checkPodRawIPImage(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded {
		return nil
	}
	var out []RuleMatchResult
	for _, c := range allPodContainers(p) {
		if RawIPImageRe.MatchString(c.Image) {
			out = append(out, RuleMatchResult{
				Matched:       true,
				Severity:      "HIGH",
				ContainerName: c.Name,
				Title:         "Container image pulled from raw IP registry",
				Evidence:      fmt.Sprintf("Container %s uses raw-IP image %q", c.Name, c.Image),
				Confidence:    "HIGH",
			})
		}
	}
	return out
}

func checkPodSuspiciousCmdOrEnv(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded {
		return nil
	}
	var out []RuleMatchResult
	for _, c := range allPodContainers(p) {
		cmdStr := strings.TrimSpace(strings.Join(append(append([]string{}, c.Command...), c.Args...), " "))
		if cmdStr != "" {
			for _, sig := range builtinCmdSignatures {
				if sig.re.MatchString(cmdStr) {
					out = append(out, RuleMatchResult{
						Matched:       true,
						Severity:      sig.sev,
						MITRE:         sig.mitre,
						ContainerName: c.Name,
						Title:         sig.label,
						Evidence:      fmt.Sprintf("Container %s cmd/args: %s", c.Name, truncateStr(cmdStr, 180)),
						Remediation:   "Collect evidence ('B'), quarantine Pod ('Q'), and run Live Hunt ('H') for lateral movement",
						Confidence:    "HIGH",
					})
				}
			}
		}
		for _, env := range c.Env {
			if SuspiciousEnvNameRe.MatchString(env.Name) && strings.TrimSpace(env.Value) != "" {
				out = append(out, RuleMatchResult{
					Matched:       true,
					Severity:      "HIGH",
					MITRE:         "T1574.006 Dynamic Linker / Env Hijacking",
					ContainerName: c.Name,
					Title:         fmt.Sprintf("Suspicious runtime hijack env %s in container %s", env.Name, c.Name),
					Evidence:      fmt.Sprintf("Container %s sets %s=%s", c.Name, env.Name, truncateStr(env.Value, 120)),
					Remediation:   "Audit workload spec and image provenance; remove LD_PRELOAD/shell-hook environment variables",
					Confidence:    "HIGH",
				})
				continue
			}
			if strings.TrimSpace(env.Value) != "" {
				for _, sig := range builtinCmdSignatures {
					if sig.re.MatchString(env.Value) {
						out = append(out, RuleMatchResult{
							Matched:       true,
							Severity:      sig.sev,
							MITRE:         sig.mitre,
							ContainerName: c.Name,
							Title:         fmt.Sprintf("%s (in env %s)", sig.label, env.Name),
							Evidence:      fmt.Sprintf("Container %s env %s contains suspicious payload", c.Name, env.Name),
							Remediation:   "Collect evidence ('B'), quarantine Pod ('Q'), and inspect workload manifest",
							Confidence:    "HIGH",
						})
						break
					}
				}
			}
		}
	}
	return out
}

func checkPodHardcodedSecretEnv(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || input.IsKnownSystemPod || input.IsSystemNS {
		return nil
	}
	var out []RuleMatchResult
	for _, c := range allPodContainers(p) {
		var keys []string
		for _, env := range c.Env {
			if env.ValueFrom != nil || strings.TrimSpace(env.Value) == "" {
				continue
			}
			// Ignore trivial placeholder/boolean values
			lv := strings.ToLower(strings.TrimSpace(env.Value))
			if lv == "true" || lv == "false" || lv == "0" || lv == "1" || len(lv) < 4 {
				continue
			}
			if HardcodedSecretNameRe.MatchString(env.Name) {
				keys = append(keys, env.Name)
			}
		}
		if len(keys) > 0 {
			out = append(out, RuleMatchResult{
				Matched:       true,
				Severity:      "MEDIUM",
				ContainerName: c.Name,
				Title:         fmt.Sprintf("Hardcoded sensitive env variable(s) in container %s", c.Name),
				Evidence:      fmt.Sprintf("Container %s embeds literal values for [%s] (values redacted)", c.Name, strings.Join(keys, ", ")),
				Confidence:    "MEDIUM",
			})
		}
	}
	return out
}

func checkPodHighPrivSA(input *EvalInput) []RuleMatchResult {
	p, ok := input.Raw.(*corev1.Pod)
	if !ok || p == nil || p.Status.Phase == corev1.PodSucceeded || input.IsSystemNS || input.Context == nil {
		return nil
	}
	saName := p.Spec.ServiceAccountName
	if saName == "" {
		saName = "default"
	}
	automount := true
	if p.Spec.AutomountServiceAccountToken != nil {
		automount = *p.Spec.AutomountServiceAccountToken
	} else if saVal, ok := input.Context.SAAutoMount[p.Namespace+"/"+saName]; ok {
		automount = saVal
	}
	if !automount {
		return nil
	}
	reason := input.Context.HighPrivSAs[p.Namespace+"/"+saName]
	if reason == "" {
		for _, grp := range []string{"system:serviceaccounts:" + p.Namespace, "system:serviceaccounts", "system:authenticated"} {
			if greason, ok := input.Context.GroupHighPriv[grp]; ok {
				reason = "Group:" + grp + " -> " + greason
				break
			}
		}
	}
	if reason != "" {
		return []RuleMatchResult{{
			Matched:    true,
			Severity:   "HIGH",
			Title:      fmt.Sprintf("Pod mounts high-privilege SA token (%s)", saName),
			Evidence:   fmt.Sprintf("Pod %s/%s automounts SA %s/%s (%s)", p.Namespace, p.Name, p.Namespace, saName, reason),
			Confidence: "HIGH",
		}}
	}
	return nil
}

func checkRBACAnonymousBinding(input *EvalInput) []RuleMatchResult {
	var out []RuleMatchResult
	switch obj := input.Raw.(type) {
	case *rbacv1.ClusterRoleBinding:
		if isExpectedAnonymousRole(obj.RoleRef.Name) {
			return nil
		}
		for _, sub := range obj.Subjects {
			if isAnonymousSubject(sub) {
				out = append(out, RuleMatchResult{
					Matched:     true,
					Severity:    "CRITICAL",
					Title:       fmt.Sprintf("Unauthenticated subject %s bound to %s", sub.Name, obj.RoleRef.Name),
					Evidence:    fmt.Sprintf("ClusterRoleBinding/%s grants %s to %s/%s", obj.Name, obj.RoleRef.Name, sub.Kind, sub.Name),
					Remediation: "Delete or restrict ClusterRoleBinding immediately; never bind system:anonymous/unauthenticated to privileged roles",
					Confidence:  "HIGH",
				})
			}
		}
	case *rbacv1.RoleBinding:
		if isExpectedAnonymousRole(obj.RoleRef.Name) {
			return nil
		}
		for _, sub := range obj.Subjects {
			if isAnonymousSubject(sub) {
				out = append(out, RuleMatchResult{
					Matched:     true,
					Severity:    "CRITICAL",
					Title:       fmt.Sprintf("Unauthenticated subject %s bound in ns %s", sub.Name, obj.Namespace),
					Evidence:    fmt.Sprintf("RoleBinding %s/%s grants %s/%s to %s", obj.Namespace, obj.Name, obj.RoleRef.Kind, obj.RoleRef.Name, sub.Name),
					Remediation: "Remove anonymous/unauthenticated subject from RoleBinding immediately",
					Confidence:  "HIGH",
				})
			}
		}
	}
	return out
}

func checkRBACClusterAdminTamper(input *EvalInput) []RuleMatchResult {
	crb, ok := input.Raw.(*rbacv1.ClusterRoleBinding)
	if !ok || crb == nil || crb.Name != "cluster-admin" {
		return nil
	}
	var out []RuleMatchResult
	for _, sub := range crb.Subjects {
		if sub.Kind == rbacv1.GroupKind && sub.Name == "system:masters" {
			continue
		}
		if isAnonymousSubject(sub) {
			continue // handled by rbac_anonymous_binding
		}
		subLabel := formatRBACSubject(sub)
		out = append(out, RuleMatchResult{
			Matched:     true,
			Severity:    "CRITICAL",
			Title:       fmt.Sprintf("Built-in cluster-admin binding grants access to %s", subLabel),
			Evidence:    fmt.Sprintf("ClusterRoleBinding/cluster-admin includes non-standard subject %s", subLabel),
			Remediation: "Audit ClusterRoleBinding/cluster-admin immediately; remove unauthorized subjects",
			Confidence:  "HIGH",
		})
	}
	return out
}

func inspectUnifiedRBACRole(idx *rbac.IndexedRBAC, roleKind, roleNS, roleName string) (sev string, reasons []string, mitre string, aggFrom []string) {
	sev = "INFO"
	mitre = "T1098 Account Manipulation"
	if idx == nil {
		return sev, nil, mitre, nil
	}
	var matches []rbac.RiskMatch
	if roleKind == "ClusterRole" {
		rs := rbac.EvaluateClusterRoleRisks(idx, roleName)
		matches = rs.Matches
		aggFrom = rs.ContributingRoles
	} else {
		rs := rbac.EvaluateRoleRisks(idx, roleNS, roleName)
		matches = rs.Matches
	}
	for _, m := range matches {
		s := strings.ToUpper(m.Severity.String())
		reasons = appendUniqueStr(reasons, fmt.Sprintf("%s (%s)", m.RuleID, m.Evidence))
		if sevRank(s) < sevRank(sev) {
			sev = s
			if m.MITRE != "" {
				mitre = m.MITRE
			}
		}
	}
	return sev, reasons, mitre, aggFrom
}

func checkRBACHighPrivBinding(input *EvalInput) []RuleMatchResult {
	if input.Context == nil {
		return nil
	}
	var out []RuleMatchResult
	switch obj := input.Raw.(type) {
	case *rbacv1.ClusterRoleBinding:
		if obj.Name == "cluster-admin" || isSystemRBACBinding("", obj.Name) || (input.Context.RBACWhitelist != nil && input.Context.RBACWhitelist.IsBindingExempt("ClusterRoleBinding", "", obj.Name)) {
			return nil
		}
		sev, reasons, mitre, aggFrom := inspectUnifiedRBACRole(input.Context.RBACIndex, "ClusterRole", "", obj.RoleRef.Name)
		if obj.RoleRef.Name == "cluster-admin" {
			sev = "CRITICAL"
			reasons = appendUniqueStr(reasons, "cluster-admin superuser")
			mitre = "T1078 Valid Accounts"
		}
		if len(reasons) == 0 || sevRank(sev) > sevRank("HIGH") {
			return nil
		}
		aggTag := ""
		if len(aggFrom) > 0 {
			aggTag = fmt.Sprintf(" [Aggregated<-%s]", strings.Join(aggFrom, ","))
		}
		for _, sub := range obj.Subjects {
			if isAnonymousSubject(sub) {
				continue
			}
			if sub.Kind == rbacv1.ServiceAccountKind && k8s.IsSystemNamespace(sub.Namespace) {
				continue
			}
			subLabel := formatRBACSubject(sub)
			out = append(out, RuleMatchResult{
				Matched:     true,
				Severity:    sev,
				MITRE:       mitre,
				Title:       fmt.Sprintf("%s granted %s", subLabel, obj.RoleRef.Name),
				Evidence:    fmt.Sprintf("ClusterRoleBinding/%s -> ClusterRole/%s%s: %s", obj.Name, obj.RoleRef.Name, aggTag, strings.Join(reasons, "; ")),
				Remediation: "Audit subject legitimacy; replace with least-privilege namespaced RoleBinding or delete binding",
				Confidence:  "HIGH",
			})
		}
	case *rbacv1.RoleBinding:
		if isSystemRBACBinding(obj.Namespace, obj.Name) || (input.Context.RBACWhitelist != nil && input.Context.RBACWhitelist.IsBindingExempt("RoleBinding", obj.Namespace, obj.Name)) {
			return nil
		}
		sev, reasons, mitre, aggFrom := inspectUnifiedRBACRole(input.Context.RBACIndex, obj.RoleRef.Kind, obj.Namespace, obj.RoleRef.Name)
		if obj.RoleRef.Name == "cluster-admin" || obj.RoleRef.Name == "admin" {
			if sevRank("HIGH") < sevRank(sev) {
				sev = "HIGH"
			}
			reasons = appendUniqueStr(reasons, obj.RoleRef.Name+" namespace privilege")
		}
		if len(reasons) == 0 || sevRank(sev) > sevRank("HIGH") {
			return nil
		}
		aggTag := ""
		if len(aggFrom) > 0 {
			aggTag = fmt.Sprintf(" [Aggregated<-%s]", strings.Join(aggFrom, ","))
		}
		for _, sub := range obj.Subjects {
			if isAnonymousSubject(sub) {
				continue
			}
			sns := sub.Namespace
			if sns == "" {
				sns = obj.Namespace
			}
			if sub.Kind == rbacv1.ServiceAccountKind && k8s.IsSystemNamespace(sns) {
				continue
			}
			out = append(out, RuleMatchResult{
				Matched:     true,
				Severity:    sev,
				MITRE:       mitre,
				Title:       fmt.Sprintf("High-privilege RoleBinding to %s/%s", sub.Kind, sub.Name),
				Evidence:    fmt.Sprintf("RoleBinding %s/%s -> %s/%s%s: %s", obj.Namespace, obj.Name, obj.RoleRef.Kind, obj.RoleRef.Name, aggTag, strings.Join(reasons, "; ")),
				Remediation: "Review with 'I' (Can-I) and reduce verbs/resources to strict minimum",
				Confidence:  "HIGH",
			})
		}
	}
	return out
}

func checkRBACIndirectPrivEsc(input *EvalInput) []RuleMatchResult {
	if input.Context == nil {
		return nil
	}
	var (
		rules    []rbacv1.PolicyRule
		subjects []rbacv1.Subject
		scope    string
		binding  string
	)
	switch obj := input.Raw.(type) {
	case *rbacv1.ClusterRoleBinding:
		if isSystemRBACBinding("", obj.Name) || obj.RoleRef.Name == "cluster-admin" {
			return nil
		}
		if cr, ok := input.Context.ClusterRoleMap[obj.RoleRef.Name]; ok {
			rules = cr.Rules
		}
		subjects = obj.Subjects
		scope = "cluster"
		binding = "ClusterRoleBinding/" + obj.Name + " -> " + obj.RoleRef.Name
	case *rbacv1.RoleBinding:
		if isSystemRBACBinding(obj.Namespace, obj.Name) {
			return nil
		}
		if obj.RoleRef.Kind == "Role" {
			if r, ok := input.Context.RoleMap[obj.Namespace+"/"+obj.RoleRef.Name]; ok {
				rules = r.Rules
			}
		} else if cr, ok := input.Context.ClusterRoleMap[obj.RoleRef.Name]; ok {
			rules = cr.Rules
		}
		subjects = obj.Subjects
		scope = obj.Namespace
		binding = fmt.Sprintf("RoleBinding %s/%s -> %s/%s", obj.Namespace, obj.Name, obj.RoleRef.Kind, obj.RoleRef.Name)
	default:
		return nil
	}

	var paths []string
	for _, r := range rules {
		if sliceHas(r.Verbs, "*") && sliceHas(r.Resources, "*") {
			return nil // already flagged as direct wildcard
		}
		hasCore := len(r.APIGroups) == 0 || sliceHasAny(r.APIGroups, "", "*")
		hasApps := sliceHasAny(r.APIGroups, "apps", "*")
		hasBatch := sliceHasAny(r.APIGroups, "batch", "*")
		hasCert := sliceHasAny(r.APIGroups, "certificates.k8s.io", "*")

		if hasCore && sliceHas(r.Resources, "pods") && sliceHasAny(r.Verbs, "create", "*") {
			paths = appendUniqueStr(paths, "pods/create (can schedule pod with any SA/hostPath)")
		}
		if hasApps && sliceHasAny(r.Resources, "deployments", "daemonsets", "statefulsets") && sliceHasAny(r.Verbs, "create", "update", "patch", "*") {
			paths = appendUniqueStr(paths, "workload controller write (deployments/daemonsets patch/create)")
		}
		if hasBatch && sliceHasAny(r.Resources, "cronjobs", "jobs") && sliceHasAny(r.Verbs, "create", "update", "patch", "*") {
			paths = appendUniqueStr(paths, "batch job/cronjob write")
		}
		if hasCert && sliceHasAny(r.Resources, "certificatesigningrequests/approval", "signers") && sliceHasAny(r.Verbs, "update", "approve", "*") {
			paths = appendUniqueStr(paths, "CSR approval (can mint cluster-admin client certs)")
		}
		if hasCore && sliceHas(r.Resources, "nodes/status") && sliceHasAny(r.Verbs, "patch", "update", "*") {
			paths = appendUniqueStr(paths, "nodes/status write")
		}
	}
	if len(paths) == 0 {
		return nil
	}
	var out []RuleMatchResult
	for _, sub := range subjects {
		if isAnonymousSubject(sub) {
			continue
		}
		if sub.Kind == rbacv1.ServiceAccountKind {
			sns := sub.Namespace
			if sns == "" && scope != "cluster" {
				sns = scope
			}
			if k8s.IsSystemNamespace(sns) {
				continue
			}
		}
		sev := "MEDIUM"
		if scope == "cluster" {
			sev = "HIGH"
		}
		out = append(out, RuleMatchResult{
			Matched:    true,
			Severity:   sev,
			Title:      fmt.Sprintf("Indirect RBAC privilege escalation path for %s", formatRBACSubject(sub)),
			Evidence:   fmt.Sprintf("%s grants indirect escalation vectors: %s", binding, strings.Join(paths, "; ")),
			Confidence: "MEDIUM",
		})
	}
	return out
}

func checkRBACAggregatedRole(input *EvalInput) []RuleMatchResult {
	cr, ok := input.Raw.(*rbacv1.ClusterRole)
	if !ok || cr == nil || cr.AggregationRule == nil || len(cr.AggregationRule.ClusterRoleSelectors) == 0 {
		return nil
	}
	if strings.HasPrefix(cr.Name, "system:") || cr.Name == "admin" || cr.Name == "edit" || cr.Name == "view" {
		return nil
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   "MEDIUM",
		Title:      fmt.Sprintf("Custom aggregated ClusterRole (%s)", cr.Name),
		Evidence:   fmt.Sprintf("ClusterRole/%s uses aggregationRule (%d selector(s)); anyone able to create labeled ClusterRoles can inject privileges", cr.Name, len(cr.AggregationRule.ClusterRoleSelectors)),
		Confidence: "MEDIUM",
	}}
}

func checkWebhookAudit(input *EvalInput) []RuleMatchResult {
	var out []RuleMatchResult
	switch obj := input.Raw.(type) {
	case *admissionv1.MutatingWebhookConfiguration:
		for _, wh := range obj.Webhooks {
			out = append(out, inspectWebhook("MutatingWebhook", obj.Name, wh.Name, wh.ClientConfig, wh.Rules)...)
		}
	case *admissionv1.ValidatingWebhookConfiguration:
		for _, wh := range obj.Webhooks {
			out = append(out, inspectWebhook("ValidatingWebhook", obj.Name, wh.Name, wh.ClientConfig, wh.Rules)...)
		}
	}
	return out
}

func inspectWebhook(whType, cfgName, whName string, clientCfg admissionv1.WebhookClientConfig, rules []admissionv1.RuleWithOperations) []RuleMatchResult {
	var reasons []string
	sev := "MEDIUM"
	if clientCfg.URL != nil && *clientCfg.URL != "" {
		reasons = append(reasons, "external URL endpoint "+*clientCfg.URL)
		sev = "CRITICAL"
	}
	for _, r := range rules {
		for _, res := range r.Resources {
			if res == "secrets" || res == "*" {
				reasons = appendUniqueStr(reasons, "intercepts "+res)
				sev = higherSev(sev, "HIGH")
			}
			if whType == "MutatingWebhook" && (res == "pods" || res == "*") {
				reasons = appendUniqueStr(reasons, "can mutate pod specs (sidecar injection risk)")
			}
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	target := cfgName + "/" + whName
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   sev,
		Title:      fmt.Sprintf("%s %s warrants audit", whType, target),
		Evidence:   fmt.Sprintf("%s %s: %s", whType, target, strings.Join(reasons, "; ")),
		Confidence: "HIGH",
	}}
}

func checkCronJobRisk(input *EvalInput) []RuleMatchResult {
	cj, ok := input.Raw.(*batchv1.CronJob)
	if !ok || cj == nil || k8s.IsSystemNamespace(cj.Namespace) {
		return nil
	}
	if cj.Spec.Suspend != nil && *cj.Spec.Suspend {
		return nil
	}
	podSpec := cj.Spec.JobTemplate.Spec.Template.Spec
	var risks []string
	sev := "LOW"
	if podSpec.HostPID || podSpec.HostNetwork {
		risks = append(risks, "hostPID/hostNetwork")
		sev = "CRITICAL"
	}
	allCJConts := append(append([]corev1.Container{}, podSpec.InitContainers...), podSpec.Containers...)
	for _, c := range allCJConts {
		if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			risks = append(risks, "privileged")
			sev = "CRITICAL"
		}
		if RawIPImageRe.MatchString(c.Image) {
			risks = append(risks, "raw-IP image "+c.Image)
			sev = higherSev(sev, "HIGH")
		}
		cmdStr := strings.Join(append(append([]string{}, c.Command...), c.Args...), " ")
		for _, pat := range builtinCmdSignatures {
			if pat.re.MatchString(cmdStr) {
				risks = append(risks, pat.label)
				sev = higherSev(sev, pat.sev)
				break
			}
		}
	}
	if len(risks) == 0 {
		return nil
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   sev,
		Title:      fmt.Sprintf("Suspicious active CronJob (%s)", cj.Spec.Schedule),
		Evidence:   fmt.Sprintf("CronJob %s/%s (%s) risks: %s", cj.Namespace, cj.Name, cj.Spec.Schedule, strings.Join(risks, "; ")),
		Confidence: "HIGH",
	}}
}

func checkDaemonSetRisk(input *EvalInput) []RuleMatchResult {
	ds, ok := input.Raw.(*appsv1.DaemonSet)
	if !ok || ds == nil || k8s.IsSystemNamespace(ds.Namespace) {
		return nil
	}
	podSpec := ds.Spec.Template.Spec
	var risks []string
	if podSpec.HostPID {
		risks = append(risks, "hostPID")
	}
	for _, v := range podSpec.Volumes {
		if v.HostPath != nil {
			if _, _, bad := ClassifyHostPath(v.HostPath.Path); bad {
				risks = append(risks, "hostPath:"+v.HostPath.Path)
			}
		}
	}
	allDSConts := append(append([]corev1.Container{}, podSpec.InitContainers...), podSpec.Containers...)
	for _, c := range allDSConts {
		if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			risks = appendUniqueStr(risks, "privileged")
		}
	}
	if len(risks) == 0 {
		return nil
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   "HIGH",
		Title:      "Non-system privileged/host-access DaemonSet",
		Evidence:   fmt.Sprintf("DaemonSet %s/%s runs across nodes with: %s", ds.Namespace, ds.Name, strings.Join(risks, ", ")),
		Confidence: "HIGH",
	}}
}

func checkServiceExternalIPs(input *EvalInput) []RuleMatchResult {
	svc, ok := input.Raw.(*corev1.Service)
	if !ok || svc == nil || k8s.IsSystemNamespace(svc.Namespace) || len(svc.Spec.ExternalIPs) == 0 {
		return nil
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   "HIGH",
		Title:      "Service specifies spec.externalIPs",
		Evidence:   fmt.Sprintf("Service %s/%s claims externalIPs=%v", svc.Namespace, svc.Name, svc.Spec.ExternalIPs),
		Confidence: "HIGH",
	}}
}

func checkServiceExposed(input *EvalInput) []RuleMatchResult {
	svc, ok := input.Raw.(*corev1.Service)
	if !ok || svc == nil || k8s.IsSystemNamespace(svc.Namespace) {
		return nil
	}
	if svc.Spec.Type != corev1.ServiceTypeNodePort && svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
		return nil
	}
	var ports []string
	for _, sp := range svc.Spec.Ports {
		if sp.NodePort > 0 {
			ports = append(ports, fmt.Sprintf("%d->%d", sp.NodePort, sp.Port))
		} else {
			ports = append(ports, fmt.Sprintf("%d", sp.Port))
		}
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   "LOW",
		Title:      fmt.Sprintf("Externally exposed %s Service", svc.Spec.Type),
		Evidence:   fmt.Sprintf("Service %s/%s exposes ports [%s]", svc.Namespace, svc.Name, strings.Join(ports, ", ")),
		Confidence: "HIGH",
	}}
}

func checkIngressNoTLS(input *EvalInput) []RuleMatchResult {
	ing, ok := input.Raw.(*networkingv1.Ingress)
	if !ok || ing == nil || k8s.IsSystemNamespace(ing.Namespace) || len(ing.Spec.TLS) > 0 {
		return nil
	}
	return []RuleMatchResult{{
		Matched:    true,
		Severity:   "MEDIUM",
		Title:      "Ingress has no TLS configured",
		Evidence:   fmt.Sprintf("Ingress %s/%s exposes HTTP endpoints without spec.tls", ing.Namespace, ing.Name),
		Confidence: "HIGH",
	}}
}

func checkNamespaceNoNetPol(input *EvalInput) []RuleMatchResult {
	if input.Context == nil || input.Name == "" || k8s.IsSystemNamespace(input.Name) {
		return nil
	}
	if input.Context.ExposedNamespaces[input.Name] && !input.Context.NamespacesWithNP[input.Name] {
		return []RuleMatchResult{{
			Matched:    true,
			Severity:   "LOW",
			Title:      "Exposed namespace has zero NetworkPolicies",
			Evidence:   fmt.Sprintf("Namespace %q has externally exposed Services/Ingresses but 0 NetworkPolicies", input.Name),
			Confidence: "HIGH",
		}}
	}
	return nil
}

// inspectRBACRules evaluates direct privilege-escalation and credential-theft PolicyRules.
func inspectRBACRules(rules []rbacv1.PolicyRule) (sev string, reasons []string, mitre string) {
	sev = "INFO"
	mitre = "T1098 Account Manipulation"
	bump := func(candidate, candidateMITRE, reason string) {
		reasons = appendUniqueStr(reasons, reason)
		if sevRank(candidate) < sevRank(sev) {
			sev = candidate
			mitre = candidateMITRE
		}
	}
	for _, rule := range rules {
		hasWildcardVerb := sliceHas(rule.Verbs, "*")
		hasWildcardRes := sliceHas(rule.Resources, "*")
		hasCoreGroup := len(rule.APIGroups) == 0 || sliceHasAny(rule.APIGroups, "", "*")
		hasRBACGroup := sliceHasAny(rule.APIGroups, "rbac.authorization.k8s.io", "*")
		hasAdmGroup := sliceHasAny(rule.APIGroups, "admissionregistration.k8s.io", "*")

		if hasWildcardVerb && hasWildcardRes {
			bump("CRITICAL", "T1078 Valid Accounts", "wildcard (*/*) full control")
			continue
		}
		if sliceHasAny(rule.Verbs, "impersonate", "escalate", "bind") {
			bump("CRITICAL", "T1484 Privilege Escalation", "privilege escalation verbs (impersonate/escalate/bind)")
		}
		if hasCoreGroup && sliceHasAny(rule.Resources, "secrets", "*") && sliceHasAny(rule.Verbs, "get", "list", "watch", "*") {
			bump("HIGH", "T1552.007 Container API Secrets", "secrets read access")
		}
		if hasCoreGroup && sliceHasAny(rule.Resources, "pods/exec", "pods/attach", "pods/ephemeralcontainers", "nodes/proxy") && sliceHasAny(rule.Verbs, "create", "get", "*") {
			bump("HIGH", "T1609 Container Admin Command", "pods/exec, attach, or nodes/proxy lateral movement")
		}
		if hasCoreGroup && sliceHasAny(rule.Resources, "serviceaccounts/token") && sliceHasAny(rule.Verbs, "create", "*") {
			bump("HIGH", "T1528 Steal Application Access Token", "serviceaccounts/token minting")
		}
		if hasRBACGroup && sliceHasAny(rule.Resources, "clusterrolebindings", "rolebindings", "clusterroles", "roles") && sliceHasAny(rule.Verbs, "create", "update", "patch", "*") {
			bump("CRITICAL", "T1098 Account Manipulation", "RBAC policy/binding modification")
		}
		if hasAdmGroup && sliceHasAny(rule.Resources, "mutatingwebhookconfigurations", "validatingwebhookconfigurations") && sliceHasAny(rule.Verbs, "create", "update", "patch", "*") {
			bump("CRITICAL", "T1556 Admission Webhook Backdoor", "admission webhook modification")
		}
	}
	return sev, reasons, mitre
}

func isExpectedAnonymousRole(roleName string) bool {
	return roleName == "system:public-info-viewer" || roleName == "system:discovery" || roleName == "system:basic-user"
}

func isSystemRBACBinding(ns, name string) bool {
	if k8s.IsSystemNamespace(ns) {
		return true
	}
	return strings.HasPrefix(name, "system:") || strings.HasPrefix(name, "kubeadm:") || name == "cluster-admin"
}

func isAnonymousSubject(sub rbacv1.Subject) bool {
	lower := strings.ToLower(sub.Name)
	return lower == "system:anonymous" || lower == "system:unauthenticated"
}

func formatRBACSubject(sub rbacv1.Subject) string {
	if sub.Namespace != "" {
		return sub.Kind + "/" + sub.Namespace + "/" + sub.Name
	}
	return sub.Kind + "/" + sub.Name
}

func sliceHas(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

func sliceHasAny(xs []string, targets ...string) bool {
	for _, x := range xs {
		for _, t := range targets {
			if x == t {
				return true
			}
		}
	}
	return false
}

func appendUniqueStr(xs []string, val string) []string {
	for _, x := range xs {
		if x == val {
			return xs
		}
	}
	return append(xs, val)
}

func sevRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL", "CRIT":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM", "MED":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

func higherSev(a, b string) string {
	if sevRank(a) <= sevRank(b) {
		return strings.ToUpper(a)
	}
	return strings.ToUpper(b)
}

func truncateStr(s string, maxLen int) string {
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
