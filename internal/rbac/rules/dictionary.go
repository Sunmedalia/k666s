package rules

import (
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// Severity ranks RBAC risk rules and attack paths from Critical to Low.
type Severity int

const (
	SeverityUnset Severity = iota
	SeverityCritical
	SeverityHigh
	SeverityMedium
	SeverityLow
	SeverityInfo
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// ParseSeverity converts a severity label to Severity.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "med":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// RiskRuleDefinition describes one of the 16 canonical RBAC privilege escalation & exposure categories.
type RiskRuleDefinition struct {
	ID            string   `json:"id"`
	Category      string   `json:"category"`
	Title         string   `json:"title"`
	Severity      Severity `json:"severity"`
	BaseScore     int      `json:"baseScore"`     // 0-55 contribution to Pod-SA joint risk score
	DefaultWeight int      `json:"defaultWeight"` // 1 (trivial) to 10 (harder/preconditioned)
	MITRE         string   `json:"mitre"`
	Description   string   `json:"description"`
}

// RiskMatch represents a specific dictionary hit on a PolicyRule or Role rule set.
type RiskMatch struct {
	RuleID          string   `json:"ruleId"`
	Category        string   `json:"category"`
	Title           string   `json:"title"`
	Severity        Severity `json:"severity"`
	BaseScore       int      `json:"baseScore"`
	Weight          int      `json:"weight"`
	MITRE           string   `json:"mitre"`
	Evidence        string   `json:"evidence"`
	RestrictedNames []string `json:"restrictedNames,omitempty"`
}

// RiskDictionary enumerates all 16 structured RBAC risk primitives (RBAC-001 through RBAC-016).
var RiskDictionary = []RiskRuleDefinition{
	{
		ID:            "RBAC-001",
		Category:      "WildcardSuperuser",
		Title:         "Wildcard (*/*) or cluster-admin superuser control",
		Severity:      SeverityCritical,
		BaseScore:     55,
		DefaultWeight: 1,
		MITRE:         "T1078 Valid Accounts",
		Description:   "Unrestricted wildcard access across all API groups, resources, and verbs.",
	},
	{
		ID:            "RBAC-002",
		Category:      "Impersonation",
		Title:         "Identity impersonation (users/groups/serviceaccounts)",
		Severity:      SeverityCritical,
		BaseScore:     50,
		DefaultWeight: 1,
		MITRE:         "T1484 Privilege Escalation",
		Description:   "Can impersonate arbitrary Kubernetes users, groups (e.g. system:masters), or ServiceAccounts.",
	},
	{
		ID:            "RBAC-003",
		Category:      "RBACBind",
		Title:         "RBAC bind privilege escalation",
		Severity:      SeverityCritical,
		BaseScore:     50,
		DefaultWeight: 1,
		MITRE:         "T1098 Account Manipulation",
		Description:   "Can bind roles/clusterroles exceeding own permissions (bypasses K8s escalation check).",
	},
	{
		ID:            "RBAC-004",
		Category:      "RBACEscalate",
		Title:         "RBAC escalate privilege escalation",
		Severity:      SeverityCritical,
		BaseScore:     50,
		DefaultWeight: 1,
		MITRE:         "T1484 Privilege Escalation",
		Description:   "Can add arbitrary rules (including */*) to roles/clusterroles exceeding own permissions.",
	},
	{
		ID:            "RBAC-005",
		Category:      "RBACBindingMutate",
		Title:         "RoleBinding / ClusterRoleBinding write access",
		Severity:      SeverityHigh,
		BaseScore:     38,
		DefaultWeight: 2,
		MITRE:         "T1098 Account Manipulation",
		Description:   "Can create, update, or patch RoleBindings or ClusterRoleBindings to grant permissions to arbitrary subjects.",
	},
	{
		ID:            "RBAC-006",
		Category:      "RBACRoleMutate",
		Title:         "Role / ClusterRole write & aggregation label injection",
		Severity:      SeverityHigh,
		BaseScore:     40,
		DefaultWeight: 2,
		MITRE:         "T1098 Account Manipulation",
		Description:   "Can create/update/patch Roles or inject rules into aggregated ClusterRoles (admin/edit) via aggregation labels.",
	},
	{
		ID:            "RBAC-007",
		Category:      "WorkloadCreate",
		Title:         "Pod or Workload controller create/modify access",
		Severity:      SeverityHigh,
		BaseScore:     35,
		DefaultWeight: 2,
		MITRE:         "T1610 Deploy Container",
		Description:   "Can schedule privileged/hostPath pods or mount any ServiceAccount token in scope.",
	},
	{
		ID:            "RBAC-008",
		Category:      "PodExecLateral",
		Title:         "Container exec / attach / ephemeral debug injection",
		Severity:      SeverityHigh,
		BaseScore:     35,
		DefaultWeight: 2,
		MITRE:         "T1609 Container Admin Command",
		Description:   "Can execute commands inside running containers to steal mounted ServiceAccount tokens or pivot.",
	},
	{
		ID:            "RBAC-009",
		Category:      "SecretRead",
		Title:         "Secrets read / list / watch credential access",
		Severity:      SeverityHigh,
		BaseScore:     35,
		DefaultWeight: 2,
		MITRE:         "T1552.007 Container API Secrets",
		Description:   "Can read Kubernetes Secrets including legacy SA tokens, TLS keys, and application credentials.",
	},
	{
		ID:            "RBAC-010",
		Category:      "TokenMint",
		Title:         "ServiceAccount TokenRequest minting",
		Severity:      SeverityCritical,
		BaseScore:     45,
		DefaultWeight: 1,
		MITRE:         "T1528 Steal Application Access Token",
		Description:   "Can mint short-lived JWTs for arbitrary ServiceAccounts via serviceaccounts/token.",
	},
	{
		ID:            "RBAC-011",
		Category:      "CSRApprove",
		Title:         "CertificateSigningRequest issuance & approval",
		Severity:      SeverityCritical,
		BaseScore:     50,
		DefaultWeight: 2,
		MITRE:         "T1649 Steal or Forge Authentication Certificates",
		Description:   "Can create and approve client CSRs (potentially minting O=system:masters certificates).",
	},
	{
		ID:            "RBAC-012",
		Category:      "WebhookHijack",
		Title:         "Admission Webhook / Policy control-plane hijack",
		Severity:      SeverityCritical,
		BaseScore:     45,
		DefaultWeight: 2,
		MITRE:         "T1556 Admission Webhook Backdoor",
		Description:   "Can register or modify Mutating/Validating webhooks or admission policies to intercept secrets or inject containers.",
	},
	{
		ID:            "RBAC-013",
		Category:      "NodeProxyRCE",
		Title:         "Kubelet nodes/proxy or pods/proxy direct RCE",
		Severity:      SeverityCritical,
		BaseScore:     45,
		DefaultWeight: 1,
		MITRE:         "T1609 Container Admin Command",
		Description:   "Can reach Kubelet API directly via nodes/proxy (including WebSocket exec via GET), bypassing audit logging.",
	},
	{
		ID:            "RBAC-014",
		Category:      "PVHostPathAndStatus",
		Title:         "PersistentVolume hostPath injection / status or nonResourceURL abuse",
		Severity:      SeverityHigh,
		BaseScore:     30,
		DefaultWeight: 4,
		MITRE:         "T1611 Escape to Host",
		Description:   "Can create hostPath PersistentVolumes, manipulate node/pod status, or access wildcard nonResourceURLs.",
	},
	{
		ID:            "RBAC-015",
		Category:      "ContainerEscape",
		Title:         "Runtime container escape vector (privileged/hostPID/hostPath/caps)",
		Severity:      SeverityCritical,
		BaseScore:     45,
		DefaultWeight: 1,
		MITRE:         "T1611 Escape to Host",
		Description:   "Running Pod exposes host escape capabilities allowing node takeover and credential theft.",
	},
	{
		ID:            "RBAC-016",
		Category:      "CloudIAMSpillover",
		Title:         "Cloud IAM identity spillover (EKS IRSA / GCP WI / Azure WI)",
		Severity:      SeverityHigh,
		BaseScore:     30,
		DefaultWeight: 2,
		MITRE:         "T1552.005 Cloud Instance Metadata API",
		Description:   "ServiceAccount is annotated with a cloud IAM role/identity enabling lateral escape to cloud plane.",
	},
}

var riskDictByID = func() map[string]RiskRuleDefinition {
	m := make(map[string]RiskRuleDefinition, len(RiskDictionary))
	for _, d := range RiskDictionary {
		m[d.ID] = d
	}
	return m
}()

// LookupRiskRule returns a RiskRuleDefinition by rule ID (e.g. "RBAC-008").
func LookupRiskRule(id string) (RiskRuleDefinition, bool) {
	d, ok := riskDictByID[id]
	return d, ok
}

// ClassifyPolicyRule evaluates a single PolicyRule against the unified risk dictionary (RBAC-001..RBAC-014).
// clusterScoped indicates whether this rule is granted via ClusterRoleBinding (or raw ClusterRole inspection).
func ClassifyPolicyRule(rule rbacv1.PolicyRule, clusterScoped bool) []RiskMatch {
	var hits []RiskMatch
	seen := make(map[string]bool)
	add := func(id string, sevOverride *Severity, scoreOverride int, weightOverride int, evidence string, rn []string) {
		if seen[id] {
			return
		}
		seen[id] = true
		def := riskDictByID[id]
		sev := def.Severity
		if sevOverride != nil {
			sev = *sevOverride
		}
		score := def.BaseScore
		if scoreOverride > 0 {
			score = scoreOverride
		}
		weight := def.DefaultWeight
		if weightOverride > 0 {
			weight = weightOverride
		}
		hits = append(hits, RiskMatch{
			RuleID:          def.ID,
			Category:        def.Category,
			Title:           def.Title,
			Severity:        sev,
			BaseScore:       score,
			Weight:          weight,
			MITRE:           def.MITRE,
			Evidence:        evidence,
			RestrictedNames: rn,
		})
	}

	hasWildcardGroup := sliceContains(rule.APIGroups, "*")
	hasWildcardRes := sliceContains(rule.Resources, "*")
	hasWildcardVerb := sliceContains(rule.Verbs, "*")

	// RBAC-001: Full wildcard (*/*/*)
	if hasWildcardGroup && hasWildcardRes && hasWildcardVerb && len(rule.ResourceNames) == 0 {
		sev := SeverityCritical
		if !clusterScoped {
			sev = SeverityHigh
		}
		add("RBAC-001", &sev, 0, 1, "apiGroups=[*] resources=[*] verbs=[*]", nil)
		return hits
	}
	// Core or multi-group wildcard resources + wildcard verbs
	if hasWildcardRes && hasWildcardVerb && len(rule.ResourceNames) == 0 && (hasWildcardGroup || sliceContains(rule.APIGroups, "")) {
		sev := SeverityCritical
		if !clusterScoped {
			sev = SeverityHigh
		}
		add("RBAC-001", &sev, 52, 1, "resources=[*] verbs=[*]", nil)
	}

	// RBAC-002: Impersonation
	for _, res := range []string{"users", "groups", "serviceaccounts", "userextras"} {
		if m := RuleMatches(rule, RuleQuery{Verb: "impersonate", APIGroup: "", Resource: res}); m.Matched {
			sev := SeverityCritical
			if len(m.RestrictedNames) > 0 && !sliceContains(m.RestrictedNames, "system:masters") {
				sev = SeverityHigh
			}
			add("RBAC-002", &sev, 0, 1, "impersonate "+res, m.RestrictedNames)
			break
		}
	}

	// RBAC-003: RBAC bind
	for _, res := range []string{"clusterroles", "roles"} {
		if m := RuleMatches(rule, RuleQuery{Verb: "bind", APIGroup: "rbac.authorization.k8s.io", Resource: res}); m.Matched {
			sev := SeverityCritical
			if res == "roles" && !clusterScoped {
				sev = SeverityHigh
			}
			add("RBAC-003", &sev, 0, 1, "bind rbac/"+res, m.RestrictedNames)
			break
		}
	}

	// RBAC-004: RBAC escalate
	for _, res := range []string{"clusterroles", "roles"} {
		if m := RuleMatches(rule, RuleQuery{Verb: "escalate", APIGroup: "rbac.authorization.k8s.io", Resource: res}); m.Matched {
			sev := SeverityCritical
			if res == "roles" && !clusterScoped {
				sev = SeverityHigh
			}
			add("RBAC-004", &sev, 0, 1, "escalate rbac/"+res, m.RestrictedNames)
			break
		}
	}

	// RBAC-005: Binding mutation
	for _, res := range []string{"clusterrolebindings", "rolebindings"} {
		for _, verb := range []string{"create", "update", "patch"} {
			if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "rbac.authorization.k8s.io", Resource: res}); m.Matched {
				sev := SeverityHigh
				if res == "clusterrolebindings" && clusterScoped {
					sev = SeverityCritical
				}
				add("RBAC-005", &sev, 0, 2, verb+" rbac/"+res, m.RestrictedNames)
				break
			}
		}
		if seen["RBAC-005"] {
			break
		}
	}

	// RBAC-006: Role mutation & Aggregated ClusterRole injection
	for _, res := range []string{"clusterroles", "roles"} {
		for _, verb := range []string{"create", "update", "patch"} {
			if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "rbac.authorization.k8s.io", Resource: res}); m.Matched {
				sev := SeverityHigh
				if res == "clusterroles" && clusterScoped {
					sev = SeverityCritical
				}
				add("RBAC-006", &sev, 0, 2, verb+" rbac/"+res, m.RestrictedNames)
				break
			}
		}
		if seen["RBAC-006"] {
			break
		}
	}

	// RBAC-007: Pod & Workload controller creation / modification
	workloadTargets := []struct {
		group string
		res   string
		score int
	}{
		{"", "pods", 35},
		{"apps", "deployments", 30},
		{"apps", "daemonsets", 35},
		{"apps", "statefulsets", 30},
		{"apps", "replicasets", 30},
		{"batch", "jobs", 30},
		{"batch", "cronjobs", 30},
		{"", "replicationcontrollers", 30},
	}
	for _, wt := range workloadTargets {
		verbs := []string{"create", "update", "patch"}
		if wt.group == "" && wt.res == "pods" {
			// Pod.Spec (serviceAccountName, securityContext, volumes) is immutable on update/patch.
			verbs = []string{"create"}
		}
		for _, verb := range verbs {
			if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: wt.group, Resource: wt.res}); m.Matched {
				grpLabel := wt.group
				if grpLabel == "" {
					grpLabel = "core"
				}
				sev := SeverityHigh
				add("RBAC-007", &sev, wt.score, 2, verb+" "+grpLabel+"/"+wt.res, m.RestrictedNames)
				break
			}
		}
		if seen["RBAC-007"] {
			break
		}
	}

	// RBAC-008: pods/exec, pods/attach, pods/ephemeralcontainers
	for _, sub := range []string{"exec", "attach", "ephemeralcontainers"} {
		for _, verb := range []string{"create", "get", "update", "patch"} {
			if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "", Resource: "pods", Subresource: sub}); m.Matched {
				sev := SeverityHigh
				add("RBAC-008", &sev, 35, 2, verb+" core/pods/"+sub, m.RestrictedNames)
				break
			}
		}
		if seen["RBAC-008"] {
			break
		}
	}

	// RBAC-009: Secrets read
	for _, verb := range []string{"get", "list", "watch"} {
		if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "", Resource: "secrets"}); m.Matched {
			sev := SeverityHigh
			w := 3
			score := 35
			if clusterScoped && len(m.RestrictedNames) == 0 {
				sev = SeverityCritical
				w = 2
				score = 40
			} else if len(m.RestrictedNames) > 0 {
				sev = SeverityMedium
				w = 4
				score = 20
			}
			add("RBAC-009", &sev, score, w, verb+" core/secrets", m.RestrictedNames)
			break
		}
	}

	// RBAC-010: serviceaccounts/token minting
	if m := RuleMatches(rule, RuleQuery{Verb: "create", APIGroup: "", Resource: "serviceaccounts", Subresource: "token"}); m.Matched {
		sev := SeverityCritical
		if !clusterScoped && len(m.RestrictedNames) > 0 {
			sev = SeverityHigh
		}
		add("RBAC-010", &sev, 45, 1, "create core/serviceaccounts/token", m.RestrictedNames)
	}

	// RBAC-011: CSR create / approve / signers (single rule check; full multi-rule combo checked in ClassifyRuleSet)
	if m := RuleMatches(rule, RuleQuery{Verb: "approve", APIGroup: "certificates.k8s.io", Resource: "signers"}); m.Matched {
		sev := SeverityHigh
		if len(m.RestrictedNames) == 0 || hasKubeAPIClientSigner(m.RestrictedNames) {
			sev = SeverityCritical
		}
		add("RBAC-011", &sev, 45, 2, "approve certificates.k8s.io/signers", m.RestrictedNames)
	} else if m := RuleMatches(rule, RuleQuery{Verb: "update", APIGroup: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approval"}); m.Matched {
		sev := SeverityHigh
		add("RBAC-011", &sev, 35, 3, "update certificatesigningrequests/approval", m.RestrictedNames)
	}

	// RBAC-012: Admission Webhook / ValidatingAdmissionPolicy hijack
	for _, res := range []string{"mutatingwebhookconfigurations", "validatingwebhookconfigurations", "validatingadmissionpolicies", "validatingadmissionpolicybindings"} {
		for _, verb := range []string{"create", "update", "patch"} {
			if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "admissionregistration.k8s.io", Resource: res}); m.Matched {
				sev := SeverityCritical
				add("RBAC-012", &sev, 45, 2, verb+" admissionregistration.k8s.io/"+res, m.RestrictedNames)
				break
			}
		}
		if seen["RBAC-012"] {
			break
		}
	}

	// RBAC-013: nodes/proxy & pods/proxy (skip cluster-scoped nodes/proxy when evaluating namespaced bindings
	// so wildcard "*/proxy" rules still match pods/proxy instead of breaking early on nodes/proxy).
	for _, target := range []struct {
		res string
		sev Severity
		w   int
	}{
		{"nodes", SeverityCritical, 1},
		{"pods", SeverityHigh, 2},
	} {
		if target.res == "nodes" && !clusterScoped {
			continue
		}
		for _, verb := range []string{"create", "get", "update", "patch"} {
			if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "", Resource: target.res, Subresource: "proxy"}); m.Matched {
				sev := target.sev
				add("RBAC-013", &sev, 45, target.w, verb+" core/"+target.res+"/proxy", m.RestrictedNames)
				break
			}
		}
		if seen["RBAC-013"] {
			break
		}
	}

	// RBAC-014: PV hostPath injection, nodes/status or pods/status write, wildcard nonResourceURLs
	if m := RuleMatches(rule, RuleQuery{Verb: "create", APIGroup: "", Resource: "persistentvolumes"}); m.Matched {
		sev := SeverityHigh
		add("RBAC-014", &sev, 30, 4, "create core/persistentvolumes (hostPath injection)", m.RestrictedNames)
	} else {
		for _, target := range []string{"nodes", "pods"} {
			for _, verb := range []string{"update", "patch"} {
				if m := RuleMatches(rule, RuleQuery{Verb: verb, APIGroup: "", Resource: target, Subresource: "status"}); m.Matched {
					sev := SeverityMedium
					add("RBAC-014", &sev, 20, 5, verb+" core/"+target+"/status", m.RestrictedNames)
					break
				}
			}
			if seen["RBAC-014"] {
				break
			}
		}
	}
	if !seen["RBAC-014"] && len(rule.NonResourceURLs) > 0 {
		for _, u := range rule.NonResourceURLs {
			if u == "*" || strings.HasPrefix(u, "/proxy") || strings.HasPrefix(u, "/debug") {
				sev := SeverityHigh
				add("RBAC-014", &sev, 28, 4, "nonResourceURLs=["+u+"]", nil)
				break
			}
		}
	}

	return hits
}

// HasFullCSRPrivilegeEscalation checks across a full rule set whether the principal has all three
// components required to mint a client certificate (CSR create + approval update + signers approve).
func HasFullCSRPrivilegeEscalation(ruleList []rbacv1.PolicyRule) (full bool, hasApprovalOnly bool) {
	var canCreateCSR, canApproveCSR, canApproveSigner bool
	for _, r := range ruleList {
		if RuleMatches(r, RuleQuery{Verb: "create", APIGroup: "certificates.k8s.io", Resource: "certificatesigningrequests"}).Matched {
			canCreateCSR = true
		}
		if RuleMatches(r, RuleQuery{Verb: "update", APIGroup: "certificates.k8s.io", Resource: "certificatesigningrequests", Subresource: "approval"}).Matched {
			canApproveCSR = true
		}
		if m := RuleMatches(r, RuleQuery{Verb: "approve", APIGroup: "certificates.k8s.io", Resource: "signers"}); m.Matched {
			if len(m.RestrictedNames) == 0 || hasKubeAPIClientSigner(m.RestrictedNames) {
				canApproveSigner = true
			}
		}
	}
	if canCreateCSR && canApproveCSR && canApproveSigner {
		return true, false
	}
	return false, canApproveCSR || canApproveSigner
}

func hasKubeAPIClientSigner(names []string) bool {
	for _, n := range names {
		if n == "*" || n == "kubernetes.io/kube-apiserver-client" || n == "kubernetes.io/*" {
			return true
		}
	}
	return false
}

// ClassifyRuleSet evaluates a slice of PolicyRules (e.g. a Role/ClusterRole) and returns deduplicated
// RiskMatches including multi-rule composite checks (such as full CSR escalation).
func ClassifyRuleSet(ruleList []rbacv1.PolicyRule, clusterScoped bool) []RiskMatch {
	byID := make(map[string]RiskMatch)
	for _, r := range ruleList {
		for _, hit := range ClassifyPolicyRule(r, clusterScoped) {
			if prev, ok := byID[hit.RuleID]; !ok || hit.Severity < prev.Severity || hit.BaseScore > prev.BaseScore {
				byID[hit.RuleID] = hit
			}
		}
	}

	// Refine RBAC-011 with full 3-part composite check across the rule set.
	fullCSR, partialCSR := HasFullCSRPrivilegeEscalation(ruleList)
	if fullCSR {
		def := riskDictByID["RBAC-011"]
		byID["RBAC-011"] = RiskMatch{
			RuleID:    def.ID,
			Category:  def.Category,
			Title:     def.Title,
			Severity:  SeverityCritical,
			BaseScore: 50,
			Weight:    2,
			MITRE:     def.MITRE,
			Evidence:  "CSR create + certificatesigningrequests/approval update + signers approve (kube-apiserver-client)",
		}
	} else if partialCSR {
		if prev, ok := byID["RBAC-011"]; ok && prev.Severity == SeverityCritical {
			prev.Severity = SeverityHigh
			prev.BaseScore = 35
			prev.Weight = 3
			byID["RBAC-011"] = prev
		}
	}

	out := make([]RiskMatch, 0, len(byID))
	for _, def := range RiskDictionary {
		if hit, ok := byID[def.ID]; ok {
			out = append(out, hit)
		}
	}
	return out
}

// IsHighRiskRule reports whether a single PolicyRule triggers any Critical or High severity rule
// in the unified RBAC risk dictionary.
func IsHighRiskRule(r rbacv1.PolicyRule) bool {
	hits := ClassifyPolicyRule(r, true)
	for _, h := range hits {
		if h.Severity <= SeverityHigh {
			return true
		}
	}
	return false
}

// HighestSeverity returns the worst Severity among matches (or SeverityInfo if empty).
func HighestSeverity(matches []RiskMatch) Severity {
	best := SeverityInfo
	for _, m := range matches {
		if m.Severity < best {
			best = m.Severity
		}
	}
	return best
}

// MaxBaseScore returns the highest BaseScore among matches (or 5 if non-empty benign rules exist).
func MaxBaseScore(matches []RiskMatch, hasAnyRules bool) int {
	best := 0
	for _, m := range matches {
		if m.BaseScore > best {
			best = m.BaseScore
		}
	}
	if best == 0 && hasAnyRules {
		return 5
	}
	return best
}

func sliceContains(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}
