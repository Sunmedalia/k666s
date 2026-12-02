package ir

import (
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
)

// analyzeRBACSecurity detects privilege escalation, anonymous exposure, wildcard roles,
// and credential-theft / lateral-movement permissions, returning both findings and a map of high-priv SAs.
func analyzeRBACSecurity(snap *k8s.IRSnapshot) ([]IRFinding, map[string]string) {
	highPrivSAs := make(map[string]string)
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil, highPrivSAs
	}
	var out []IRFinding
	cluster := snap.ClusterName

	roleMap := make(map[string]rbacv1.Role, len(snap.Roles))
	for _, r := range snap.Roles {
		roleMap[r.Namespace+"/"+r.Name] = r
	}
	crMap := make(map[string]rbacv1.ClusterRole, len(snap.ClusterRoles))
	for _, cr := range snap.ClusterRoles {
		crMap[cr.Name] = cr
	}

	inspectRules := func(rules []rbacv1.PolicyRule) (sev Severity, reasons []string, mitre string) {
		sev = SeverityInfo
		mitre = "T1098 Account Manipulation"
		bump := func(candidate Severity, candidateMITRE, reason string) {
			reasons = appendUnique(reasons, reason)
			if candidate < sev {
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
				bump(SeverityCritical, "T1078 Valid Accounts", "wildcard (*/*) full control")
				continue
			}
			if sliceHasAny(rule.Verbs, "impersonate", "escalate", "bind") {
				bump(SeverityCritical, "T1484 Privilege Escalation", "privilege escalation verbs (impersonate/escalate/bind)")
			}
			if hasCoreGroup && sliceHasAny(rule.Resources, "secrets", "*") && sliceHasAny(rule.Verbs, "get", "list", "watch", "*") {
				bump(SeverityHigh, "T1552.007 Container API Secrets", "secrets read access")
			}
			if hasCoreGroup && sliceHasAny(rule.Resources, "pods/exec", "pods/attach", "pods/ephemeralcontainers", "nodes/proxy") && sliceHasAny(rule.Verbs, "create", "get", "*") {
				bump(SeverityHigh, "T1609 Container Admin Command", "pods/exec, attach, or nodes/proxy lateral movement")
			}
			if hasCoreGroup && sliceHasAny(rule.Resources, "serviceaccounts/token") && sliceHasAny(rule.Verbs, "create", "*") {
				bump(SeverityHigh, "T1528 Steal Application Access Token", "serviceaccounts/token minting")
			}
			if hasRBACGroup && sliceHasAny(rule.Resources, "clusterrolebindings", "rolebindings", "clusterroles", "roles") && sliceHasAny(rule.Verbs, "create", "update", "patch", "*") {
				bump(SeverityCritical, "T1098 Account Manipulation", "RBAC policy/binding modification")
			}
			if hasAdmGroup && sliceHasAny(rule.Resources, "mutatingwebhookconfigurations", "validatingwebhookconfigurations") && sliceHasAny(rule.Verbs, "create", "update", "patch", "*") {
				bump(SeverityCritical, "T1556 Admission Webhook Backdoor", "admission webhook modification")
			}
		}
		return sev, reasons, mitre
	}

	// Inspect ClusterRoleBindings
	for _, crb := range snap.ClusterRoleBindings {
		isSys := isSystemRBACBinding("", crb.Name)
		var rules []rbacv1.PolicyRule
		if cr, ok := crMap[crb.RoleRef.Name]; ok {
			rules = cr.Rules
		}
		sev, reasons, mitre := inspectRules(rules)
		if crb.RoleRef.Name == "cluster-admin" {
			sev = SeverityCritical
			reasons = appendUnique(reasons, "cluster-admin superuser")
			mitre = "T1078 Valid Accounts"
		}

		for _, sub := range crb.Subjects {
			// Anonymous / unauthenticated binding check ALWAYS runs — even on system-prefixed names!
			if isAnonymousSubject(sub) && !isExpectedAnonymousRole(crb.RoleRef.Name) {
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    SeverityCritical,
					Category:    "PrivEsc",
					MITRE:       "T1078 Valid Accounts",
					Kind:        k8s.KindClusterRoleBindings,
					Name:        crb.Name,
					Title:       fmt.Sprintf("Unauthenticated subject %s bound to %s", sub.Name, crb.RoleRef.Name),
					Evidence:    fmt.Sprintf("ClusterRoleBinding/%s grants %s to %s/%s", crb.Name, crb.RoleRef.Name, sub.Kind, sub.Name),
					Remediation: "Delete or restrict ClusterRoleBinding immediately; never bind system:anonymous/unauthenticated to privileged roles",
					Timestamp:   crb.CreationTimestamp.Time,
				})
				continue
			}

			// Detect tampering of built-in cluster-admin binding (only Group/system:masters is expected).
			if crb.Name == "cluster-admin" {
				if sub.Kind == rbacv1.GroupKind && sub.Name == "system:masters" {
					continue
				}
				subLabel := sub.Kind + "/" + sub.Name
				if sub.Namespace != "" {
					subLabel = sub.Kind + "/" + sub.Namespace + "/" + sub.Name
				}
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    SeverityCritical,
					Category:    "PrivEsc",
					MITRE:       "T1078 Valid Accounts",
					Kind:        k8s.KindClusterRoleBindings,
					Name:        crb.Name,
					Title:       fmt.Sprintf("Built-in cluster-admin binding grants access to %s", subLabel),
					Evidence:    fmt.Sprintf("ClusterRoleBinding/cluster-admin includes non-standard subject %s", subLabel),
					Remediation: "Audit ClusterRoleBinding/cluster-admin immediately; remove unauthorized subjects",
					Timestamp:   crb.CreationTimestamp.Time,
				})
				continue
			}

			if isSys {
				continue
			}
			if sub.Kind == rbacv1.ServiceAccountKind && isSystemNS(sub.Namespace) {
				continue
			}
			if len(reasons) > 0 {
				if sub.Kind == rbacv1.ServiceAccountKind && sub.Namespace != "" {
					highPrivSAs[sub.Namespace+"/"+sub.Name] = fmt.Sprintf("CRB/%s -> %s (%s)", crb.Name, crb.RoleRef.Name, strings.Join(reasons, "; "))
				}
				subLabel := sub.Kind + "/" + sub.Name
				if sub.Namespace != "" {
					subLabel = sub.Kind + "/" + sub.Namespace + "/" + sub.Name
				}
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    sev,
					Category:    "PrivEsc",
					MITRE:       mitre,
					Kind:        k8s.KindClusterRoleBindings,
					Name:        crb.Name,
					Title:       fmt.Sprintf("%s granted %s", subLabel, crb.RoleRef.Name),
					Evidence:    fmt.Sprintf("ClusterRoleBinding/%s -> ClusterRole/%s: %s", crb.Name, crb.RoleRef.Name, strings.Join(reasons, "; ")),
					Remediation: "Audit subject legitimacy; replace with least-privilege namespaced RoleBinding or delete binding",
					Timestamp:   crb.CreationTimestamp.Time,
				})
			}
		}
	}

	// Inspect RoleBindings
	for _, rb := range snap.RoleBindings {
		isSys := isSystemRBACBinding(rb.Namespace, rb.Name)
		var rules []rbacv1.PolicyRule
		if rb.RoleRef.Kind == "Role" {
			if r, ok := roleMap[rb.Namespace+"/"+rb.RoleRef.Name]; ok {
				rules = r.Rules
			}
		} else if cr, ok := crMap[rb.RoleRef.Name]; ok {
			rules = cr.Rules
		}
		sev, reasons, mitre := inspectRules(rules)
		if rb.RoleRef.Name == "cluster-admin" || rb.RoleRef.Name == "admin" {
			if SeverityHigh < sev {
				sev = SeverityHigh
			}
			reasons = appendUnique(reasons, rb.RoleRef.Name+" namespace privilege")
		}

		for _, sub := range rb.Subjects {
			// Anonymous / unauthenticated bindings are ALWAYS flagged, even inside kube-system.
			if isAnonymousSubject(sub) && !isExpectedAnonymousRole(rb.RoleRef.Name) {
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    SeverityCritical,
					Category:    "PrivEsc",
					MITRE:       "T1078 Valid Accounts",
					Kind:        k8s.KindRoleBindings,
					Namespace:   rb.Namespace,
					Name:        rb.Name,
					Title:       fmt.Sprintf("Unauthenticated subject %s bound in ns %s", sub.Name, rb.Namespace),
					Evidence:    fmt.Sprintf("RoleBinding %s/%s grants %s/%s to %s", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name, sub.Name),
					Remediation: "Remove anonymous/unauthenticated subject from RoleBinding immediately",
					Timestamp:   rb.CreationTimestamp.Time,
				})
				continue
			}
			if isSys {
				continue
			}
			sns := sub.Namespace
			if sns == "" {
				sns = rb.Namespace
			}
			if sub.Kind == rbacv1.ServiceAccountKind && isSystemNS(sns) {
				continue
			}
			if len(reasons) > 0 {
				if sub.Kind == rbacv1.ServiceAccountKind {
					if _, exists := highPrivSAs[sns+"/"+sub.Name]; !exists {
						highPrivSAs[sns+"/"+sub.Name] = fmt.Sprintf("RB/%s -> %s (%s)", rb.Name, rb.RoleRef.Name, strings.Join(reasons, "; "))
					}
				}
				if sev <= SeverityHigh {
					out = append(out, IRFinding{
						Cluster:     cluster,
						Severity:    sev,
						Category:    "PrivEsc",
						MITRE:       mitre,
						Kind:        k8s.KindRoleBindings,
						Namespace:   rb.Namespace,
						Name:        rb.Name,
						Title:       fmt.Sprintf("High-privilege RoleBinding to %s/%s", sub.Kind, sub.Name),
						Evidence:    fmt.Sprintf("RoleBinding %s/%s -> %s/%s: %s", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name, strings.Join(reasons, "; ")),
						Remediation: "Review with 'I' (Can-I) and reduce verbs/resources to strict minimum",
						Timestamp:   rb.CreationTimestamp.Time,
					})
				}
			}
		}
	}

	return out, highPrivSAs
}

func isExpectedAnonymousRole(roleName string) bool {
	return roleName == "system:public-info-viewer" || roleName == "system:discovery" || roleName == "system:basic-user"
}

func isSystemRBACBinding(ns, name string) bool {
	if isSystemNS(ns) {
		return true
	}
	return strings.HasPrefix(name, "system:") || strings.HasPrefix(name, "kubeadm:") || name == "cluster-admin"
}

func isAnonymousSubject(sub rbacv1.Subject) bool {
	lower := strings.ToLower(sub.Name)
	return lower == "system:anonymous" || lower == "system:unauthenticated"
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

func appendUnique(xs []string, val string) []string {
	for _, x := range xs {
		if x == val {
			return xs
		}
	}
	return append(xs, val)
}

func minSev(a, b Severity) Severity {
	if a < b {
		return a
	}
	return b
}
