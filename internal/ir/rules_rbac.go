package ir

import (
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

// analyzeRBACSecurity detects privilege escalation, anonymous exposure, wildcard roles,
// implicit-group inheritance, aggregated ClusterRole injections, and credential-theft /
// lateral-movement permissions using the unified internal/rbac dictionary.
func analyzeRBACSecurity(snap *k8s.IRSnapshot) ([]IRFinding, map[string]string) {
	highPrivSAs := make(map[string]string)
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil, highPrivSAs
	}
	var out []IRFinding
	cluster := snap.ClusterName

	idx := rbac.BuildIndex(rbac.InputFromIRSnapshot(snap))
	wl := rbac.DefaultWhitelist()

	inspectRole := func(roleKind, roleNS, roleName string, clusterScoped bool) (sev Severity, reasons []string, mitre string, aggFrom []string) {
		sev = SeverityInfo
		mitre = "T1098 Account Manipulation"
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
			irSev := mapRBACSeverity(m.Severity)
			reasons = appendUnique(reasons, fmt.Sprintf("%s (%s)", m.RuleID, m.Evidence))
			if irSev < sev {
				sev = irSev
				mitre = m.MITRE
			}
		}
		return sev, reasons, mitre, aggFrom
	}

	// Track implicit group high-priv grants so Pods mounting affected SAs are also flagged.
	groupHighPriv := make(map[string]string)

	// Inspect ClusterRoleBindings
	for _, crb := range snap.ClusterRoleBindings {
		isSys := wl.IsBindingExempt("ClusterRoleBinding", "", crb.Name)
		sev, reasons, mitre, aggFrom := inspectRole("ClusterRole", "", crb.RoleRef.Name, true)
		if crb.RoleRef.Name == "cluster-admin" {
			sev = SeverityCritical
			reasons = appendUnique(reasons, "cluster-admin superuser")
			mitre = "T1078 Valid Accounts"
		}
		aggTag := ""
		if len(aggFrom) > 0 {
			aggTag = fmt.Sprintf(" [Aggregated<-%s]", strings.Join(aggFrom, ","))
		}

		for _, sub := range crb.Subjects {
			// Anonymous / unauthenticated binding check ALWAYS runs — even on system-prefixed names!
			if rbac.IsAnonymousSubject(sub) && !rbac.IsExpectedAnonymousRole(crb.RoleRef.Name) {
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
				if !rbac.IsClusterAdminTamperedSubject(sub) {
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
			if len(reasons) > 0 && sev <= SeverityHigh {
				reasonDesc := fmt.Sprintf("CRB/%s -> %s%s (%s)", crb.Name, crb.RoleRef.Name, aggTag, strings.Join(reasons, "; "))
				if sub.Kind == rbacv1.ServiceAccountKind && sub.Namespace != "" {
					highPrivSAs[sub.Namespace+"/"+sub.Name] = reasonDesc
				} else if sub.Kind == rbacv1.GroupKind && isImplicitSAGroup(sub.Name) {
					groupHighPriv[sub.Name] = reasonDesc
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
					Evidence:    fmt.Sprintf("ClusterRoleBinding/%s -> ClusterRole/%s%s: %s", crb.Name, crb.RoleRef.Name, aggTag, strings.Join(reasons, "; ")),
					Remediation: "Audit subject legitimacy; replace with least-privilege namespaced RoleBinding or delete binding",
					Timestamp:   crb.CreationTimestamp.Time,
				})
			}
		}
	}

	// Inspect RoleBindings
	for _, rb := range snap.RoleBindings {
		isSys := wl.IsBindingExempt("RoleBinding", rb.Namespace, rb.Name)
		sev, reasons, mitre, aggFrom := inspectRole(rb.RoleRef.Kind, rb.Namespace, rb.RoleRef.Name, false)
		if rb.RoleRef.Name == "cluster-admin" || rb.RoleRef.Name == "admin" {
			if SeverityHigh < sev {
				sev = SeverityHigh
			}
			reasons = appendUnique(reasons, rb.RoleRef.Name+" namespace privilege")
		}
		aggTag := ""
		if len(aggFrom) > 0 {
			aggTag = fmt.Sprintf(" [Aggregated<-%s]", strings.Join(aggFrom, ","))
		}

		for _, sub := range rb.Subjects {
			// Anonymous / unauthenticated bindings are ALWAYS flagged, even inside kube-system.
			if rbac.IsAnonymousSubject(sub) && !rbac.IsExpectedAnonymousRole(rb.RoleRef.Name) {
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
			if len(reasons) > 0 && sev <= SeverityHigh {
				reasonDesc := fmt.Sprintf("RB/%s/%s -> %s%s (%s)", rb.Namespace, rb.Name, rb.RoleRef.Name, aggTag, strings.Join(reasons, "; "))
				if sub.Kind == rbacv1.ServiceAccountKind {
					if _, exists := highPrivSAs[sns+"/"+sub.Name]; !exists {
						highPrivSAs[sns+"/"+sub.Name] = reasonDesc
					}
				} else if sub.Kind == rbacv1.GroupKind && isImplicitSAGroup(sub.Name) {
					if _, exists := groupHighPriv[sub.Name]; !exists {
						groupHighPriv[sub.Name] = reasonDesc
					}
				}
				out = append(out, IRFinding{
					Cluster:     cluster,
					Severity:    sev,
					Category:    "PrivEsc",
					MITRE:       mitre,
					Kind:        k8s.KindRoleBindings,
					Namespace:   rb.Namespace,
					Name:        rb.Name,
					Title:       fmt.Sprintf("High-privilege RoleBinding to %s/%s", sub.Kind, sub.Name),
					Evidence:    fmt.Sprintf("RoleBinding %s/%s -> %s/%s%s: %s", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name, aggTag, strings.Join(reasons, "; ")),
					Remediation: "Review with 'I' (Can-I) or 'A' (RBAC Audit) and reduce verbs/resources to strict minimum",
					Timestamp:   rb.CreationTimestamp.Time,
				})
			}
		}
	}

	// Propagate implicit-group high-privilege grants onto concrete non-system ServiceAccounts mounted by Pods.
	if len(groupHighPriv) > 0 {
		for _, p := range snap.Pods {
			if isSystemNS(p.Namespace) {
				continue
			}
			saName := p.Spec.ServiceAccountName
			if saName == "" {
				saName = "default"
			}
			key := p.Namespace + "/" + saName
			if _, already := highPrivSAs[key]; already {
				continue
			}
			for _, gName := range []string{"system:serviceaccounts:" + p.Namespace, "system:serviceaccounts", "system:authenticated"} {
				if desc, ok := groupHighPriv[gName]; ok {
					highPrivSAs[key] = fmt.Sprintf("[via Group:%s] %s", gName, desc)
					break
				}
			}
		}
	}

	return out, highPrivSAs
}

func mapRBACSeverity(s rbac.Severity) Severity {
	switch s {
	case rbac.SeverityCritical:
		return SeverityCritical
	case rbac.SeverityHigh:
		return SeverityHigh
	case rbac.SeverityMedium:
		return SeverityMedium
	case rbac.SeverityLow:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func isSystemRBACBinding(ns, name string) bool {
	kind := "ClusterRoleBinding"
	if ns != "" {
		kind = "RoleBinding"
	}
	return rbac.DefaultWhitelist().IsBindingExempt(kind, ns, name)
}

func isImplicitSAGroup(name string) bool {
	return name == "system:authenticated" || name == "system:serviceaccounts" || strings.HasPrefix(name, "system:serviceaccounts:")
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
