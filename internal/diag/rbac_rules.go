package diag

import (
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

func analyzeRBAC(snap *k8s.ClusterSnapshot) []Finding {
	var out []Finding
	if snap == nil {
		return out
	}

	idx := rbac.BuildIndex(rbac.InputFromClusterSnapshot("", snap))
	wl := rbac.DefaultWhitelist()

	roleSet := make(map[string]bool, len(snap.Roles))
	for _, r := range snap.Roles {
		roleSet[r.Namespace+"/"+r.Name] = true
	}
	crSet := make(map[string]bool, len(snap.ClusterRoles))
	for _, cr := range snap.ClusterRoles {
		crSet[cr.Name] = true
	}
	saSet := make(map[string]bool, len(snap.ServiceAccounts))
	for _, sa := range snap.ServiceAccounts {
		saSet[sa.Namespace+"/"+sa.Name] = true
	}
	allNS := snap.Namespace == "" || snap.Namespace == "all" || snap.Namespace == "*"

	roleRiskInfo := func(roleKind, roleNS, roleName string, clusterScoped bool) (highPriv bool, isClusterAdminEquiv bool, summary string) {
		var matches []rbac.RiskMatch
		var aggFrom []string
		if roleKind == "ClusterRole" {
			rs := rbac.EvaluateClusterRoleRisks(idx, roleName)
			matches = rs.Matches
			aggFrom = rs.ContributingRoles
		} else {
			rs := rbac.EvaluateRoleRisks(idx, roleNS, roleName)
			matches = rs.Matches
		}
		var reasons []string
		for _, m := range matches {
			if m.Severity <= rbac.SeverityHigh {
				highPriv = true
				reasons = append(reasons, m.RuleID+":"+m.Evidence)
			}
			if m.RuleID == "RBAC-001" && clusterScoped {
				isClusterAdminEquiv = true
			}
		}
		if roleName == "cluster-admin" {
			highPriv = true
			if clusterScoped {
				isClusterAdminEquiv = true
			}
			if len(reasons) == 0 {
				reasons = append(reasons, "cluster-admin")
			}
		} else if roleName == "admin" || roleName == "edit" {
			highPriv = true
			if len(reasons) == 0 {
				reasons = append(reasons, roleName)
			}
		}
		summary = strings.Join(reasons, "; ")
		if len(aggFrom) > 0 && summary != "" {
			summary += fmt.Sprintf(" [aggregated from: %s]", strings.Join(aggFrom, ", "))
		}
		return highPriv, isClusterAdminEquiv, summary
	}

	for _, rb := range snap.RoleBindings {
		isSys := wl.IsBindingExempt("RoleBinding", rb.Namespace, rb.Name)
		highPriv, _, riskSummary := roleRiskInfo(rb.RoleRef.Kind, rb.Namespace, rb.RoleRef.Name, false)

		if !isSys {
			if rb.RoleRef.Kind == "Role" && len(snap.Roles) > 0 && !roleSet[rb.Namespace+"/"+rb.RoleRef.Name] {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC DanglingRef",
					Kind:       k8s.KindRoleBindings,
					Namespace:  rb.Namespace,
					Name:       rb.Name,
					Title:      fmt.Sprintf("Missing Role/%s", rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("RoleBinding %s/%s references missing Role/%s", rb.Namespace, rb.Name, rb.RoleRef.Name),
					Suggestion: "Create the missing Role or press 'E' to fix roleRef.name",
				})
			} else if rb.RoleRef.Kind == "ClusterRole" && len(snap.ClusterRoles) > 0 && !crSet[rb.RoleRef.Name] {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC DanglingRef",
					Kind:       k8s.KindRoleBindings,
					Namespace:  rb.Namespace,
					Name:       rb.Name,
					Title:      fmt.Sprintf("Missing ClusterRole/%s", rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("RoleBinding %s/%s references missing ClusterRole/%s", rb.Namespace, rb.Name, rb.RoleRef.Name),
					Suggestion: "Verify ClusterRole name or delete the stale RoleBinding",
				})
			}
		}

		for _, sub := range rb.Subjects {
			if rbac.IsAnonymousSubject(sub) && !rbac.IsExpectedAnonymousRole(rb.RoleRef.Name) {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "RBAC Anonymous",
					Kind:       k8s.KindRoleBindings,
					Namespace:  rb.Namespace,
					Name:       rb.Name,
					Title:      fmt.Sprintf("Unauthenticated subject %s bound to %s", sub.Name, rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("RoleBinding %s/%s grants %s/%s to %s/%s", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name, sub.Kind, sub.Name),
					Suggestion: "Remove system:anonymous / system:unauthenticated subject from RoleBinding immediately",
				})
				continue
			}
			if isSys {
				continue
			}

			if sub.Kind == rbacv1.GroupKind && highPriv && isImplicitSAGroup(sub.Name) {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC OverPrivileged",
					Kind:       k8s.KindRoleBindings,
					Namespace:  rb.Namespace,
					Name:       rb.Name,
					Title:      fmt.Sprintf("Broad implicit group %s bound to high-risk %s", sub.Name, rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("RoleBinding %s/%s grants high-risk permissions (%s) to implicit group %s", rb.Namespace, rb.Name, riskSummary, sub.Name),
					Suggestion: "Replace broad implicit group subject with explicit least-privilege ServiceAccounts",
				})
				continue
			}

			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			sns := sub.Namespace
			if sns == "" {
				sns = rb.Namespace
			}
			if len(snap.ServiceAccounts) > 0 && (allNS || sns == snap.Namespace) && !saSet[sns+"/"+sub.Name] {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC MissingSA",
					Kind:       k8s.KindRoleBindings,
					Namespace:  rb.Namespace,
					Name:       rb.Name,
					Title:      fmt.Sprintf("Missing SA %s/%s", sns, sub.Name),
					RootCause:  fmt.Sprintf("RoleBinding %s/%s grants permissions to nonexistent ServiceAccount %s/%s", rb.Namespace, rb.Name, sns, sub.Name),
					Suggestion: "Press '9' then 'a' to create the ServiceAccount or remove the invalid binding",
				})
			}
			if sub.Name == "default" && highPriv {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC OverPrivileged",
					Kind:       k8s.KindServiceAccounts,
					Namespace:  sns,
					Name:       sub.Name,
					Title:      fmt.Sprintf("default SA bound to %s", rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("Default ServiceAccount %s/default receives high-risk %s (%s) via RoleBinding/%s", sns, rb.RoleRef.Name, riskSummary, rb.Name),
					Suggestion: "Create a dedicated least-privilege ServiceAccount instead of elevating default SA",
				})
			}
		}
	}

	for _, crb := range snap.ClusterRoleBindings {
		isSys := wl.IsBindingExempt("ClusterRoleBinding", "", crb.Name)
		highPriv, isAdminEquiv, riskSummary := roleRiskInfo("ClusterRole", "", crb.RoleRef.Name, true)

		// Unconditional anonymous & built-in cluster-admin tampering checks.
		for _, sub := range crb.Subjects {
			if rbac.IsAnonymousSubject(sub) && !rbac.IsExpectedAnonymousRole(crb.RoleRef.Name) {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "RBAC Anonymous",
					Kind:       k8s.KindClusterRoleBindings,
					Name:       crb.Name,
					Title:      fmt.Sprintf("Unauthenticated subject %s bound to %s", sub.Name, crb.RoleRef.Name),
					RootCause:  fmt.Sprintf("ClusterRoleBinding %s grants %s to %s/%s", crb.Name, crb.RoleRef.Name, sub.Kind, sub.Name),
					Suggestion: "Delete or restrict ClusterRoleBinding immediately; never bind anonymous/unauthenticated to privileged roles",
				})
			}
			if crb.Name == "cluster-admin" && rbac.IsClusterAdminTamperedSubject(sub) {
				out = append(out, Finding{
					Severity:   SeverityCritical,
					Category:   "RBAC ClusterAdmin",
					Kind:       k8s.KindClusterRoleBindings,
					Name:       crb.Name,
					Title:      fmt.Sprintf("Built-in cluster-admin tampered with %s/%s", sub.Kind, sub.Name),
					RootCause:  fmt.Sprintf("Built-in ClusterRoleBinding/cluster-admin includes unexpected subject %s/%s", sub.Kind, sub.Name),
					Suggestion: "Audit ClusterRoleBinding/cluster-admin and remove unauthorized subjects immediately",
				})
			}
		}

		if isSys {
			continue
		}
		if !allNS && !crbTouchesNamespace(crb.Subjects, snap.Namespace) {
			continue
		}
		if len(snap.ClusterRoles) > 0 && !crSet[crb.RoleRef.Name] {
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "RBAC DanglingRef",
				Kind:       k8s.KindClusterRoleBindings,
				Name:       crb.Name,
				Title:      fmt.Sprintf("Missing ClusterRole/%s", crb.RoleRef.Name),
				RootCause:  fmt.Sprintf("ClusterRoleBinding %s references missing ClusterRole/%s", crb.Name, crb.RoleRef.Name),
				Suggestion: "Verify ClusterRole name or remove the stale ClusterRoleBinding",
			})
		}

		for _, sub := range crb.Subjects {
			if sub.Kind == rbacv1.GroupKind && highPriv && isImplicitSAGroup(sub.Name) {
				sev := SeverityWarning
				if isAdminEquiv {
					sev = SeverityCritical
				}
				out = append(out, Finding{
					Severity:   sev,
					Category:   "RBAC OverPrivileged",
					Kind:       k8s.KindClusterRoleBindings,
					Name:       crb.Name,
					Title:      fmt.Sprintf("Implicit group %s has cluster-wide %s", sub.Name, crb.RoleRef.Name),
					RootCause:  fmt.Sprintf("ClusterRoleBinding %s grants %s (%s) to implicit group %s", crb.Name, crb.RoleRef.Name, riskSummary, sub.Name),
					Suggestion: "Never bind high-privilege ClusterRoles to system:authenticated or system:serviceaccounts",
				})
				continue
			}

			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			if !isSystemNS(sub.Namespace) && isAdminEquiv {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC ClusterAdmin",
					Kind:       k8s.KindClusterRoleBindings,
					Name:       crb.Name,
					Title:      fmt.Sprintf("Non-system SA %s/%s has %s", sub.Namespace, sub.Name, crb.RoleRef.Name),
					RootCause:  fmt.Sprintf("ClusterRoleBinding %s grants cluster-admin equivalent privileges (%s) to %s/%s", crb.Name, riskSummary, sub.Namespace, sub.Name),
					Suggestion: "Press Enter to review binding and restrict to least-privilege Role/ClusterRole",
				})
			}
			if sub.Name == "default" && !isSystemNS(sub.Namespace) && highPriv {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC OverPrivileged",
					Kind:       k8s.KindServiceAccounts,
					Namespace:  sub.Namespace,
					Name:       sub.Name,
					Title:      fmt.Sprintf("default SA bound to cluster role %s", crb.RoleRef.Name),
					RootCause:  fmt.Sprintf("Default SA %s/default receives cluster-wide %s (%s) via ClusterRoleBinding/%s", sub.Namespace, crb.RoleRef.Name, riskSummary, crb.Name),
					Suggestion: "Remove cluster-wide privileges from default SA and use a dedicated ServiceAccount",
				})
			}
		}
	}

	return out
}

func isSystemNS(ns string) bool {
	return k8s.IsSystemNamespace(ns)
}

func isImplicitSAGroup(name string) bool {
	return name == "system:authenticated" || name == "system:serviceaccounts" || strings.HasPrefix(name, "system:serviceaccounts:")
}

func crbTouchesNamespace(subs []rbacv1.Subject, ns string) bool {
	for _, s := range subs {
		if s.Kind == rbacv1.ServiceAccountKind && s.Namespace == ns {
			return true
		}
		if s.Kind == rbacv1.GroupKind && (s.Name == "system:authenticated" || s.Name == "system:serviceaccounts" || s.Name == "system:serviceaccounts:"+ns) {
			return true
		}
	}
	return false
}
