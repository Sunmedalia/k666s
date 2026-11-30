package diag

import (
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
)

func analyzeRBAC(snap *k8s.ClusterSnapshot) []Finding {
	var out []Finding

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

	for _, rb := range snap.RoleBindings {
		if isSystemRBAC(rb.Namespace, rb.Name) {
			continue
		}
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

		for _, sub := range rb.Subjects {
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
			if sub.Name == "default" && isHighPrivilegeRoleName(rb.RoleRef.Name) {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC OverPrivileged",
					Kind:       k8s.KindServiceAccounts,
					Namespace:  sns,
					Name:       sub.Name,
					Title:      fmt.Sprintf("default SA bound to %s", rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("Default ServiceAccount %s/default receives %s via RoleBinding/%s", sns, rb.RoleRef.Name, rb.Name),
					Suggestion: "Create a dedicated least-privilege ServiceAccount instead of elevating default SA",
				})
			}
		}
	}

	for _, crb := range snap.ClusterRoleBindings {
		if isSystemRBAC("", crb.Name) {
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
			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			if !isSystemNS(sub.Namespace) && crb.RoleRef.Name == "cluster-admin" {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC ClusterAdmin",
					Kind:       k8s.KindClusterRoleBindings,
					Name:       crb.Name,
					Title:      fmt.Sprintf("Non-system SA %s/%s has cluster-admin", sub.Namespace, sub.Name),
					RootCause:  fmt.Sprintf("ClusterRoleBinding %s grants cluster-admin to %s/%s", crb.Name, sub.Namespace, sub.Name),
					Suggestion: "Press Enter to review binding and restrict to least-privilege Role/ClusterRole",
				})
			}
			if sub.Name == "default" && !isSystemNS(sub.Namespace) && isHighPrivilegeRoleName(crb.RoleRef.Name) {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC OverPrivileged",
					Kind:       k8s.KindServiceAccounts,
					Namespace:  sub.Namespace,
					Name:       sub.Name,
					Title:      fmt.Sprintf("default SA bound to cluster role %s", crb.RoleRef.Name),
					RootCause:  fmt.Sprintf("Default SA %s/default receives cluster-wide %s via ClusterRoleBinding/%s", sub.Namespace, crb.RoleRef.Name, crb.Name),
					Suggestion: "Remove cluster-wide privileges from default SA and use a dedicated ServiceAccount",
				})
			}
		}
	}

	return out
}

func isSystemRBAC(ns, name string) bool {
	if isSystemNS(ns) {
		return true
	}
	return strings.HasPrefix(name, "system:") || name == "cluster-admin" || strings.HasPrefix(name, "kubeadm:")
}

func isSystemNS(ns string) bool {
	return ns == "kube-system" || ns == "kube-public" || ns == "kube-node-lease" || ns == "kube-flannel"
}

func isHighPrivilegeRoleName(name string) bool {
	return name == "cluster-admin" || name == "admin" || name == "edit"
}

func crbTouchesNamespace(subs []rbacv1.Subject, ns string) bool {
	for _, s := range subs {
		if s.Kind == rbacv1.ServiceAccountKind && s.Namespace == ns {
			return true
		}
	}
	return false
}
