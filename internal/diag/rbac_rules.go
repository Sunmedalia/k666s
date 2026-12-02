package diag

import (
	"context"
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
)

var (
	ruleRBACDanglingRef = RuleMeta{
		ID:              "K6D-SEC-006",
		Name:            "RBAC Dangling RoleRef or Missing ServiceAccount",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   6,
		MinProfile:      ProfileTriage,
		Description:     "Detects RoleBindings or ClusterRoleBindings pointing to nonexistent Roles, ClusterRoles, or ServiceAccounts.",
		Remediation:     "Create the missing Role/ServiceAccount or remove the stale RBAC binding.",
		RequiredRes:     nil,
	}
	ruleRBACOverPrivileged = RuleMeta{
		ID:              "K6D-SEC-007",
		Name:            "Over-Privileged ServiceAccount Binding",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   8,
		MinProfile:      ProfileTriage,
		Description:     "Detects non-system ServiceAccounts granted cluster-admin or default ServiceAccounts bound to high-privilege roles.",
		Remediation:     "Replace broad privileges with a dedicated least-privilege ServiceAccount and Role.",
		RequiredRes:     nil,
	}
)

type rbacAnalyzer struct{}

func (a *rbacAnalyzer) ID() string { return "rbac" }
func (a *rbacAnalyzer) Description() string {
	return "Checks RBAC dangling RoleRefs, missing ServiceAccounts, and over-privileged bindings"
}
func (a *rbacAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *rbacAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResServiceAccounts, ResRoles, ResClusterRoles, ResRoleBindings, ResClusterRoleBindings}
}
func (a *rbacAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleRBACDanglingRef,
		ruleRBACOverPrivileged,
	}
}

func (a *rbacAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	snap := ac.Index.Snap
	st := newStatTracker()
	var out []Finding

	enDangling := ac.IsRuleEnabled(ruleRBACDanglingRef.ID)
	enOverPriv := ac.IsRuleEnabled(ruleRBACOverPrivileged.ID)
	if !enDangling && !enOverPriv {
		return AnalyzerResult{}, nil
	}

	allNS := snap.Namespace == "" || snap.Namespace == "all" || snap.Namespace == "*"
	hasRoles := ac.HasResource(ResRoles) && len(snap.Roles) > 0
	hasClusterRoles := ac.HasResource(ResClusterRoles) && len(snap.ClusterRoles) > 0
	hasSAs := ac.HasResource(ResServiceAccounts) && len(snap.ServiceAccounts) > 0

	rbEvaluated := 0
	for i := range snap.RoleBindings {
		rb := &snap.RoleBindings[i]
		if isSystemRBAC(rb.Namespace, rb.Name) {
			continue
		}
		rbEvaluated++

		if enDangling {
			if rb.RoleRef.Kind == "Role" && hasRoles && ac.Index.RolesByKey[rb.Namespace+"/"+rb.RoleRef.Name] == nil {
				f := ac.NewFinding(ruleRBACDanglingRef, SeverityWarning, "RBAC DanglingRef", k8s.KindRoleBindings, rb.Namespace, rb.Name)
				f.Title = fmt.Sprintf("Missing Role/%s", rb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("RoleBinding %s/%s references missing Role/%s", rb.Namespace, rb.Name, rb.RoleRef.Name)
				f.Suggestion = "Create the missing Role or update roleRef.name / remove the stale RoleBinding"
				f.TUIHint = "Enter: Inspect RoleBinding | y: Edit YAML"
				f.Labels = rb.Labels
				f.Annotations = rb.Annotations
				out = append(out, f)
			} else if rb.RoleRef.Kind == "ClusterRole" && hasClusterRoles && ac.Index.ClusterRolesByName[rb.RoleRef.Name] == nil {
				f := ac.NewFinding(ruleRBACDanglingRef, SeverityWarning, "RBAC DanglingRef", k8s.KindRoleBindings, rb.Namespace, rb.Name)
				f.Title = fmt.Sprintf("Missing ClusterRole/%s", rb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("RoleBinding %s/%s references missing ClusterRole/%s", rb.Namespace, rb.Name, rb.RoleRef.Name)
				f.Suggestion = "Verify ClusterRole name or delete the stale RoleBinding"
				f.TUIHint = "Enter: Inspect RoleBinding | y: YAML"
				f.Labels = rb.Labels
				f.Annotations = rb.Annotations
				out = append(out, f)
			}
		}

		for _, sub := range rb.Subjects {
			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			sns := sub.Namespace
			if sns == "" {
				sns = rb.Namespace
			}
			if enDangling && hasSAs && (allNS || sns == snap.Namespace) && ac.Index.SAByKey[sns+"/"+sub.Name] == nil {
				f := ac.NewFinding(ruleRBACDanglingRef, SeverityWarning, "RBAC MissingSA", k8s.KindRoleBindings, rb.Namespace, rb.Name)
				f.Title = fmt.Sprintf("Missing SA %s/%s", sns, sub.Name)
				f.RootCause = fmt.Sprintf("RoleBinding %s/%s grants permissions to nonexistent ServiceAccount %s/%s", rb.Namespace, rb.Name, sns, sub.Name)
				f.Suggestion = "Create the missing ServiceAccount or remove the invalid subject from the RoleBinding"
				f.TUIHint = "9 then a: Create SA | Enter: Inspect Binding"
				f.Labels = rb.Labels
				f.Annotations = rb.Annotations
				out = append(out, f)
			}
			if enOverPriv && sub.Name == "default" && isHighPrivilegeRoleName(rb.RoleRef.Name) {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityWarning, "RBAC OverPrivileged", k8s.KindServiceAccounts, sns, sub.Name)
				f.Title = fmt.Sprintf("default SA bound to %s", rb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("Default ServiceAccount %s/default receives %s via RoleBinding/%s", sns, rb.RoleRef.Name, rb.Name)
				f.Suggestion = "Create a dedicated least-privilege ServiceAccount instead of elevating the default SA"
				f.TUIHint = "Enter: Effective Rules | I: Can-I Check"
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation:  "RoleBinding",
					Kind:      k8s.KindRoleBindings,
					Namespace: rb.Namespace,
					Name:      rb.Name,
					Status:    rb.RoleRef.Name,
					Health:    k8s.HealthWarn,
				})
				out = append(out, f)
			}
		}
	}

	crbEvaluated := 0
	for i := range snap.ClusterRoleBindings {
		crb := &snap.ClusterRoleBindings[i]
		if isSystemRBAC("", crb.Name) {
			continue
		}
		if !allNS && !crbTouchesNamespace(crb.Subjects, snap.Namespace) {
			continue
		}
		crbEvaluated++

		if enDangling && hasClusterRoles && ac.Index.ClusterRolesByName[crb.RoleRef.Name] == nil {
			f := ac.NewFinding(ruleRBACDanglingRef, SeverityWarning, "RBAC DanglingRef", k8s.KindClusterRoleBindings, "", crb.Name)
			f.Title = fmt.Sprintf("Missing ClusterRole/%s", crb.RoleRef.Name)
			f.RootCause = fmt.Sprintf("ClusterRoleBinding %s references missing ClusterRole/%s", crb.Name, crb.RoleRef.Name)
			f.Suggestion = "Verify ClusterRole name or remove the stale ClusterRoleBinding"
			f.TUIHint = "Enter: Inspect ClusterRoleBinding"
			f.Labels = crb.Labels
			f.Annotations = crb.Annotations
			out = append(out, f)
		}

		for _, sub := range crb.Subjects {
			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			if enDangling && hasSAs && sub.Namespace != "" && (allNS || sub.Namespace == snap.Namespace) && ac.Index.SAByKey[sub.Namespace+"/"+sub.Name] == nil {
				f := ac.NewFinding(ruleRBACDanglingRef, SeverityWarning, "RBAC MissingSA", k8s.KindClusterRoleBindings, "", crb.Name)
				f.Title = fmt.Sprintf("Missing SA %s/%s", sub.Namespace, sub.Name)
				f.RootCause = fmt.Sprintf("ClusterRoleBinding %s grants permissions to nonexistent ServiceAccount %s/%s", crb.Name, sub.Namespace, sub.Name)
				f.Suggestion = "Create the missing ServiceAccount or remove the stale subject from the ClusterRoleBinding"
				f.TUIHint = "Enter: Inspect ClusterRoleBinding"
				f.Labels = crb.Labels
				f.Annotations = crb.Annotations
				out = append(out, f)
			}
			if enOverPriv && !isSystemNS(sub.Namespace) && crb.RoleRef.Name == "cluster-admin" {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityCritical, "RBAC ClusterAdmin", k8s.KindClusterRoleBindings, "", crb.Name)
				f.Title = fmt.Sprintf("Non-system SA %s/%s has cluster-admin", sub.Namespace, sub.Name)
				f.RootCause = fmt.Sprintf("ClusterRoleBinding %s grants cluster-admin to %s/%s", crb.Name, sub.Namespace, sub.Name)
				f.Suggestion = "Review binding and restrict to a least-privilege Role or ClusterRole; run 'k666s ir scan' for forensic triage"
				f.TUIHint = "Enter: Inspect Binding | 0: IR Threat Hunt"
				f.Labels = crb.Labels
				f.Annotations = crb.Annotations
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation:  "ServiceAccount",
					Kind:      k8s.KindServiceAccounts,
					Namespace: sub.Namespace,
					Name:      sub.Name,
					Status:    "cluster-admin",
					Health:    k8s.HealthError,
				})
				out = append(out, f)
			}
			if enOverPriv && sub.Name == "default" && !isSystemNS(sub.Namespace) && isHighPrivilegeRoleName(crb.RoleRef.Name) {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityWarning, "RBAC OverPrivileged", k8s.KindServiceAccounts, sub.Namespace, sub.Name)
				f.Title = fmt.Sprintf("default SA bound to cluster role %s", crb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("Default SA %s/default receives cluster-wide %s via ClusterRoleBinding/%s", sub.Namespace, crb.RoleRef.Name, crb.Name)
				f.Suggestion = "Remove cluster-wide privileges from default SA and use a dedicated ServiceAccount"
				f.TUIHint = "Enter: Effective Rules | I: Can-I Check"
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation: "ClusterRoleBinding",
					Kind:     k8s.KindClusterRoleBindings,
					Name:     crb.Name,
					Status:   crb.RoleRef.Name,
					Health:   k8s.HealthWarn,
				})
				out = append(out, f)
			}
		}
	}

	if enDangling {
		st.eval(ac, ruleRBACDanglingRef, k8s.KindRoleBindings, rbEvaluated)
		st.eval(ac, ruleRBACDanglingRef, k8s.KindClusterRoleBindings, crbEvaluated)
	}
	if enOverPriv {
		st.eval(ac, ruleRBACOverPrivileged, k8s.KindRoleBindings, rbEvaluated)
		st.eval(ac, ruleRBACOverPrivileged, k8s.KindClusterRoleBindings, crbEvaluated)
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

func isSystemRBAC(ns, name string) bool {
	if isSystemNS(ns) {
		return true
	}
	return strings.HasPrefix(name, "system:") || name == "cluster-admin" || strings.HasPrefix(name, "kubeadm:")
}

func isSystemNS(ns string) bool {
	return k8s.IsSystemNamespace(ns)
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
