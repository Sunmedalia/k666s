package diag

import (
	"context"
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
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
		Name:            "Over-Privileged ServiceAccount, Group, or Anonymous Binding",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   8,
		MinProfile:      ProfileTriage,
		Description:     "Detects non-system ServiceAccounts granted cluster-admin-equivalent roles, unauthenticated/anonymous bindings, tampered cluster-admin bindings, implicit group escalations, or elevated default ServiceAccounts using the authoritative internal/rbac engine.",
		Remediation:     "Replace broad privileges with a dedicated least-privilege ServiceAccount and Role.",
		RequiredRes:     nil,
	}
	ruleRBACDangerousRules = RuleMeta{
		ID:              "K6D-SEC-008",
		Name:            "Bound Role Contains High-Risk PolicyRules",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   7,
		MinProfile:      ProfileAudit,
		Description:     "Inspects actual PolicyRules (including aggregated ClusterRoles) on bound non-system Roles/ClusterRoles for wildcards, secrets read, pods/exec, impersonate, escalate, bind, and RBAC escalation vectors.",
		Remediation:     "Replace wildcard and privilege-escalation verbs/resources with explicit least-privilege rules.",
		RequiredRes:     nil,
	}
	ruleDefaultSATokenMount = RuleMeta{
		ID:              "K6D-SEC-009",
		Name:            "Workload Automounts Default ServiceAccount Token",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileStrict,
		Description:     "Detects non-system workloads using the default ServiceAccount without disabling automountServiceAccountToken.",
		Remediation:     "Set automountServiceAccountToken: false on the Pod spec or default ServiceAccount, or bind a dedicated SA.",
		RequiredRes:     nil,
	}
)

type rbacAnalyzer struct{}

func (a *rbacAnalyzer) ID() string { return "rbac" }
func (a *rbacAnalyzer) Description() string {
	return "Checks RBAC dangling RoleRefs, missing ServiceAccounts, over-privileged/anonymous bindings, deep PolicyRules via internal/rbac, and default SA token mounting"
}
func (a *rbacAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *rbacAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResServiceAccounts, ResRoles, ResClusterRoles, ResRoleBindings, ResClusterRoleBindings, ResDeployments, ResStatefulSets, ResDaemonSets, ResPods}
}
func (a *rbacAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleRBACDanglingRef,
		ruleRBACOverPrivileged,
		ruleRBACDangerousRules,
		ruleDefaultSATokenMount,
	}
}

func (a *rbacAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	snap := ac.Index.Snap
	if snap == nil {
		return AnalyzerResult{}, nil
	}
	st := newStatTracker()
	var out []Finding

	enDangling := ac.IsRuleEnabled(ruleRBACDanglingRef.ID)
	enOverPriv := ac.IsRuleEnabled(ruleRBACOverPrivileged.ID)
	enDeepRules := ac.IsRuleEnabled(ruleRBACDangerousRules.ID)
	enAutoMount := ac.IsRuleEnabled(ruleDefaultSATokenMount.ID)
	if !enDangling && !enOverPriv && !enDeepRules && !enAutoMount {
		return AnalyzerResult{}, nil
	}

	idx := rbac.BuildIndex(rbac.InputFromClusterSnapshot(ac.Cluster, snap))
	wl := rbac.DefaultWhitelist()

	roleRiskInfo := func(roleKind, roleNS, roleName string, clusterScoped bool) (highPriv bool, isClusterAdminEquiv bool, reasons []string, summary string) {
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
		seenReason := make(map[string]bool)
		addReason := func(r string) {
			if r != "" && !seenReason[r] {
				seenReason[r] = true
				reasons = append(reasons, r)
			}
		}
		for _, m := range matches {
			if m.Severity <= rbac.SeverityHigh {
				highPriv = true
				addReason(m.RuleID + ":" + m.Evidence)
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
				addReason("cluster-admin")
			}
		} else if roleName == "admin" || roleName == "edit" {
			highPriv = true
			if len(reasons) == 0 {
				addReason(roleName)
			}
		}
		summary = strings.Join(reasons, "; ")
		if len(aggFrom) > 0 && summary != "" {
			summary += fmt.Sprintf(" [aggregated from: %s]", strings.Join(aggFrom, ", "))
		}
		return highPriv, isClusterAdminEquiv, reasons, summary
	}

	allNS := snap.Namespace == "" || snap.Namespace == "all" || snap.Namespace == "*"
	hasRoles := ac.HasResource(ResRoles) && len(snap.Roles) > 0
	hasClusterRoles := ac.HasResource(ResClusterRoles) && len(snap.ClusterRoles) > 0
	hasSAs := ac.HasResource(ResServiceAccounts) && len(snap.ServiceAccounts) > 0

	// Track which non-system Roles & ClusterRoles are actively bound for K6D-SEC-008.
	boundRoles := make(map[string][]k8s.ResourceRef)        // "ns/name" -> bindings
	boundClusterRoles := make(map[string][]k8s.ResourceRef) // "name" -> bindings

	rbEvaluated := 0
	for i := range snap.RoleBindings {
		rb := &snap.RoleBindings[i]
		isSys := wl.IsBindingExempt("RoleBinding", rb.Namespace, rb.Name)
		highPriv, _, _, riskSummary := roleRiskInfo(rb.RoleRef.Kind, rb.Namespace, rb.RoleRef.Name, false)

		rbRef := k8s.ResourceRef{
			Relation:  "RoleBinding",
			Kind:      k8s.KindRoleBindings,
			Namespace: rb.Namespace,
			Name:      rb.Name,
			Status:    rb.RoleRef.Kind + "/" + rb.RoleRef.Name,
			Health:    k8s.HealthWarn,
		}

		if !isSys {
			rbEvaluated++
			if rb.RoleRef.Kind == "Role" {
				boundRoles[rb.Namespace+"/"+rb.RoleRef.Name] = append(boundRoles[rb.Namespace+"/"+rb.RoleRef.Name], rbRef)
			} else if rb.RoleRef.Kind == "ClusterRole" {
				boundClusterRoles[rb.RoleRef.Name] = append(boundClusterRoles[rb.RoleRef.Name], rbRef)
			}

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
		}

		for _, sub := range rb.Subjects {
			if enOverPriv && rbac.IsAnonymousSubject(sub) && !rbac.IsExpectedAnonymousRole(rb.RoleRef.Name) {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityCritical, "RBAC Anonymous", k8s.KindRoleBindings, rb.Namespace, rb.Name)
				f.Title = fmt.Sprintf("Unauthenticated subject %s bound to %s", sub.Name, rb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("RoleBinding %s/%s grants %s/%s to %s/%s", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name, sub.Kind, sub.Name)
				f.Suggestion = "Remove system:anonymous / system:unauthenticated subject from RoleBinding immediately"
				f.TUIHint = "Enter: Inspect RoleBinding | A: RBAC Audit"
				f.Labels = rb.Labels
				f.Annotations = rb.Annotations
				out = append(out, f)
				continue
			}
			if isSys {
				continue
			}
			if enOverPriv && sub.Kind == rbacv1.GroupKind && highPriv && isImplicitSAGroup(sub.Name) {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityWarning, "RBAC OverPrivileged", k8s.KindRoleBindings, rb.Namespace, rb.Name)
				f.Title = fmt.Sprintf("Broad implicit group %s bound to high-risk %s", sub.Name, rb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("RoleBinding %s/%s grants high-risk permissions (%s) to implicit group %s", rb.Namespace, rb.Name, riskSummary, sub.Name)
				f.Suggestion = "Replace broad implicit group subject with explicit least-privilege ServiceAccounts"
				f.TUIHint = "Enter: Inspect RoleBinding | A: RBAC Audit"
				f.Labels = rb.Labels
				f.Annotations = rb.Annotations
				out = append(out, f)
				continue
			}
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
			if enOverPriv && sub.Name == "default" && highPriv {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityWarning, "RBAC OverPrivileged", k8s.KindServiceAccounts, sns, sub.Name)
				f.Title = fmt.Sprintf("default SA bound to %s", rb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("Default ServiceAccount %s/default receives high-risk %s (%s) via RoleBinding/%s", sns, rb.RoleRef.Name, riskSummary, rb.Name)
				f.Suggestion = "Create a dedicated least-privilege ServiceAccount instead of elevating the default SA"
				f.TUIHint = "Enter: Effective Rules | I: Can-I Check"
				f.Related = append(f.Related, rbRef)
				out = append(out, f)
			}
		}
	}

	crbEvaluated := 0
	for i := range snap.ClusterRoleBindings {
		crb := &snap.ClusterRoleBindings[i]
		isSys := wl.IsBindingExempt("ClusterRoleBinding", "", crb.Name)
		highPriv, isAdminEquiv, _, riskSummary := roleRiskInfo("ClusterRole", "", crb.RoleRef.Name, true)

		// Unconditional anonymous & built-in cluster-admin tampering checks.
		if enOverPriv {
			for _, sub := range crb.Subjects {
				if rbac.IsAnonymousSubject(sub) && !rbac.IsExpectedAnonymousRole(crb.RoleRef.Name) {
					f := ac.NewFinding(ruleRBACOverPrivileged, SeverityCritical, "RBAC Anonymous", k8s.KindClusterRoleBindings, "", crb.Name)
					f.Title = fmt.Sprintf("Unauthenticated subject %s bound to %s", sub.Name, crb.RoleRef.Name)
					f.RootCause = fmt.Sprintf("ClusterRoleBinding %s grants %s to %s/%s", crb.Name, crb.RoleRef.Name, sub.Kind, sub.Name)
					f.Suggestion = "Delete or restrict ClusterRoleBinding immediately; never bind anonymous/unauthenticated to privileged roles"
					f.TUIHint = "Enter: Inspect ClusterRoleBinding | A: RBAC Audit"
					f.Labels = crb.Labels
					f.Annotations = crb.Annotations
					out = append(out, f)
				}
				if crb.Name == "cluster-admin" && rbac.IsClusterAdminTamperedSubject(sub) {
					f := ac.NewFinding(ruleRBACOverPrivileged, SeverityCritical, "RBAC ClusterAdmin", k8s.KindClusterRoleBindings, "", crb.Name)
					f.Title = fmt.Sprintf("Built-in cluster-admin tampered with %s/%s", sub.Kind, sub.Name)
					f.RootCause = fmt.Sprintf("Built-in ClusterRoleBinding/cluster-admin includes unexpected subject %s/%s", sub.Kind, sub.Name)
					f.Suggestion = "Audit ClusterRoleBinding/cluster-admin and remove unauthorized subjects immediately"
					f.TUIHint = "Enter: Inspect ClusterRoleBinding | A: RBAC Audit"
					f.Labels = crb.Labels
					f.Annotations = crb.Annotations
					out = append(out, f)
				}
			}
		}

		if isSys {
			continue
		}
		if !allNS && !crbTouchesNamespace(crb.Subjects, snap.Namespace) {
			continue
		}
		crbEvaluated++

		crbRef := k8s.ResourceRef{
			Relation: "ClusterRoleBinding",
			Kind:     k8s.KindClusterRoleBindings,
			Name:     crb.Name,
			Status:   crb.RoleRef.Name,
			Health:   k8s.HealthWarn,
		}
		if hasNonSystemSubject(crb.Subjects) {
			boundClusterRoles[crb.RoleRef.Name] = append(boundClusterRoles[crb.RoleRef.Name], crbRef)
		}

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
			if enOverPriv && sub.Kind == rbacv1.GroupKind && highPriv && isImplicitSAGroup(sub.Name) {
				sev := SeverityWarning
				if isAdminEquiv {
					sev = SeverityCritical
				}
				f := ac.NewFinding(ruleRBACOverPrivileged, sev, "RBAC OverPrivileged", k8s.KindClusterRoleBindings, "", crb.Name)
				f.Title = fmt.Sprintf("Implicit group %s has cluster-wide %s", sub.Name, crb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("ClusterRoleBinding %s grants %s (%s) to implicit group %s", crb.Name, crb.RoleRef.Name, riskSummary, sub.Name)
				f.Suggestion = "Never bind high-privilege ClusterRoles to system:authenticated or system:serviceaccounts"
				f.TUIHint = "Enter: Inspect Binding | A: RBAC Audit"
				f.Labels = crb.Labels
				f.Annotations = crb.Annotations
				out = append(out, f)
				continue
			}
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
			if enOverPriv && !isSystemNS(sub.Namespace) && isAdminEquiv {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityCritical, "RBAC ClusterAdmin", k8s.KindClusterRoleBindings, "", crb.Name)
				f.Title = fmt.Sprintf("Non-system SA %s/%s has %s", sub.Namespace, sub.Name, crb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("ClusterRoleBinding %s grants cluster-admin equivalent privileges (%s) to %s/%s", crb.Name, riskSummary, sub.Namespace, sub.Name)
				f.Suggestion = "Review binding and restrict to a least-privilege Role or ClusterRole; run 'k666s rbac audit' for attack paths"
				f.TUIHint = "Enter: Inspect Binding | A: RBAC Audit"
				f.Labels = crb.Labels
				f.Annotations = crb.Annotations
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation:  "ServiceAccount",
					Kind:      k8s.KindServiceAccounts,
					Namespace: sub.Namespace,
					Name:      sub.Name,
					Status:    crb.RoleRef.Name,
					Health:    k8s.HealthError,
				})
				out = append(out, f)
			}
			if enOverPriv && sub.Name == "default" && !isSystemNS(sub.Namespace) && highPriv {
				f := ac.NewFinding(ruleRBACOverPrivileged, SeverityWarning, "RBAC OverPrivileged", k8s.KindServiceAccounts, sub.Namespace, sub.Name)
				f.Title = fmt.Sprintf("default SA bound to cluster role %s", crb.RoleRef.Name)
				f.RootCause = fmt.Sprintf("Default SA %s/default receives cluster-wide %s (%s) via ClusterRoleBinding/%s", sub.Namespace, crb.RoleRef.Name, riskSummary, crb.Name)
				f.Suggestion = "Remove cluster-wide privileges from default SA and use a dedicated ServiceAccount"
				f.TUIHint = "Enter: Effective Rules | I: Can-I Check"
				f.Related = append(f.Related, crbRef)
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

	// K6D-SEC-008: Deep PolicyRule inspection on bound non-system Roles & ClusterRoles (delegating to internal/rbac)
	if enDeepRules {
		rolesEval := 0
		for i := range snap.Roles {
			r := &snap.Roles[i]
			if isSystemNS(r.Namespace) || strings.HasPrefix(r.Name, "system:") {
				continue
			}
			bindings := boundRoles[r.Namespace+"/"+r.Name]
			if len(bindings) == 0 {
				continue
			}
			rolesEval++
			_, _, risks, summary := roleRiskInfo("Role", r.Namespace, r.Name, false)
			if len(risks) > 0 {
				f := ac.NewFinding(ruleRBACDangerousRules, SeverityWarning, "RBAC RiskyRules", k8s.KindRoles, r.Namespace, r.Name)
				f.Title = fmt.Sprintf("High-Risk PolicyRules (%s)", strings.Join(risks, ", "))
				f.RootCause = fmt.Sprintf("Bound Role %s/%s grants sensitive permissions: %s", r.Namespace, r.Name, summary)
				f.Suggestion = "Replace wildcard verbs/resources and restrict access to secrets, pods/exec, impersonate, or escalate"
				f.TUIHint = "Enter: Inspect Rules Tab | G: Least-Priv YAML"
				f.Labels = r.Labels
				f.Annotations = r.Annotations
				f.Evidence = risks
				f.Related = append(f.Related, bindings...)
				out = append(out, f)
			}
		}
		st.eval(ac, ruleRBACDangerousRules, k8s.KindRoles, rolesEval)

		crEval := 0
		for i := range snap.ClusterRoles {
			cr := &snap.ClusterRoles[i]
			if strings.HasPrefix(cr.Name, "system:") {
				continue
			}
			bindings := boundClusterRoles[cr.Name]
			if len(bindings) == 0 {
				continue
			}
			crEval++
			_, _, risks, summary := roleRiskInfo("ClusterRole", "", cr.Name, true)
			if len(risks) > 0 {
				f := ac.NewFinding(ruleRBACDangerousRules, SeverityWarning, "RBAC RiskyRules", k8s.KindClusterRoles, "", cr.Name)
				f.Title = fmt.Sprintf("High-Risk ClusterRole Rules (%s)", strings.Join(risks, ", "))
				f.RootCause = fmt.Sprintf("Bound ClusterRole %s grants sensitive cluster permissions: %s", cr.Name, summary)
				f.Suggestion = "Restrict wildcard verbs/resources and sensitive permissions to scoped least-privilege Roles"
				f.TUIHint = "Enter: Inspect Rules Tab | A: RBAC Audit"
				f.Labels = cr.Labels
				f.Annotations = cr.Annotations
				f.Evidence = risks
				f.Related = append(f.Related, bindings...)
				out = append(out, f)
			}
		}
		st.eval(ac, ruleRBACDangerousRules, k8s.KindClusterRoles, crEval)
	}

	// K6D-SEC-009: Non-system workloads automounting default ServiceAccount token (strict)
	if enAutoMount {
		subjects := collectAuditSubjects(ac, false)
		for _, sub := range subjects {
			if sub.Spec == nil {
				continue
			}
			saName := sub.Spec.ServiceAccountName
			if saName == "" {
				saName = "default"
			}
			if saName != "default" {
				continue
			}
			st.eval(ac, ruleDefaultSATokenMount, sub.Kind, 1)
			if sub.Spec.AutomountServiceAccountToken != nil && !*sub.Spec.AutomountServiceAccountToken {
				continue
			}
			if sa := ac.Index.SAByKey[sub.Namespace+"/default"]; sa != nil && sa.AutomountServiceAccountToken != nil && !*sa.AutomountServiceAccountToken {
				continue
			}
			f := ac.NewFinding(ruleDefaultSATokenMount, SeverityInfo, "Default SA Token", sub.Kind, sub.Namespace, sub.Name)
			f.Title = "Automounts default ServiceAccount Token"
			f.RootCause = fmt.Sprintf("%s %s/%s uses the default ServiceAccount with automountServiceAccountToken enabled", sub.Kind.DisplayName(), sub.Namespace, sub.Name)
			f.Suggestion = "Set automountServiceAccountToken: false when Kubernetes API access is not required, or assign a dedicated ServiceAccount"
			f.TUIHint = "y: Inspect PodSpec | 9: ServiceAccounts"
			f.Labels = sub.Labels
			f.Annotations = sub.Annotations
			out = append(out, f)
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

func hasNonSystemSubject(subs []rbacv1.Subject) bool {
	for _, s := range subs {
		if s.Kind == rbacv1.ServiceAccountKind && !isSystemNS(s.Namespace) {
			return true
		}
		if (s.Kind == rbacv1.UserKind || s.Kind == rbacv1.GroupKind) && !strings.HasPrefix(s.Name, "system:") {
			return true
		}
	}
	return false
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
