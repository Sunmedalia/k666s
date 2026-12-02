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
	ruleRBACDangerousRules = RuleMeta{
		ID:              "K6D-SEC-008",
		Name:            "Bound Role Contains High-Risk PolicyRules",
		Pillar:          PillarSecurity,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   7,
		MinProfile:      ProfileAudit,
		Description:     "Inspects actual PolicyRules on bound non-system Roles/ClusterRoles for */* wildcards, secrets read, pods/exec, impersonate, escalate, or bind.",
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
	return "Checks RBAC dangling RoleRefs, missing ServiceAccounts, over-privileged bindings, deep PolicyRules, and default SA token mounting"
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

	allNS := snap.Namespace == "" || snap.Namespace == "all" || snap.Namespace == "*"
	hasRoles := ac.HasResource(ResRoles) && len(snap.Roles) > 0
	hasClusterRoles := ac.HasResource(ResClusterRoles) && len(snap.ClusterRoles) > 0
	hasSAs := ac.HasResource(ResServiceAccounts) && len(snap.ServiceAccounts) > 0

	// Track which non-system Roles & ClusterRoles are actively bound (and by which bindings) for K6D-SEC-008.
	boundRoles := make(map[string][]k8s.ResourceRef)        // "ns/name" -> bindings
	boundClusterRoles := make(map[string][]k8s.ResourceRef) // "name" -> bindings

	rbEvaluated := 0
	for i := range snap.RoleBindings {
		rb := &snap.RoleBindings[i]
		if isSystemRBAC(rb.Namespace, rb.Name) {
			continue
		}
		rbEvaluated++

		rbRef := k8s.ResourceRef{
			Relation:  "RoleBinding",
			Kind:      k8s.KindRoleBindings,
			Namespace: rb.Namespace,
			Name:      rb.Name,
			Status:    rb.RoleRef.Kind + "/" + rb.RoleRef.Name,
			Health:    k8s.HealthWarn,
		}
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
				f.Related = append(f.Related, rbRef)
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

	// K6D-SEC-008: Deep PolicyRule inspection on bound non-system Roles & ClusterRoles
	if enDeepRules {
		rolesEval := 0
		for i := range snap.Roles {
			r := &snap.Roles[i]
			if isSystemRBAC(r.Namespace, r.Name) {
				continue
			}
			bindings := boundRoles[r.Namespace+"/"+r.Name]
			if len(bindings) == 0 {
				continue
			}
			rolesEval++
			if risks := analyzePolicyRules(r.Rules); len(risks) > 0 {
				f := ac.NewFinding(ruleRBACDangerousRules, SeverityWarning, "RBAC RiskyRules", k8s.KindRoles, r.Namespace, r.Name)
				f.Title = fmt.Sprintf("High-Risk PolicyRules (%s)", strings.Join(risks, ", "))
				f.RootCause = fmt.Sprintf("Bound Role %s/%s grants sensitive permissions: %s", r.Namespace, r.Name, strings.Join(risks, "; "))
				f.Suggestion = "Replace wildcard verbs/resources and restrict access to secrets, pods/exec, impersonate, or escalate"
				f.TUIHint = "Enter: Inspect Rules Tab | I: Can-I Check"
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
			if isSystemRBAC("", cr.Name) {
				continue
			}
			bindings := boundClusterRoles[cr.Name]
			if len(bindings) == 0 {
				continue
			}
			crEval++
			if risks := analyzePolicyRules(cr.Rules); len(risks) > 0 {
				f := ac.NewFinding(ruleRBACDangerousRules, SeverityWarning, "RBAC RiskyRules", k8s.KindClusterRoles, "", cr.Name)
				f.Title = fmt.Sprintf("High-Risk ClusterRole Rules (%s)", strings.Join(risks, ", "))
				f.RootCause = fmt.Sprintf("Bound ClusterRole %s grants sensitive cluster permissions: %s", cr.Name, strings.Join(risks, "; "))
				f.Suggestion = "Restrict wildcard verbs/resources and sensitive permissions to scoped least-privilege Roles"
				f.TUIHint = "Enter: Inspect Rules Tab | 0: IR Threat Hunt"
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
			// Check if default ServiceAccount itself disables automount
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

func analyzePolicyRules(rules []rbacv1.PolicyRule) []string {
	seen := make(map[string]bool)
	var risks []string
	add := func(r string) {
		if !seen[r] {
			seen[r] = true
			risks = append(risks, r)
		}
	}

	for _, pr := range rules {
		verbAll := sliceContains(pr.Verbs, "*")
		resAll := sliceContains(pr.Resources, "*")
		if verbAll && resAll {
			add("wildcard */*")
		} else if resAll && hasMutatingVerb(pr.Verbs) {
			add("mutating wildcard resources (*)")
		} else if verbAll && len(pr.Resources) > 0 {
			add("wildcard verbs (*) on " + strings.Join(pr.Resources, ","))
		}

		for _, v := range pr.Verbs {
			switch v {
			case "impersonate":
				add("impersonate")
			case "escalate":
				add("escalate")
			case "bind":
				add("bind")
			}
		}

		for _, res := range pr.Resources {
			switch res {
			case "secrets":
				if verbAll || sliceContains(pr.Verbs, "get") || sliceContains(pr.Verbs, "list") || sliceContains(pr.Verbs, "watch") {
					add("read secrets")
				}
			case "pods/exec", "pods/attach":
				if verbAll || sliceContains(pr.Verbs, "create") {
					add(res)
				}
			case "clusterroles", "roles", "rolebindings", "clusterrolebindings":
				if verbAll || sliceContains(pr.Verbs, "create") || sliceContains(pr.Verbs, "update") || sliceContains(pr.Verbs, "patch") {
					add("modify " + res)
				}
			}
		}
	}
	return risks
}

func sliceContains(items []string, target string) bool {
	for _, s := range items {
		if s == target {
			return true
		}
	}
	return false
}

func hasMutatingVerb(verbs []string) bool {
	for _, v := range verbs {
		switch v {
		case "*", "create", "update", "patch", "delete", "deletecollection":
			return true
		}
	}
	return false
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
