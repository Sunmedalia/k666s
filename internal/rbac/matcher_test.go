package rbac

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRuleMatchesSubresourceAndWildcardSemantics(t *testing.T) {
	// 1. resources: ["pods"] must match "pods", MUST NOT match "pods/exec"
	podsOnly := rbacv1.PolicyRule{
		APIGroups: []string{""},
		Resources: []string{"pods"},
		Verbs:     []string{"get", "create"},
	}
	if !RuleMatches(podsOnly, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods"}).Matched {
		t.Fatalf("expected pods rule to match create pods")
	}
	if RuleMatches(podsOnly, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods", Subresource: "exec"}).Matched {
		t.Fatalf("resources:[pods] MUST NOT match pods/exec in K8s RBAC")
	}
	if RuleMatches(podsOnly, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods/exec"}).Matched {
		t.Fatalf("resources:[pods] MUST NOT match combined pods/exec")
	}

	// 2. resources: ["*"] matches BOTH "pods" and "pods/exec"
	wildcardRes := rbacv1.PolicyRule{
		APIGroups: []string{""},
		Resources: []string{"*"},
		Verbs:     []string{"create"},
	}
	if !RuleMatches(wildcardRes, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods"}).Matched {
		t.Fatalf("resources:[*] should match pods")
	}
	if !RuleMatches(wildcardRes, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods", Subresource: "exec"}).Matched {
		t.Fatalf("resources:[*] should match pods/exec")
	}

	// 3. resources: ["pods/*"] matches "pods/exec" but NOT bare "pods"
	subWild := rbacv1.PolicyRule{
		APIGroups: []string{""},
		Resources: []string{"pods/*"},
		Verbs:     []string{"create"},
	}
	if !RuleMatches(subWild, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods", Subresource: "exec"}).Matched {
		t.Fatalf("resources:[pods/*] should match pods/exec")
	}
	if RuleMatches(subWild, RuleQuery{Verb: "create", APIGroup: "", Resource: "pods"}).Matched {
		t.Fatalf("resources:[pods/*] must NOT match bare pods")
	}

	// 4. resourceNames scoping
	namedSecret := rbacv1.PolicyRule{
		APIGroups:     []string{""},
		Resources:     []string{"secrets"},
		ResourceNames: []string{"tls-cert"},
		Verbs:         []string{"get", "list"},
	}
	if !RuleMatches(namedSecret, RuleQuery{Verb: "get", APIGroup: "", Resource: "secrets", ResourceName: "tls-cert"}).Matched {
		t.Fatalf("expected named secret rule to match tls-cert")
	}
	if RuleMatches(namedSecret, RuleQuery{Verb: "get", APIGroup: "", Resource: "secrets", ResourceName: "other"}).Matched {
		t.Fatalf("named secret rule must not match other secret")
	}
	if RuleMatches(namedSecret, RuleQuery{Verb: "list", APIGroup: "", Resource: "secrets"}).Matched {
		t.Fatalf("list with empty resourceName must not match resourceNames-restricted rule")
	}
	m := RuleMatches(namedSecret, RuleQuery{Verb: "get", APIGroup: "", Resource: "secrets"})
	if !m.Matched || len(m.RestrictedNames) != 1 || m.RestrictedNames[0] != "tls-cert" {
		t.Fatalf("expected get secrets with empty resourceName to report RestrictedNames=[tls-cert], got %+v", m)
	}

	// 5. nonResourceURLs prefix wildcard
	nonRes := rbacv1.PolicyRule{
		NonResourceURLs: []string{"/healthz", "/metrics/*"},
		Verbs:           []string{"get"},
	}
	if !RuleMatches(nonRes, RuleQuery{Verb: "get", NonResourceURL: "/metrics/cadvisor"}).Matched {
		t.Fatalf("expected /metrics/* to match /metrics/cadvisor")
	}
	if RuleMatches(nonRes, RuleQuery{Verb: "get", NonResourceURL: "/api"}).Matched {
		t.Fatalf("did not expect /api to match")
	}
}

func TestExpandAggregatedClusterRolesOfflineAndTransitive(t *testing.T) {
	crs := []rbacv1.ClusterRole{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "admin"},
			AggregationRule: &rbacv1.AggregationRule{
				ClusterRoleSelectors: []metav1.LabelSelector{
					{MatchLabels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-admin": "true"}},
				},
			},
			// Simulate live cluster already having one materialized rule alongside offline expansion
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "edit",
				Labels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-admin": "true"},
			},
			AggregationRule: &rbacv1.AggregationRule{
				ClusterRoleSelectors: []metav1.LabelSelector{
					{MatchLabels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-edit": "true"}},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "thirdparty-secret-injector",
				Labels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-edit": "true"},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}},
				{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
			},
		},
	}

	exp := ExpandAggregatedClusterRoles(crs)
	adminExp := exp["admin"]
	if adminExp == nil || !adminExp.IsAggregated {
		t.Fatalf("expected admin to be expanded as aggregated ClusterRole")
	}
	if len(adminExp.Rules) != 2 {
		t.Fatalf("expected 2 deduplicated rules on admin (secrets + pods/exec), got %d: %+v", len(adminExp.Rules), adminExp.Rules)
	}
	for _, r := range adminExp.Rules {
		if r.AggregatedFrom != "thirdparty-secret-injector->edit" {
			t.Fatalf("expected transitive provenance 'thirdparty-secret-injector->edit', got %q", r.AggregatedFrom)
		}
	}
}

func TestExpandImplicitSubjectsAndBuildIndex(t *testing.T) {
	keys := ExpandImplicitSubjects("prod", "web-sa")
	if len(keys) != 4 {
		t.Fatalf("expected 4 subject keys, got %v", keys)
	}

	in := &RBACInput{
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "auth-secrets"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
				},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "all-auth-secrets"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "auth-secrets"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "system:authenticated"}},
			},
		},
	}
	idx := BuildIndex(in)
	eff := idx.EffectiveRulesForSubject(CanonicalSubject{
		Key:       CanonicalSubjectKey(rbacv1.ServiceAccountKind, "prod", "web-sa"),
		Kind:      rbacv1.ServiceAccountKind,
		Namespace: "prod",
		Name:      "web-sa",
	}, true)
	if len(eff) != 1 || eff[0].ImplicitViaGroup != "Group:system:authenticated" {
		t.Fatalf("expected implicit rule via Group:system:authenticated, got %+v", eff)
	}
}

func TestWhitelistNeverExemptsAnonymous(t *testing.T) {
	raw := []byte(`
namespaces:
  - cert-manager
subjects:
  - SA:velero/velero-server
  - User:system:anonymous
  - Group:system:unauthenticated
rules:
  - subject: User:system:anonymous
    ruleId: RBAC-001
  - subject: SA:velero/velero-server
    ruleId: RBAC-009
`)
	wl, err := ParseWhitelist(raw)
	if err != nil {
		t.Fatalf("ParseWhitelist failed: %v", err)
	}
	if !wl.IsSystemNamespace("cert-manager") {
		t.Fatalf("expected cert-manager namespace whitelisted")
	}
	if !wl.IsSubjectExempt(CanonicalSubject{Key: "SA:velero/velero-server", Kind: rbacv1.ServiceAccountKind, Namespace: "velero", Name: "velero-server"}) {
		t.Fatalf("expected velero SA whitelisted")
	}
	if wl.IsSubjectExempt(CanonicalSubject{Key: "User:system:anonymous", Kind: rbacv1.UserKind, Name: "system:anonymous"}) {
		t.Fatalf("system:anonymous MUST NEVER be whitelisted")
	}
	if wl.IsSubjectExempt(CanonicalSubject{Key: "Group:system:unauthenticated", Kind: rbacv1.GroupKind, Name: "system:unauthenticated"}) {
		t.Fatalf("system:unauthenticated MUST NEVER be whitelisted")
	}
	if wl.IsRuleExempt("User:system:anonymous", "RBAC-001") {
		t.Fatalf("rule whitelist must NEVER exempt system:anonymous")
	}
	if !wl.IsRuleExempt("SA:velero/velero-server", "RBAC-009") {
		t.Fatalf("expected rule whitelist hit for velero SA")
	}
}
