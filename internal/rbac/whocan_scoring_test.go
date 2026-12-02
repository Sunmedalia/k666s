package rbac

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func boolPtr(b bool) *bool { return &b }

func TestDictionaryCoversNewEscalationPrimitivesAndCompositeCSR(t *testing.T) {
	// 1. Composite CSR requires create + approval update + signers approve for Critical
	partialCSR := []rbacv1.PolicyRule{
		{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests/approval"}, Verbs: []string{"update"}},
	}
	pm := ClassifyRuleSet(partialCSR, true)
	if len(pm) != 1 || pm[0].RuleID != "RBAC-011" || pm[0].Severity != SeverityHigh {
		t.Fatalf("partial CSR should be HIGH RBAC-011, got %+v", pm)
	}

	fullCSR := []rbacv1.PolicyRule{
		{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests"}, Verbs: []string{"create"}},
		{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests/approval"}, Verbs: []string{"update"}},
		{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"signers"}, ResourceNames: []string{"kubernetes.io/kube-apiserver-client"}, Verbs: []string{"approve"}},
	}
	fm := ClassifyRuleSet(fullCSR, true)
	if len(fm) != 1 || fm[0].RuleID != "RBAC-011" || fm[0].Severity != SeverityCritical {
		t.Fatalf("full 3-part CSR should be CRITICAL RBAC-011, got %+v", fm)
	}

	// 2. nodes/proxy GET is CRITICAL RBAC-013 (WebSocket exec vector)
	nodeProxy := ClassifyPolicyRule(rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"nodes/proxy"}, Verbs: []string{"get"},
	}, true)
	if len(nodeProxy) == 0 || nodeProxy[0].RuleID != "RBAC-013" || nodeProxy[0].Severity != SeverityCritical {
		t.Fatalf("nodes/proxy get must trigger CRITICAL RBAC-013, got %+v", nodeProxy)
	}

	// 3. create pods triggers RBAC-007
	createPods := ClassifyPolicyRule(rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"},
	}, false)
	if len(createPods) == 0 || createPods[0].RuleID != "RBAC-007" {
		t.Fatalf("create pods must trigger RBAC-007, got %+v", createPods)
	}

	// 4. persistentvolumes create triggers RBAC-014
	createPV := ClassifyPolicyRule(rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"persistentvolumes"}, Verbs: []string{"create"},
	}, true)
	if len(createPV) == 0 || createPV[0].RuleID != "RBAC-014" {
		t.Fatalf("create persistentvolumes must trigger RBAC-014, got %+v", createPV)
	}
}

func TestWhoCanAndAccessMatrixWithImplicitGroupsAndAggregation(t *testing.T) {
	in := &RBACInput{
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-sa"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ops-sa"}},
		},
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "custom-edit"},
				AggregationRule: &rbacv1.AggregationRule{
					ClusterRoleSelectors: []metav1.LabelSelector{
						{MatchLabels: map[string]string{"aggregate-to-custom-edit": "true"}},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "plugin-exec",
					Labels: map[string]string{"aggregate-to-custom-edit": "true"},
				},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "secret-reader"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}},
				},
			},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ops-exec"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "custom-edit"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "ops-sa"}},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "all-auth-secrets"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "secret-reader"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "system:authenticated"}},
			},
		},
	}

	idx := BuildIndex(in)

	// 1. WhoCan create pods/exec in prod -> finds ops-sa with AggregatedFrom=plugin-exec
	execMatches := WhoCan(idx, WhoCanQuery{Verb: "create", Resource: "pods/exec", Namespace: "prod"})
	if len(execMatches) != 1 || execMatches[0].Subject.Key != "SA:prod/ops-sa" || execMatches[0].AggregatedFrom != "plugin-exec" {
		t.Fatalf("unexpected pods/exec who-can matches: %+v", execMatches)
	}

	// 2. WhoCan get secrets with ExpandGroups=true -> finds Group:system:authenticated + both prod SAs implicitly
	secMatches := WhoCan(idx, WhoCanQuery{Verb: "get", Resource: "secrets", Namespace: "prod", ExpandGroups: true})
	if len(secMatches) != 3 {
		t.Fatalf("expected 3 matches (Group:system:authenticated + 2 expanded SAs), got %d: %+v", len(secMatches), secMatches)
	}

	// 3. AccessMatrix onlyRisky=true
	mat := BuildAccessMatrix(idx, MatrixOptions{Namespace: "prod", OnlyRisky: true, ExpandGroups: true})
	if len(mat.Rows) < 2 {
		t.Fatalf("expected >= 2 risky rows in access matrix, got %+v", mat.Rows)
	}
	foundOpsExec := false
	for _, r := range mat.Rows {
		if r.Subject.Key == "SA:prod/ops-sa" {
			if c, ok := r.Cells["pods/exec"]; ok && c.Compact == "C" && c.HighRisk {
				foundOpsExec = true
			}
		}
	}
	if !foundOpsExec {
		t.Fatalf("expected SA:prod/ops-sa to show pods/exec=C in AccessMatrix, got %+v", mat.Rows)
	}
}

func TestPodSAJointScoringMonotonicity(t *testing.T) {
	// Create 4 identical high-privilege ServiceAccounts with progressively worse runtime exposure:
	// 1. sa-dormant: no running Pod (ExposureFactor = 0.50)
	// 2. sa-internal: mounted in internal Pod in namespace WITH NetworkPolicy (ExposureFactor = 1.00)
	// 3. sa-exposed: mounted in Ingress-exposed Pod in namespace WITHOUT NetworkPolicy (ExposureFactor = 1.20)
	// 4. sa-escape: mounted in Ingress-exposed + privileged Pod without NetworkPolicy (ExposureFactor = 1.35)
	in := &RBACInput{
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "netpol-ns", Name: "sa-dormant"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "netpol-ns", Name: "sa-internal"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "sa-exposed"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "sa-escape"}},
		},
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "pod-exec-secrets"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"secrets", "pods/exec"}, Verbs: []string{"get", "create"}},
				},
			},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "netpol-ns", Name: "rb-1"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "pod-exec-secrets"},
				Subjects: []rbacv1.Subject{
					{Kind: rbacv1.ServiceAccountKind, Namespace: "netpol-ns", Name: "sa-dormant"},
					{Kind: rbacv1.ServiceAccountKind, Namespace: "netpol-ns", Name: "sa-internal"},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "rb-2"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "pod-exec-secrets"},
				Subjects: []rbacv1.Subject{
					{Kind: rbacv1.ServiceAccountKind, Namespace: "open-ns", Name: "sa-exposed"},
					{Kind: rbacv1.ServiceAccountKind, Namespace: "open-ns", Name: "sa-escape"},
				},
			},
		},
		NetworkPolicies: []networkingv1.NetworkPolicy{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "netpol-ns", Name: "default-deny"}},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "web-svc"},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"exposed": "yes"}},
			},
		},
		Ingresses: []networkingv1.Ingress{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "public-ing"},
				Spec: networkingv1.IngressSpec{
					DefaultBackend: &networkingv1.IngressBackend{
						Service: &networkingv1.IngressServiceBackend{Name: "web-svc"},
					},
				},
			},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "netpol-ns", Name: "pod-internal"},
				Spec:       corev1.PodSpec{ServiceAccountName: "sa-internal"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "pod-exposed", Labels: map[string]string{"exposed": "yes"}},
				Spec:       corev1.PodSpec{ServiceAccountName: "sa-exposed"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "open-ns", Name: "pod-escape", Labels: map[string]string{"exposed": "yes"}},
				Spec: corev1.PodSpec{
					ServiceAccountName: "sa-escape",
					Containers: []corev1.Container{
						{Name: "priv", SecurityContext: &corev1.SecurityContext{Privileged: boolPtr(true)}},
					},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
	}

	idx := BuildIndex(in)
	subScores, wlScores := ScoreSubjectsAndWorkloads(idx, nil, nil)

	byName := make(map[string]SubjectRiskScore)
	for _, sc := range subScores {
		byName[sc.Subject.Name] = sc
	}
	sDorm := byName["sa-dormant"].Score
	sInt := byName["sa-internal"].Score
	sExp := byName["sa-exposed"].Score
	sEsc := byName["sa-escape"].Score

	if !(sDorm < sInt && sInt < sExp && sExp < sEsc) {
		t.Fatalf("Pod-SA risk score must be strictly monotonic: dormant(%d) < internal(%d) < exposed(%d) < escape(%d)",
			sDorm, sInt, sExp, sEsc)
	}
	if len(byName["sa-escape"].Breakdown) < 4 {
		t.Fatalf("expected transparent score breakdown factors, got %+v", byName["sa-escape"].Breakdown)
	}
	if len(wlScores) != 3 || wlScores[0].Name != "pod-escape" {
		t.Fatalf("expected pod-escape ranked #1 among workloads, got %+v", wlScores)
	}
}
