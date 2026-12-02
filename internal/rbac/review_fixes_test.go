package rbac

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func TestMinSeverityCriticalStrictlyFilters(t *testing.T) {
	in := &RBACInput{
		ClusterName: "test",
		Namespaces:  []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "app"}}},
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "high-only-sa"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "crit-sa"}},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "web-high"},
				Spec:       corev1.PodSpec{ServiceAccountName: "high-only-sa", Containers: []corev1.Container{{Name: "app"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "web-crit"},
				Spec:       corev1.PodSpec{ServiceAccountName: "crit-sa", Containers: []corev1.Container{{Name: "app"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
		Roles: []rbacv1.Role{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "secrets-reader"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}}},
		}},
		ClusterRoles: []rbacv1.ClusterRole{{
			ObjectMeta: metav1.ObjectMeta{Name: "cluster-admin"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
		}},
		RoleBindings: []rbacv1.RoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "rb-secrets"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "high-only-sa"}},
			RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "secrets-reader"},
		}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Name: "crb-admin"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "crit-sa"}},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
		}},
	}

	allRep := Analyze(in, AnalyzeOptions{})
	critRep := Analyze(in, AnalyzeOptions{MinSeverity: SeverityCritical})

	if len(critRep.Paths) == 0 {
		t.Fatalf("expected critical path for crit-sa, got 0")
	}
	for _, p := range critRep.Paths {
		if p.Severity != SeverityCritical {
			t.Fatalf("MinSeverity=Critical leaked non-critical path: %s (sev=%s)", p.Signature(), p.Severity)
		}
	}
	if len(critRep.Paths) >= len(allRep.Paths) {
		t.Fatalf("expected MinSeverity=Critical (%d paths) to filter out weaker paths from total (%d paths)", len(critRep.Paths), len(allRep.Paths))
	}
}

func TestNamespacedBindingsNeverReachClusterAdminSink(t *testing.T) {
	in := &RBACInput{
		ClusterName: "test",
		Namespaces:  []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: "team-a"}}},
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "dev-sa"}},
		},
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "dev-pod"},
			Spec:       corev1.PodSpec{ServiceAccountName: "dev-sa", Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}},
		ClusterRoles: []rbacv1.ClusterRole{{
			ObjectMeta: metav1.ObjectMeta{Name: "ns-bound-tricky"},
			Rules: []rbacv1.PolicyRule{
				// RBAC-005 operator-precedence trap: patch/update clusterrolebindings via RoleBinding
				{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterrolebindings"}, Verbs: []string{"patch", "update"}},
				// RBAC-011 CSR trap via RoleBinding
				{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests"}, Verbs: []string{"create"}},
				{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests/approval"}, Verbs: []string{"update"}},
				{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"signers"}, Verbs: []string{"approve"}},
				// RBAC-002 impersonate serviceaccounts via RoleBinding
				{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"impersonate"}},
				// RBAC-003 bind roles via RoleBinding
				{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles"}, Verbs: []string{"bind"}},
			},
		}},
		RoleBindings: []rbacv1.RoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "rb-tricky"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "team-a", Name: "dev-sa"}},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "ns-bound-tricky"},
		}},
	}

	rep := Analyze(in, AnalyzeOptions{})
	for _, p := range rep.Paths {
		if p.Sink != nil && p.Sink.ID == SinkClusterAdmin {
			t.Fatalf("namespaced RoleBinding must NEVER reach sink:cluster-admin, got path: %s", p.Signature())
		}
	}
}

func TestRemediationSafetyAndShellQuoting(t *testing.T) {
	// 1. Shell single-quote escaping prevents injection in KubectlCmd
	quoted := shellSingleQuote(`{"subjects":[{"name":"alice'$(id)"}]}`)
	if strings.Contains(quoted, "alice'$(id)") {
		t.Fatalf("expected embedded single quote to be escaped, got %s", quoted)
	}

	// 2. Role whose rules are 100% high-risk must NOT emit an empty live NativePatch {"rules":[]}
	in := &RBACInput{
		ClusterName: "test",
		Roles: []rbacv1.Role{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "all-risky"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}}},
		}},
		RoleBindings: []rbacv1.RoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "rb-1"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "bob'$(touch /tmp/pwn)"}},
			RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "all-risky"},
		}},
	}
	g := BuildAttackGraph(in, GraphBuildOptions{})
	roleNode := &GraphNode{ID: "role:app/Role/all-risky", Kind: NodeRole, ResourceKind: k8s.KindRoles, Namespace: "app", Name: "all-risky"}
	plan := SynthesizeRemediation(g, &ChokePoint{Node: roleNode, CoveredPaths: 1, TotalPaths: 1}, nil)
	if plan == nil {
		t.Fatalf("expected remediation plan")
	}
	if len(plan.NativePatch) != 0 {
		t.Fatalf("must NOT emit live NativePatch wiping all rules to [], got: %s", string(plan.NativePatch))
	}
	if !strings.Contains(plan.SuggestedYAML, "all-risky-least-priv") {
		t.Fatalf("expected split role YAML name all-risky-least-priv, got:\n%s", plan.SuggestedYAML)
	}
}
