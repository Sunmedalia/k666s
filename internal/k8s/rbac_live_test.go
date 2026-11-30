package k8s_test

import (
	"context"
	"os"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/diag"
	"k666s/internal/k8s"
)

func TestLiveRBACLifecycle(t *testing.T) {
	ctxName := os.Getenv("K666S_LIVE_CONTEXT")
	if ctxName == "" {
		t.Skip("set K666S_LIVE_CONTEXT=<context> to run live cluster RBAC integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	c, err := k8s.NewClient("", ctxName, false)
	if err != nil {
		t.Fatalf("NewClient(%q): %v", ctxName, err)
	}

	const ns = "k666s-rbac-verify"
	_, err = c.Clientset().CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create namespace: %v", err)
	}
	defer func() {
		_ = c.Clientset().CoreV1().Namespaces().Delete(context.Background(), ns, metav1.DeleteOptions{})
	}()

	// 1. Create SA
	if err := c.CreateServiceAccount(ctx, ns, "demo-sa"); err != nil {
		t.Fatalf("CreateServiceAccount: %v", err)
	}

	// 2. Can-I before binding -> DENIED
	resBefore, err := c.CheckPermission(ctx, ns, "demo-sa", ns, "get", "pods", "")
	if err != nil {
		t.Fatalf("CheckPermission before bind: %v", err)
	}
	if resBefore.Allowed {
		t.Fatalf("expected DENIED before bind, got ALLOWED")
	}

	// 3. Bind ClusterRole/view in ns
	bound, err := c.BindServiceAccount(ctx, ns, "demo-sa", "ClusterRole", "view", ns)
	if err != nil {
		t.Fatalf("BindServiceAccount: %v", err)
	}
	t.Logf("bound: %s", bound)

	// 4. Can-I after binding -> get pods ALLOWED, delete pods DENIED
	resGet, err := c.CheckPermission(ctx, ns, "demo-sa", ns, "get", "pods", "")
	if err != nil {
		t.Fatalf("CheckPermission get pods: %v", err)
	}
	if !resGet.Allowed {
		t.Fatalf("expected ALLOWED for get pods after view bind")
	}
	resDel, err := c.CheckPermission(ctx, ns, "demo-sa", ns, "delete", "pods", "")
	if err != nil {
		t.Fatalf("CheckPermission delete pods: %v", err)
	}
	if resDel.Allowed {
		t.Fatalf("expected DENIED for delete pods with view role")
	}

	// 5. Effective permissions & relations on SA detail
	det, err := c.GetDetail(ctx, k8s.KindServiceAccounts, ns, "demo-sa")
	if err != nil {
		t.Fatalf("GetDetail SA: %v", err)
	}
	if len(det.Rules) == 0 {
		t.Fatalf("expected aggregated effective rules on SA detail")
	}
	t.Logf("SA effective rules=%d relations=%d", len(det.Rules), len(det.Relations))

	// 6. TokenRequest JWT issuance
	tok, err := c.CreateServiceAccountToken(ctx, ns, "demo-sa", 3600)
	if err != nil {
		t.Fatalf("CreateServiceAccountToken: %v", err)
	}
	if len(tok.Token) < 50 {
		t.Fatalf("unexpectedly short JWT token (%d bytes)", len(tok.Token))
	}
	t.Logf("issued JWT (%d bytes), expires %s", len(tok.Token), tok.ExpiresAt.Format(time.RFC3339))

	// 7. Live RBAC diagnostics (dangling RoleRef + missing SA subject)
	_, err = c.Clientset().RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "dangling-rb", Namespace: ns},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "nonexistent-role"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: "ghost-sa"}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create dangling RoleBinding: %v", err)
	}

	snap, err := c.FetchSnapshot(ctx, ns)
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	rep := diag.Analyze(snap)
	if len(rep.Findings) < 2 {
		t.Fatalf("expected >=2 RBAC findings, got %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		t.Logf("diagnosed [%s] %s: %s", f.Severity, f.Category, f.Title)
	}
}
