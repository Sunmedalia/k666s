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
	"k666s/internal/rbac"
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

func TestLiveRBACMultiHopAttackPathAndRemediation(t *testing.T) {
	ctxName := os.Getenv("K666S_LIVE_CONTEXT")
	if ctxName == "" {
		t.Skip("set K666S_LIVE_CONTEXT=<context> to run live multi-hop RBAC attack path & remediation integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	c, err := k8s.NewClient("", ctxName, false)
	if err != nil {
		t.Fatalf("NewClient(%q): %v", ctxName, err)
	}

	const ns = "k666s-rbac-multihop-test"
	const childCRName = "k666s-test-agg-child"
	const parentCRName = "k666s-test-agg-parent"
	_, err = c.Clientset().CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create namespace: %v", err)
	}
	defer func() {
		bgCtx := context.Background()
		_ = c.Clientset().CoreV1().Namespaces().Delete(bgCtx, ns, metav1.DeleteOptions{})
		_ = c.Clientset().RbacV1().ClusterRoles().Delete(bgCtx, childCRName, metav1.DeleteOptions{})
		_ = c.Clientset().RbacV1().ClusterRoles().Delete(bgCtx, parentCRName, metav1.DeleteOptions{})
	}()

	// 1. Setup multi-hop chain: sa-entry -> RB(pods/exec) -> Pod(sa-mid) -> Role(serviceaccounts/token) -> sa-high -> Role(secrets)
	for _, saName := range []string{"sa-entry", "sa-mid", "sa-high"} {
		if err := c.CreateServiceAccount(ctx, ns, saName); err != nil {
			t.Fatalf("create SA %s: %v", saName, err)
		}
	}
	_, err = c.Clientset().RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "exec-role", Namespace: ns},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create exec-role: %v", err)
	}
	_, err = c.Clientset().RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "mint-role", Namespace: ns},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create mint-role: %v", err)
	}
	_, err = c.Clientset().RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "secrets-role", Namespace: ns},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create secrets-role: %v", err)
	}

	if _, err := c.BindServiceAccount(ctx, ns, "sa-entry", "Role", "exec-role", ns); err != nil {
		t.Fatalf("bind sa-entry: %v", err)
	}
	if _, err := c.BindServiceAccount(ctx, ns, "sa-mid", "Role", "mint-role", ns); err != nil {
		t.Fatalf("bind sa-mid: %v", err)
	}
	if _, err := c.BindServiceAccount(ctx, ns, "sa-high", "Role", "secrets-role", ns); err != nil {
		t.Fatalf("bind sa-high: %v", err)
	}

	// Create custom aggregated ClusterRole pair to verify aggregation provenance
	_, _ = c.Clientset().RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: childCRName, Labels: map[string]string{"k666s.io/test-agg": "true"}},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}}},
	}, metav1.CreateOptions{})
	_, _ = c.Clientset().RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: parentCRName},
		AggregationRule: &rbacv1.AggregationRule{
			ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"k666s.io/test-agg": "true"}}},
		},
	}, metav1.CreateOptions{})

	// Create a pod mounting sa-mid
	_, err = c.Clientset().CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "mid-pod", Namespace: ns},
		Spec: corev1.PodSpec{
			ServiceAccountName: "sa-mid",
			Containers:         []corev1.Container{{Name: "pause", Image: "registry.k8s.io/pause:3.9"}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create mid-pod: %v", err)
	}

	// 2. Verify CheckPermission subresource split for create pods/exec -> ALLOWED
	sarRes, err := c.CheckPermission(ctx, ns, "sa-entry", ns, "create", "pods/exec", "")
	if err != nil || !sarRes.Allowed {
		t.Fatalf("expected create pods/exec ALLOWED for sa-entry, got res=%+v err=%v", sarRes, err)
	}

	// 3. Scan with AttackGraph & verify multi-hop path discovered + WhoCan matches SAR
	snap, err := c.FetchRBACSnapshot(ctx, ns, false)
	if err != nil {
		t.Fatalf("FetchRBACSnapshot: %v", err)
	}
	rep := rbac.Analyze(rbac.InputFromIRSnapshot(snap), rbac.AnalyzeOptions{From: "sa:" + ns + "/sa-entry", MaxDepth: 6})
	if len(rep.Paths) == 0 || len(rep.ChokePoints) == 0 {
		t.Fatalf("expected multi-hop attack path & choke point from sa-entry, got paths=%d chokes=%d", len(rep.Paths), len(rep.ChokePoints))
	}

	wc := rbac.WhoCan(rep.Index, rbac.WhoCanQuery{Verb: "create", Resource: "pods/exec", Namespace: ns})
	rbac.VerifyWhoCanWithSAR(ctx, c, rbac.WhoCanQuery{Verb: "create", Resource: "pods/exec", Namespace: ns}, wc, 10)
	if len(wc) == 0 || wc[0].SARVerified == nil || !*wc[0].SARVerified {
		t.Fatalf("expected WhoCan + SAR verification to agree on create pods/exec, got %+v", wc)
	}

	// 4. Dry-Run & Apply Rank #1 ChokePoint remediation, then re-scan and verify path drops to zero
	plan := rep.ChokePoints[0].Remediation
	if _, err := c.ApplyRBACRemediation(ctx, plan.TargetKind, plan.Namespace, plan.Name, plan.PatchType, plan.NativePatch, plan.DeleteTarget, true); err != nil {
		t.Fatalf("Dry-Run remediation failed: %v", err)
	}
	if _, err := c.ApplyRBACRemediation(ctx, plan.TargetKind, plan.Namespace, plan.Name, plan.PatchType, plan.NativePatch, plan.DeleteTarget, false); err != nil {
		t.Fatalf("Apply remediation failed: %v", err)
	}

	snapAfter, err := c.FetchRBACSnapshot(ctx, ns, false)
	if err != nil {
		t.Fatalf("FetchRBACSnapshot after remediation: %v", err)
	}
	repAfter := rbac.Analyze(rbac.InputFromIRSnapshot(snapAfter), rbac.AnalyzeOptions{From: "sa:" + ns + "/sa-entry", MaxDepth: 6})
	if len(repAfter.Paths) != 0 {
		t.Fatalf("expected 0 attack paths from sa-entry after choke-point remediation, still got %d", len(repAfter.Paths))
	}
}
