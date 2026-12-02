package rbac

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func TestMultiHopAttackPathsIngressToClusterAdminAndPSAMitigation(t *testing.T) {
	// Scenario A (4-hop): Ingress -> Deployment(web-app x3) -> sa:prod/ci-runner -> pods/exec -> Pod(backup-agent)
	//   -> sa:prod/backup-sa -> token-mint -> sa:prod/cluster-sync -> CRB -> sink:cluster-admin
	// Scenario B (2-hop + PSA Restricted): sa:restricted-ns/builder -> create pods -> sink:node-escape (mitigated)
	// Scenario C (Cloud IAM): sa:prod/ci-runner also has AWS IRSA annotation -> sink:cloud-iam
	in := &RBACInput{
		ClusterName: "prod-k8s",
		Namespace:   "all",
		Namespaces: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "prod"}},
			{ObjectMeta: metav1.ObjectMeta{
				Name:   "restricted-ns",
				Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"},
			}},
		},
		Nodes: []corev1.Node{
			{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}},
		},
		Deployments: []appsv1.Deployment{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-app"}},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-svc"},
				Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "web"}},
			},
		},
		Ingresses: []networkingv1.Ingress{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "public-api"},
				Spec: networkingv1.IngressSpec{
					DefaultBackend: &networkingv1.IngressBackend{
						Service: &networkingv1.IngressServiceBackend{Name: "web-svc"},
					},
				},
			},
		},
		ServiceAccounts: []corev1.ServiceAccount{
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "prod",
					Name:        "ci-runner",
					Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/ci-prod"},
				},
			},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "backup-sa"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "cluster-sync"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "restricted-ns", Name: "builder"}},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       "prod",
					Name:            "web-app-abc-1",
					Labels:          map[string]string{"app": "web"},
					OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-app-abc"}},
				},
				Spec:   corev1.PodSpec{NodeName: "node-1", ServiceAccountName: "ci-runner"},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       "prod",
					Name:            "web-app-abc-2",
					Labels:          map[string]string{"app": "web"},
					OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-app-abc"}},
				},
				Spec:   corev1.PodSpec{NodeName: "node-1", ServiceAccountName: "ci-runner"},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "backup-agent"},
				Spec:       corev1.PodSpec{NodeName: "node-1", ServiceAccountName: "backup-sa"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
		Roles: []rbacv1.Role{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "pod-debugger"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "token-minter"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "restricted-ns", Name: "pod-creator"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
				},
			},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ci-ops"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "pod-debugger"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "ci-runner"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "backup-mint"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "token-minter"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "backup-sa"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "restricted-ns", Name: "builder-pods"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "pod-creator"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "restricted-ns", Name: "builder"}},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "sync-cluster-admin"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "cluster-sync"}},
			},
		},
	}

	rep := Analyze(in, AnalyzeOptions{MaxDepth: 8})
	if rep.CriticalPaths == 0 {
		t.Fatalf("expected critical multi-hop paths, got 0 (total=%d)", len(rep.Paths))
	}

	// Verify Ingress/prod/public-api reaches sink:cluster-admin AND sink:cloud-iam!
	foundClusterAdminFromIngress := false
	foundCloudIAM := false
	foundPSAMitigated := false
	for _, p := range rep.Paths {
		if p.Entry.ID == "ext:ingress/prod/public-api" && p.Sink.ID == SinkClusterAdmin {
			foundClusterAdminFromIngress = true
			if p.AttackHops < 4 {
				t.Errorf("expected >=4 attack hops from Ingress to cluster-admin, got %d: %s", p.AttackHops, p.Summary)
			}
		}
		if p.Sink.ID == SinkCloudIAM {
			foundCloudIAM = true
		}
		if p.Entry.ID == "sa:restricted-ns/builder" && p.Sink.ID == SinkNodeEscape {
			foundPSAMitigated = true
			if p.TotalWeight < 7 || p.Severity != SeverityMedium {
				t.Errorf("PSA Restricted namespace should raise weight to >=7 and cap severity at Medium, got w=%d sev=%s", p.TotalWeight, p.Severity)
			}
		}
	}
	if !foundClusterAdminFromIngress {
		t.Fatalf("missing multi-hop chain Ingress/prod/public-api -> sink:cluster-admin; paths=%d", len(rep.Paths))
	}
	if !foundCloudIAM {
		t.Fatalf("missing Cloud IAM spillover path -> sink:cloud-iam")
	}
	if !foundPSAMitigated {
		t.Fatalf("missing PSA-mitigated path from sa:restricted-ns/builder -> sink:node-escape")
	}

	// Verify Pod-Template dedup merged web-app-abc-1 and web-app-abc-2 into 1 Workload vertex
	wlNode := rep.Graph.Nodes["wl:prod/deployments/web-app"]
	if wlNode == nil || wlNode.ReplicaCount != 2 {
		t.Fatalf("expected deduplicated Deployment/prod/web-app with ReplicaCount=2, got %+v", wlNode)
	}

	// Verify Foothold Blast Radius lookup by individual Pod name resolves the deduplicated Workload
	br := ComputeBlastRadius(rep.Graph, "pod:prod/web-app-abc-1", 8)
	if br == nil || len(br.Paths) == 0 || !sliceHasStr(br.ReachableSinks, SinkClusterAdmin) {
		t.Fatalf("expected BlastRadius for pod:prod/web-app-abc-1 to reach sink:cluster-admin, got %+v", br)
	}
}

func TestCycleSafetyAggregatedInjectionAndSecretMeta(t *testing.T) {
	// Mutual pods/exec cycle between sa-a and sa-b + secret-meta legacy SA token bridge + aggregated ClusterRole injection
	in := &RBACInput{
		ClusterName: "cycle-test",
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "sa-a"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "sa-b"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "sa-legacy-admin"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "sa-agg-attacker"}},
		},
		Pods: []corev1.Pod{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "pod-a"}, Spec: corev1.PodSpec{ServiceAccountName: "sa-a"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "pod-b"}, Spec: corev1.PodSpec{ServiceAccountName: "sa-b"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
		},
		Roles: []rbacv1.Role{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "exec-and-secrets"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
					{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}},
				},
			},
		},
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "custom-agg-super"},
				AggregationRule: &rbacv1.AggregationRule{
					ClusterRoleSelectors: []metav1.LabelSelector{
						{MatchLabels: map[string]string{"agg-super": "true"}},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "agg-child", Labels: map[string]string{"agg-super": "true"}},
				Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "cr-creator"},
				Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}, Verbs: []string{"create", "patch"}}},
			},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "rb-a"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "exec-and-secrets"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "dev", Name: "sa-a"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "rb-b"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "exec-and-secrets"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "dev", Name: "sa-b"}},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "legacy-admin-crb"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "dev", Name: "sa-legacy-admin"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "agg-parent-crb"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "custom-agg-super"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "dev", Name: "sa-legacy-admin"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "agg-attacker-crb"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cr-creator"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "dev", Name: "sa-agg-attacker"}},
			},
		},
		SecretMeta: []k8s.SecretMetadata{
			{Namespace: "dev", Name: "sa-legacy-admin-token-xyz", Type: "kubernetes.io/service-account-token", ServiceAccountName: "sa-legacy-admin"},
		},
	}

	rep := Analyze(in, AnalyzeOptions{MaxDepth: 6})

	// Must terminate cleanly (cycle-proof) and discover both:
	// 1. pod-a -> sa-a -> SECRET_READ (via SecretMeta) -> sa-legacy-admin -> sink:cluster-admin
	// 2. sa-agg-attacker -> RBAC_MUTATE (RBAC-006) -> Aggregated custom-agg-super -> sink:cluster-admin
	foundSecretBridge := false
	foundAggInject := false
	for _, p := range rep.Paths {
		if p.Entry.ID == "pod:dev/pod-a" && p.Sink.ID == SinkClusterAdmin && p.ContainsNode("sa:dev/sa-legacy-admin") {
			foundSecretBridge = true
		}
		if p.Entry.ID == "sa:dev/sa-agg-attacker" && p.Sink.ID == SinkClusterAdmin {
			foundAggInject = true
		}
	}
	if !foundSecretBridge {
		t.Fatalf("expected SecretMeta legacy SA token bridge from pod-a to sink:cluster-admin")
	}
	if !foundAggInject {
		t.Fatalf("expected RBAC-006 aggregated ClusterRole injection path from sa-agg-attacker to sink:cluster-admin")
	}
}

func TestGreedyMinCutChokePointsAndExporters(t *testing.T) {
	// 10 distinct workloads sharing 1 single ClusterRoleBinding -> Rank #1 Choke Point must cover 100%!
	in := &RBACInput{
		ClusterName: "choke-test",
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "shared-danger"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
				},
			},
		},
	}
	var subs []rbacv1.Subject
	for i := 0; i < 10; i++ {
		saName := fmt.Sprintf("app-sa-%d", i)
		in.ServiceAccounts = append(in.ServiceAccounts, corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: saName},
		})
		in.Pods = append(in.Pods, corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: fmt.Sprintf("app-pod-%d", i)},
			Spec:       corev1.PodSpec{ServiceAccountName: saName},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		})
		subs = append(subs, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: saName})
	}
	in.ClusterRoleBindings = []rbacv1.ClusterRoleBinding{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "shared-danger-crb"},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "shared-danger"},
			Subjects:   subs,
		},
	}

	rep := Analyze(in, AnalyzeOptions{TopChokePoints: 5})
	if len(rep.Paths) < 10 {
		t.Fatalf("expected >=10 attack paths, got %d", len(rep.Paths))
	}
	if len(rep.ChokePoints) == 0 {
		t.Fatalf("expected choke points")
	}
	top := rep.ChokePoints[0]
	if top.Node.ID != "crb:shared-danger-crb" || top.CoveragePct < 99.9 || top.SeveredEntries != 10 {
		t.Fatalf("expected Rank #1 ChokePoint to be crb:shared-danger-crb with 100%% coverage & 10 severed entries, got %+v", top)
	}
	if top.Remediation == nil || top.Remediation.KubectlCmd == "" {
		t.Fatalf("expected synthesized RemediationPlan on ChokePoint, got %+v", top.Remediation)
	}

	// Verify DOT, Mermaid, Markdown, and SARIF v2.1.0 export
	dot := RenderDOT(rep)
	if !strings.Contains(dot, "digraph k666s_rbac_attack_graph") || !strings.Contains(dot, "crb:shared-danger-crb") {
		t.Fatalf("unexpected DOT output: %s", dot)
	}
	mmd := RenderMermaid(rep)
	if !strings.Contains(mmd, "flowchart LR") || !strings.Contains(mmd, "[CHOKE POINT]") {
		t.Fatalf("unexpected Mermaid output: %s", mmd)
	}
	md := RenderMarkdown(rep)
	if !strings.Contains(md, "# k666s RBAC Governance") || !strings.Contains(md, "Top Choke Points") {
		t.Fatalf("unexpected Markdown output")
	}
	sarifBytes, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var sarifObj map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifObj); err != nil {
		t.Fatalf("SARIF invalid JSON: %v", err)
	}
	if sarifObj["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", sarifObj["version"])
	}
}

func generateSyntheticCluster(podCount int) *RBACInput {
	in := &RBACInput{ClusterName: fmt.Sprintf("bench-%d", podCount)}
	for i := 0; i < 50; i++ {
		in.Nodes = append(in.Nodes, corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("node-%02d", i)}})
	}
	numDeploys := 50
	podsPerDeploy := podCount / numDeploys
	if podsPerDeploy < 1 {
		podsPerDeploy = 1
	}
	for d := 0; d < numDeploys; d++ {
		ns := fmt.Sprintf("ns-%02d", d%10)
		dName := fmt.Sprintf("svc-%02d", d)
		saName := fmt.Sprintf("sa-%02d", d)
		in.Deployments = append(in.Deployments, appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: dName}})
		in.ServiceAccounts = append(in.ServiceAccounts, corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: saName}})
		for p := 0; p < podsPerDeploy; p++ {
			in.Pods = append(in.Pods, corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       ns,
					Name:            fmt.Sprintf("%s-rs-%04d", dName, p),
					OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: dName + "-rs"}},
				},
				Spec: corev1.PodSpec{
					NodeName:           fmt.Sprintf("node-%02d", (d+p)%50),
					ServiceAccountName: saName,
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			})
		}
		if d%5 == 0 {
			rName := fmt.Sprintf("role-%02d", d)
			in.Roles = append(in.Roles, rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: rName},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods/exec", "secrets"}, Verbs: []string{"get", "create"}},
				},
			})
			in.RoleBindings = append(in.RoleBindings, rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("rb-%02d", d)},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: rName},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: saName}},
			})
		}
	}
	return in
}

func TestPerformanceBudget5000Pods(t *testing.T) {
	in := generateSyntheticCluster(5000)
	start := time.Now()
	rep := Analyze(in, AnalyzeOptions{MaxDepth: 6, TopChokePoints: 5})
	elapsed := time.Since(start)

	if rep.GraphNodes > 800 {
		t.Fatalf("Pod-Template dedup failed: expected < 800 graph nodes for 5000 pods, got %d", rep.GraphNodes)
	}
	// Allow generous race-detector headroom (plan budget is <500ms non-race; under -race usually ~50-150ms)
	if elapsed > 2*time.Second {
		t.Fatalf("5000-pod analysis exceeded latency guardrail: %v", elapsed)
	}
	t.Logf("5000 Pods -> %d graph nodes, %d edges, %d paths in %v", rep.GraphNodes, rep.GraphEdges, len(rep.Paths), elapsed)
}

func BenchmarkAttackGraph5000Pods(b *testing.B) {
	in := generateSyntheticCluster(5000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(in, AnalyzeOptions{MaxDepth: 6, TopChokePoints: 5})
	}
}
