package diag

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func TestAnalyzeClusterSnapshot(t *testing.T) {
	desired2 := int32(2)
	snap := &k8s.ClusterSnapshot{
		Nodes: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "node-bad"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{
						{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "Kubelet stopped posting node status"},
						{Type: corev1.NodeDiskPressure, Status: corev1.ConditionTrue, Message: "disk usage > 85%"},
					},
				},
			},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-oom"},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{
						{
							Name:         "api",
							RestartCount: 5,
							State:        corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
							LastTerminationState: corev1.ContainerState{
								Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137},
							},
						},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-img"},
				Status: corev1.PodStatus{
					Phase: corev1.PodPending,
					ContainerStatuses: []corev1.ContainerStatus{
						{
							Name:  "web",
							Image: "bad.registry/app:v999",
							State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "Back-off pulling image"}},
						},
					},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "job-pending"},
				Status: corev1.PodStatus{
					Phase: corev1.PodPending,
					Conditions: []corev1.PodCondition{
						{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "0/3 nodes are available: insufficient memory"},
					},
				},
			},
		},
		Deployments: []appsv1.Deployment{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "orders"},
				Spec:       appsv1.DeploymentSpec{Replicas: &desired2},
				Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "orphan-svc"},
				Spec: corev1.ServiceSpec{
					Type:     corev1.ServiceTypeClusterIP,
					Selector: map[string]string{"app": "missing"},
				},
			},
		},
		Endpoints: []corev1.Endpoints{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "orphan-svc"}},
		},
	}

	rep := Analyze(snap)
	if rep.CriticalCount < 5 {
		t.Fatalf("expected at least 5 critical findings, got %d (total=%d)", rep.CriticalCount, len(rep.Findings))
	}
	if rep.WarningCount < 2 {
		t.Fatalf("expected at least 2 warning findings (degraded deploy + empty svc), got %d", rep.WarningCount)
	}

	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.Category] = true
	}
	for _, want := range []string{"Node NotReady", "Node Pressure", "OOMKilled", "Image Pull", "Pod Scheduling", "Workload Degraded", "Service NoEndpoints"} {
		if !seen[want] {
			t.Errorf("missing expected finding category %q in %+v", want, rep.Findings)
		}
	}
}

func TestAnalyzeHealthyCluster(t *testing.T) {
	desired1 := int32(1)
	snap := &k8s.ClusterSnapshot{
		Nodes: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
				},
			},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ok-pod"},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{
						{Name: "app", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
					},
				},
			},
		},
		Deployments: []appsv1.Deployment{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ok-dep"},
				Spec:       appsv1.DeploymentSpec{Replicas: &desired1},
				Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ok-svc"},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": "ok"}},
			},
		},
		Endpoints: []corev1.Endpoints{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ok-svc"},
				Subsets:    []corev1.EndpointSubset{{Addresses: []corev1.EndpointAddress{{IP: "10.244.1.2"}}}},
			},
		},
	}

	rep := Analyze(snap)
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 findings for healthy cluster, got %+v", rep.Findings)
	}
}

func TestAnalyzeRBACRisks(t *testing.T) {
	snap := &k8s.ClusterSnapshot{
		Namespace: "all",
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "default"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "ci-bot"}},
		},
		Roles: []rbacv1.Role{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "reader"}},
		},
		ClusterRoles: []rbacv1.ClusterRole{
			{ObjectMeta: metav1.ObjectMeta{Name: "cluster-admin"}},
			{ObjectMeta: metav1.ObjectMeta{Name: "admin"}},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "broken-rb"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "missing-role"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "ghost-sa"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "default-admin"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "admin"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "default"}},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "ci-cluster-admin"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "ci-bot"}},
			},
		},
	}

	rep := Analyze(snap)
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.Category] = true
	}
	for _, want := range []string{"RBAC DanglingRef", "RBAC MissingSA", "RBAC OverPrivileged", "RBAC ClusterAdmin"} {
		if !seen[want] {
			t.Errorf("missing expected RBAC finding %q in %+v", want, rep.Findings)
		}
	}
}

func TestAnalyzeRBACCustomHighRiskAndImplicitGroups(t *testing.T) {
	snap := &k8s.ClusterSnapshot{
		Namespace: "all",
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "default"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ci-runner"}},
		},
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "custom-super-role"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "custom-secret-reader"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}},
				},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "custom-super-crb"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "custom-super-role"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "ci-runner"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "auth-secrets-crb"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "custom-secret-reader"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "system:authenticated"}},
			},
		},
	}

	rep := Analyze(snap)
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.Category+":"+f.Name] = true
	}
	if !seen["RBAC ClusterAdmin:custom-super-crb"] {
		t.Fatalf("expected custom wildcard ClusterRole to trigger RBAC ClusterAdmin, got %+v", rep.Findings)
	}
	if !seen["RBAC OverPrivileged:auth-secrets-crb"] {
		t.Fatalf("expected system:authenticated binding to secret reader to trigger RBAC OverPrivileged, got %+v", rep.Findings)
	}
}

func TestNoFalsePositivesOnCustomNodeConditionAndRecoveredOldOOM(t *testing.T) {
	snap := &k8s.ClusterSnapshot{
		Nodes: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "eks-node-1"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{
						{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
						{Type: corev1.NodeConditionType("CiliumReady"), Status: corev1.ConditionTrue},
					},
				},
			},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "recovered-app"},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					ContainerStatuses: []corev1.ContainerStatus{
						{
							Name:         "app",
							Ready:        true,
							RestartCount: 1,
							State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
							LastTerminationState: corev1.ContainerState{
								Terminated: &corev1.ContainerStateTerminated{
									Reason:     "OOMKilled",
									ExitCode:   137,
									FinishedAt: metav1.NewTime(time.Now().Add(-72 * time.Hour)),
								},
							},
						},
					},
				},
			},
		},
	}

	rep := Analyze(snap)
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 false positive findings on custom positive node condition & old recovered OOM, got %+v", rep.Findings)
	}
	if rep.Score() != 100 || rep.Grade() != "A" {
		t.Fatalf("expected score 100/A for healthy cluster, got %d/%s", rep.Score(), rep.Grade())
	}
}

type panickingAnalyzer struct{}

func (p *panickingAnalyzer) ID() string          { return "zzz-panicker" }
func (p *panickingAnalyzer) Description() string { return "intentionally panics for isolation test" }
func (p *panickingAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{{
		ID:              "K6D-TEST-999",
		Name:            "Panic Test",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   5,
		MinProfile:      ProfileTriage,
	}}
}
func (p *panickingAnalyzer) RequiredResources() []ResourceKey { return nil }
func (p *panickingAnalyzer) OptionalResources() []ResourceKey { return nil }
func (p *panickingAnalyzer) Analyze(_ context.Context, _ *AnalysisContext) (AnalyzerResult, error) {
	panic("simulated analyzer crash")
}

func TestEnginePanicIsolationAndRegistry(t *testing.T) {
	reg := DefaultRegistry()
	reg.Register(&panickingAnalyzer{})

	if _, ok := reg.Get("node"); !ok {
		t.Fatalf("expected built-in node analyzer in registry")
	}
	if rm, ok := reg.RuleByID("K6D-AVAIL-001"); !ok || rm.Pillar != PillarAvailability {
		t.Fatalf("expected K6D-AVAIL-001 in registry, got %+v (%v)", rm, ok)
	}

	eng := NewEngine(reg, WithProfile(ProfileTriage), WithCluster("test-ctx"))
	snap := &k8s.ClusterSnapshot{
		Nodes: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "node-down"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "kubelet down"}},
				},
			},
		},
	}

	rep := eng.Run(context.Background(), snap)
	if rep.CriticalCount != 1 {
		t.Fatalf("expected healthy analyzers to still produce 1 critical finding despite panicking analyzer, got %d", rep.CriticalCount)
	}
	foundPanicWarn := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "recovered from panic") && strings.Contains(w, "zzz-panicker") {
			foundPanicWarn = true
			break
		}
	}
	if !foundPanicWarn {
		t.Fatalf("expected warning recording analyzer panic recovery, got %v", rep.Warnings)
	}
	if rep.Findings[0].Cluster != "test-ctx" || rep.Findings[0].RuleID != "K6D-AVAIL-001" {
		t.Fatalf("unexpected finding metadata: %+v", rep.Findings[0])
	}
	if strings.Contains(rep.Findings[0].Suggestion, "Press '") {
		t.Errorf("Suggestion should remain CLI-agnostic (no TUI hotkey), got %q", rep.Findings[0].Suggestion)
	}
}

func TestScorecardBoundariesAndCriticalCaps(t *testing.T) {
	// 1. Empty snapshot -> 100 / A
	emptyRep := Analyze(nil)
	if emptyRep.Score() != 100 || emptyRep.Grade() != "A" {
		t.Fatalf("expected empty report score 100/A, got %d/%s", emptyRep.Score(), emptyRep.Grade())
	}

	// 2. Large cluster (100 healthy pods) + 1 critical availability failure -> capped at 79 (C), NOT 99 (A)
	pods := make([]corev1.Pod, 100)
	for i := range pods {
		pods[i] = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: fmt.Sprintf("web-%03d", i)},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				},
			},
		}
	}
	pods[0].Status.ContainerStatuses[0] = corev1.ContainerStatus{
		Name:         "app",
		RestartCount: 10,
		State:        corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	}
	rep1 := Analyze(&k8s.ClusterSnapshot{Pods: pods})
	if rep1.Scorecard.Overall > 79 || !rep1.Scorecard.Capped || rep1.Grade() != "C" {
		t.Fatalf("expected single critical availability failure in large cluster to cap at 79/C, got score=%d grade=%s capped=%v",
			rep1.Scorecard.Overall, rep1.Grade(), rep1.Scorecard.Capped)
	}

	// 3. >= 5 independent critical availability failures -> capped at 59 (F)
	for i := 0; i < 6; i++ {
		pods[i].Status.ContainerStatuses[0] = corev1.ContainerStatus{
			Name:         "app",
			RestartCount: 10,
			State:        corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		}
	}
	rep5 := Analyze(&k8s.ClusterSnapshot{Pods: pods})
	if rep5.Scorecard.Overall > 59 || !rep5.Scorecard.Capped || rep5.Grade() != "F" {
		t.Fatalf("expected >=5 critical availability failures to cap at 59/F, got score=%d grade=%s capped=%v",
			rep5.Scorecard.Overall, rep5.Grade(), rep5.Scorecard.Capped)
	}

	// 4. Suppressed findings do not deduct score
	sc := ComputeScorecard(nil, []Finding{
		{RuleID: "K6D-AVAIL-006", Pillar: PillarAvailability, Severity: SeverityCritical, Kind: k8s.KindPods, Weight: 9},
	}, []CheckStat{
		{RuleID: "K6D-AVAIL-006", Pillar: PillarAvailability, Kind: k8s.KindPods, Evaluated: 10, Weight: 9},
	}, nil)
	if sc.Overall != 100 || sc.Grade != "A" {
		t.Fatalf("expected suppressed findings not to reduce score, got %d/%s", sc.Overall, sc.Grade)
	}
	if sc.Pillars[0].Suppressed != 1 {
		t.Fatalf("expected Suppressed=1 on Availability pillar, got %d", sc.Pillars[0].Suppressed)
	}
}

func TestEngineFiltersAndRuleOverrides(t *testing.T) {
	snap := &k8s.ClusterSnapshot{
		Nodes: []corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
				Spec:       corev1.NodeSpec{Unschedulable: true},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "down"}},
				},
			},
		},
		Services: []corev1.Service{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "svc-a"},
				Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": "missing"}},
			},
		},
	}

	// Filter only Network pillar
	netRep := DefaultEngine(WithProfile(ProfileTriage), WithPillars(PillarNetwork)).Run(context.Background(), snap)
	if len(netRep.Findings) != 1 || netRep.Findings[0].RuleID != "K6D-NET-001" {
		t.Fatalf("expected only K6D-NET-001 with Network pillar filter, got %+v", netRep.Findings)
	}

	// Exclude K6D-AVAIL-001 and upgrade K6D-REL-010 to Warning via override
	ovRep := DefaultEngine(
		WithProfile(ProfileTriage),
		WithExcludeRules("K6D-AVAIL-001"),
		WithRuleOverrides(map[string]RuleOverride{
			"K6D-REL-010": {Action: RuleActionWarning, Weight: 6},
			"K6D-NET-001": {Action: RuleActionIgnore},
		}),
	).Run(context.Background(), snap)
	if len(ovRep.Findings) != 1 {
		t.Fatalf("expected 1 finding after exclude+ignore overrides, got %+v", ovRep.Findings)
	}
	if ovRep.Findings[0].RuleID != "K6D-REL-010" || ovRep.Findings[0].Severity != SeverityWarning || ovRep.Findings[0].Weight != 6 {
		t.Fatalf("unexpected overridden finding: %+v", ovRep.Findings[0])
	}
}
