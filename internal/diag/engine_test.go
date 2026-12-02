package diag

import (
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
}
