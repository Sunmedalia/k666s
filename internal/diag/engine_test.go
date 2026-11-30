package diag

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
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
	for _, want := range []string{"节点异常", "节点资源压力", "内存溢出 OOM", "镜像拉取失败", "Pod 调度失败", "工作负载副本不足", "服务无可用后端"} {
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
