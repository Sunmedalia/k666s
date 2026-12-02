package k8s

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestQuarantinePodSelectorAllStillUnverifiedAfterDetachAndCalicoTiered(t *testing.T) {
	var (
		mu             sync.Mutex
		createdCalico  map[string]any
		podAnnotations = map[string]string{}
	)
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "victim-0",
			Namespace: "prod",
			Labels:    map[string]string{"app": "victim"},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "nginx"}}},
	}

	cl := newMockK8sClientWithDynamic(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/pods/victim-0":
			mu.Lock()
			p := *pod.DeepCopy()
			p.Annotations = map[string]string{}
			for k, v := range podAnnotations {
				p.Annotations[k] = v
			}
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, p)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/prod/pods/victim-0":
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			mu.Lock()
			if meta, ok := m["metadata"].(map[string]any); ok {
				if anns, ok := meta["annotations"].(map[string]any); ok {
					for k, v := range anns {
						if s, ok := v.(string); ok {
							podAnnotations[k] = s
						}
					}
				}
			}
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, pod)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies":
			// Namespace-wide podSelector: {} allow policy that STILL selects detached Pods!
			writeK8sJSON(w, http.StatusOK, networkingv1.NetworkPolicyList{
				Items: []networkingv1.NetworkPolicy{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "allow-all-ns-egress", Namespace: "prod"},
						Spec: networkingv1.NetworkPolicySpec{
							PodSelector: metav1.LabelSelector{}, // matches ALL pods in namespace
							PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
							Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
						},
					},
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies/"):
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		case r.Method == http.MethodPost && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies":
			var np networkingv1.NetworkPolicy
			_ = json.NewDecoder(r.Body).Decode(&np)
			writeK8sJSON(w, http.StatusCreated, np)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/calico-system/pods":
			writeK8sJSON(w, http.StatusOK, corev1.PodList{
				Items: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "calico-node-1", Namespace: "calico-system"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/crd.projectcalico.org/v1":
			writeK8sJSON(w, http.StatusOK, metav1.APIResourceList{
				GroupVersion: "crd.projectcalico.org/v1",
				APIResources: []metav1.APIResource{{Name: "networkpolicies", Kind: "NetworkPolicy", Namespaced: true}},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/crd.projectcalico.org/v1/namespaces/prod/networkpolicies/"):
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		case r.Method == http.MethodPost && r.URL.Path == "/apis/crd.projectcalico.org/v1/namespaces/prod/networkpolicies":
			var obj map[string]any
			_ = json.NewDecoder(r.Body).Decode(&obj)
			mu.Lock()
			createdCalico = obj
			mu.Unlock()
			writeK8sJSON(w, http.StatusCreated, obj)
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	// 1. DetachFromServices WITHOUT CNINativeDeny MUST still detect podSelector:{} conflict and mark Verified=false!
	res, err := cl.QuarantinePodWithOptions(context.Background(), "prod", "victim-0", QuarantineOptions{
		DetachFromServices: true,
		CNINativeDeny:      false,
	})
	if err != nil {
		t.Fatalf("QuarantinePodWithOptions failed: %v", err)
	}
	if res.Verified {
		t.Fatalf("expected Verified=false when podSelector:{} allow policy still selects detached Pod, got %+v", res)
	}
	if len(res.ConflictingPolicies) != 1 || res.ConflictingPolicies[0] != "allow-all-ns-egress" {
		t.Fatalf("expected podSelector:{} policy in ConflictingPolicies, got %v", res.ConflictingPolicies)
	}

	// 2. Repeat quarantine with CNINativeDeny must NOT overwrite AnnotationQuarantineOrigLabels
	//    AND must create a properly tiered Calico CRD object (default.<name>, spec.tier=default).
	mu.Lock()
	origBackup := podAnnotations[AnnotationQuarantineOrigLabels]
	mu.Unlock()
	if !strings.Contains(origBackup, `"app":"victim"`) {
		t.Fatalf("expected initial backup annotation, got %q", origBackup)
	}
	pod.Labels = map[string]string{"other": "changed"} // simulate repeat run with different labels
	res2, err := cl.QuarantinePodWithOptions(context.Background(), "prod", "victim-0", QuarantineOptions{
		DetachFromServices: true,
		CNINativeDeny:      true,
	})
	if err != nil {
		t.Fatalf("repeat QuarantinePodWithOptions failed: %v", err)
	}
	mu.Lock()
	afterBackup := podAnnotations[AnnotationQuarantineOrigLabels]
	calObj := createdCalico
	mu.Unlock()
	if afterBackup != origBackup {
		t.Fatalf("repeat quarantine overwrote original label backup: before=%q after=%q", origBackup, afterBackup)
	}
	if !strings.HasPrefix(res2.CNINativePolicy, "CalicoNetworkPolicy/default.") {
		t.Fatalf("expected Calico tiered policy name default.<name>, got %q", res2.CNINativePolicy)
	}
	specMap, _ := calObj["spec"].(map[string]any)
	if specMap["tier"] != "default" {
		t.Fatalf("expected Calico CRD spec.tier=default, got %+v", specMap)
	}
}

func TestQuarantineFailClosedOnUnknownCNIAndForbiddenNetPolList(t *testing.T) {
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/pods/p1":
			writeK8sJSON(w, http.StatusOK, corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "prod"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "nginx"}}},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/prod/pods/p1":
			writeK8sJSON(w, http.StatusOK, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "prod"}})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies":
			writeK8sJSON(w, http.StatusForbidden, k8sStatusError(403, metav1.StatusReasonForbidden, "forbidden"))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies/"):
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		case r.Method == http.MethodPost && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies":
			var np networkingv1.NetworkPolicy
			_ = json.NewDecoder(r.Body).Decode(&np)
			writeK8sJSON(w, http.StatusCreated, np)
		default:
			// Simulate RBAC 403 on kube-system / CNI namespaces as well
			writeK8sJSON(w, http.StatusForbidden, k8sStatusError(403, metav1.StatusReasonForbidden, "forbidden"))
		}
	}, false)

	caps := cl.DetectCNICapabilities(context.Background())
	if caps.EnforcesNetworkPolicy || caps.PrimaryCNI != "unknown" || caps.Warning == "" {
		t.Fatalf("DetectCNICapabilities must fail-closed on 403/unknown CNI, got %+v", caps)
	}

	res, err := cl.QuarantinePod(context.Background(), "prod", "p1")
	if err != nil {
		t.Fatalf("QuarantinePod failed: %v", err)
	}
	if res.Verified || res.EnforcesNetworkPolicy {
		t.Fatalf("QuarantinePod must report Verified=false when CNI/NetPol checks fail with 403, got %+v", res)
	}
	if !strings.Contains(res.CNIWarning, "Unable to list NetworkPolicies") {
		t.Fatalf("expected explicit NetworkPolicies list error warning, got %q", res.CNIWarning)
	}
}

func TestEphemeralDebug409ConflictRetryAndFastFailOnConfigError(t *testing.T) {
	// 1. 409 Conflict retry succeeds on 2nd attempt
	var (
		mu          sync.Mutex
		putAttempts int
		ephemName   string
	)
	clRetry := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod":
			writeK8sJSON(w, http.StatusOK, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/pods/app-0":
			mu.Lock()
			en := ephemName
			mu.Unlock()
			p := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "app-0", Namespace: "prod"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "distroless"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}
			if en != "" {
				p.Status.EphemeralContainerStatuses = []corev1.ContainerStatus{
					{Name: en, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}},
				}
			}
			writeK8sJSON(w, http.StatusOK, p)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/namespaces/prod/pods/app-0/ephemeralcontainers":
			mu.Lock()
			putAttempts++
			attempt := putAttempts
			mu.Unlock()
			if attempt == 1 {
				writeK8sJSON(w, http.StatusConflict, k8sStatusError(409, metav1.StatusReasonConflict, "conflict"))
				return
			}
			var p corev1.Pod
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			ephemName = p.Spec.EphemeralContainers[len(p.Spec.EphemeralContainers)-1].Name
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, p)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/pods/app-0/log":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		default:
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		}
	}, false)

	out, _, err := clRetry.RunEphemeralDebugCollector(context.Background(), EphemeralCollectorOptions{
		Namespace:       "prod",
		PodName:         "app-0",
		TargetContainer: "app",
		Command:         []string{"/bin/sh", "-c", "echo ok"},
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil || putAttempts != 2 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("expected 409 retry to succeed on attempt 2, got err=%v attempts=%d out=%q", err, putAttempts, out)
	}

	// 2. Fast fail on CreateContainerConfigError instead of hanging until timeout
	var en2 string
	clCfgErr := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod":
			writeK8sJSON(w, http.StatusOK, corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod"}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/namespaces/prod/pods/app-1/ephemeralcontainers":
			var p corev1.Pod
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			en2 = p.Spec.EphemeralContainers[len(p.Spec.EphemeralContainers)-1].Name
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, p)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/pods/app-1":
			mu.Lock()
			en := en2
			mu.Unlock()
			p := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "app-1", Namespace: "prod"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "distroless"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}
			if en != "" {
				p.Status.EphemeralContainerStatuses = []corev1.ContainerStatus{
					{Name: en, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerConfigError",
						Message: "container has runAsNonRoot and image will run as root",
					}}},
				}
			}
			writeK8sJSON(w, http.StatusOK, p)
		default:
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		}
	}, false)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, cfgErr := clCfgErr.RunEphemeralDebugCollector(ctx, EphemeralCollectorOptions{
		Namespace:       "prod",
		PodName:         "app-1",
		TargetContainer: "app",
		Command:         []string{"/bin/sh", "-c", "echo ok"},
		PollInterval:    5 * time.Millisecond,
	})
	if cfgErr == nil || !strings.Contains(cfgErr.Error(), "CreateContainerConfigError") {
		t.Fatalf("expected fast-fail on CreateContainerConfigError, got %v", cfgErr)
	}
}
