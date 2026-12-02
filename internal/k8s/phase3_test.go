package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func newMockK8sClientWithDynamic(t *testing.T, handler http.HandlerFunc, readOnly bool) *Client {
	t.Helper()
	rc := &rest.Config{
		Host: "http://mock.k8s.local",
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler(rec, r)
			return rec.Result(), nil
		}),
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig: %v", err)
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}
	return NewClientFromInterfaces("test-ctx", cs, dyn, nil, rc, readOnly)
}

func TestEphemeralDebugReadOnlyBlockedAndPSASecurityContext(t *testing.T) {
	// 1. Strict --readonly block (zero HTTP calls permitted)
	roClient := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected HTTP request in --readonly mode: %s %s", r.Method, r.URL.Path)
	}, true)
	_, _, err := roClient.RunEphemeralDebugCollector(context.Background(), EphemeralCollectorOptions{
		Namespace:       "prod",
		PodName:         "distroless-app",
		TargetContainer: "app",
		Command:         []string{"/bin/sh", "-c", "id"},
	})
	if !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on RunEphemeralDebugCollector, got %v", err)
	}

	// 2. PSA restricted auto-adaptation
	uid1000 := int64(1000)
	nonRoot := true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app-0", Namespace: "restricted-ns"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name: "app",
					SecurityContext: &corev1.SecurityContext{
						RunAsUser:    &uid1000,
						RunAsNonRoot: &nonRoot,
					},
				},
			},
		},
	}
	sc, prof, note := BuildAdaptedSecurityContext(pod, "app", map[string]string{
		"pod-security.kubernetes.io/enforce": "restricted",
	}, DebugProfileForensic)
	if prof != DebugProfileAuto {
		t.Fatalf("expected forensic profile downgraded to auto under PSA restricted, got %s", prof)
	}
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Fatalf("expected AllowPrivilegeEscalation=false")
	}
	if sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Fatalf("expected ReadOnlyRootFilesystem=true")
	}
	if sc.RunAsUser == nil || *sc.RunAsUser != 1000 {
		t.Fatalf("expected inherited target RunAsUser=1000, got %v", sc.RunAsUser)
	}
	if sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("expected RuntimeDefault seccompProfile, got %+v", sc.SeccompProfile)
	}
	if sc.Capabilities == nil || len(sc.Capabilities.Add) != 0 || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" {
		t.Fatalf("expected Drop ALL and zero Add under PSA restricted, got %+v", sc.Capabilities)
	}
	if !strings.Contains(note, "PSA restricted") {
		t.Fatalf("expected PSA restricted downgrade note, got %q", note)
	}

	// 3. Non-restricted namespace with forensic profile -> adds SYS_PTRACE
	scF, profF, _ := BuildAdaptedSecurityContext(pod, "app", map[string]string{
		"pod-security.kubernetes.io/enforce": "baseline",
	}, DebugProfileForensic)
	if profF != DebugProfileForensic || len(scF.Capabilities.Add) != 1 || scF.Capabilities.Add[0] != "SYS_PTRACE" {
		t.Fatalf("expected forensic profile to add SYS_PTRACE under baseline PSA, got prof=%s caps=%+v", profF, scF.Capabilities)
	}
}

func TestRunEphemeralDebugCollectorEndToEndMock(t *testing.T) {
	var (
		mu             sync.Mutex
		attachedName   string
		attachedTarget string
		attachedImg    string
		pollCount      int
	)

	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/restricted-ns":
			writeK8sJSON(w, http.StatusOK, corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "restricted-ns",
					Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/namespaces/restricted-ns/pods/distroless-0/ephemeralcontainers":
			var p corev1.Pod
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			if len(p.Spec.EphemeralContainers) > 0 {
				ec := p.Spec.EphemeralContainers[len(p.Spec.EphemeralContainers)-1]
				attachedName = ec.Name
				attachedTarget = ec.TargetContainerName
				attachedImg = ec.Image
			}
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, p)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/restricted-ns/pods/distroless-0":
			mu.Lock()
			ecName := attachedName
			pollCount++
			polls := pollCount
			mu.Unlock()
			pod := corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "distroless-0", Namespace: "restricted-ns"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "svc", Image: "gcr.io/distroless/static"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			}
			if ecName != "" && polls >= 2 {
				pod.Status.EphemeralContainerStatuses = []corev1.ContainerStatus{
					{
						Name:  ecName,
						State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}},
					},
				}
			}
			writeK8sJSON(w, http.StatusOK, pod)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/restricted-ns/pods/distroless-0/log":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("===K666S_PROCS===\n1|0|65534|/app|/app --serve\n"))
		default:
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		}
	}, false)

	stdout, meta, err := cl.RunEphemeralDebugCollector(context.Background(), EphemeralCollectorOptions{
		Namespace:       "restricted-ns",
		PodName:         "distroless-0",
		TargetContainer: "svc",
		DebugImage:      "harbor.local/busybox:1.36",
		Profile:         DebugProfileAuto,
		Command:         []string{"/bin/sh", "-c", "echo ok"},
		PollInterval:    10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunEphemeralDebugCollector failed: %v", err)
	}
	if !strings.HasPrefix(attachedName, EphemeralDebugPrefix) || attachedTarget != "svc" || attachedImg != "harbor.local/busybox:1.36" {
		t.Fatalf("unexpected ephemeral container spec: name=%q target=%q img=%q", attachedName, attachedTarget, attachedImg)
	}
	if meta == nil || meta.NamespacePSA != "restricted" || !strings.Contains(stdout, "/app --serve") {
		t.Fatalf("unexpected ephemeral result: meta=%+v stdout=%q", meta, stdout)
	}
}

func TestAdditiveNetworkPolicyConflictDetachRestoreAndCNINativeDeny(t *testing.T) {
	var (
		mu              sync.Mutex
		podPatches      []string
		createdCalicoNP bool
		deletedCalicoNP bool
		podState        = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "web-0",
				Namespace: "prod",
				Labels:    map[string]string{"app": "web", "tier": "frontend"},
				OwnerReferences: []metav1.OwnerReference{
					{Kind: "ReplicaSet", Name: "web-rs"},
				},
			},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
		}
	)

	cl := newMockK8sClientWithDynamic(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod/pods/web-0":
			mu.Lock()
			cur := podState
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, cur)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/prod/pods/web-0":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			podPatches = append(podPatches, string(body))
			// Apply annotation backup into podState so subsequent UnquarantinePod can read it!
			var m map[string]any
			if err := json.Unmarshal(body, &m); err == nil {
				if meta, ok := m["metadata"].(map[string]any); ok {
					if anns, ok := meta["annotations"].(map[string]any); ok {
						if podState.Annotations == nil {
							podState.Annotations = map[string]string{}
						}
						for k, v := range anns {
							if v == nil {
								delete(podState.Annotations, k)
							} else if s, ok := v.(string); ok {
								podState.Annotations[k] = s
							}
						}
					}
				}
			}
			cur := podState
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, cur)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies":
			// Existing business allow NetworkPolicy matching app=web -> Additive NetworkPolicy trap!
			writeK8sJSON(w, http.StatusOK, networkingv1.NetworkPolicyList{
				Items: []networkingv1.NetworkPolicy{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "allow-web-egress", Namespace: "prod"},
						Spec: networkingv1.NetworkPolicySpec{
							PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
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
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies/"):
			writeK8sJSON(w, http.StatusOK, metav1.Status{Status: metav1.StatusSuccess})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/calico-system/pods":
			writeK8sJSON(w, http.StatusOK, corev1.PodList{
				Items: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "calico-node-xyz", Namespace: "calico-system"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/apis/crd.projectcalico.org/v1":
			writeK8sJSON(w, http.StatusOK, metav1.APIResourceList{
				GroupVersion: "crd.projectcalico.org/v1",
				APIResources: []metav1.APIResource{{Name: "networkpolicies", Kind: "NetworkPolicy", Namespaced: true}},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/crd.projectcalico.org/v1/namespaces/prod/networkpolicies/"):
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		case r.Method == http.MethodPost && r.URL.Path == "/apis/crd.projectcalico.org/v1/namespaces/prod/networkpolicies":
			mu.Lock()
			createdCalicoNP = true
			mu.Unlock()
			var obj map[string]any
			_ = json.NewDecoder(r.Body).Decode(&obj)
			writeK8sJSON(w, http.StatusCreated, obj)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/apis/crd.projectcalico.org/v1/namespaces/prod/networkpolicies/"):
			mu.Lock()
			deletedCalicoNP = true
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, metav1.Status{Status: metav1.StatusSuccess})
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	// Case 1: Standard quarantine without detach/cni-native -> MUST warn about Additive NetworkPolicy trap!
	res1, err := cl.QuarantinePod(context.Background(), "prod", "web-0")
	if err != nil {
		t.Fatalf("QuarantinePod failed: %v", err)
	}
	if len(res1.ConflictingPolicies) != 1 || res1.ConflictingPolicies[0] != "allow-web-egress" {
		t.Fatalf("expected conflicting policy allow-web-egress, got %v", res1.ConflictingPolicies)
	}
	if res1.Verified || !strings.Contains(res1.CNIWarning, "Additive NetworkPolicy trap") {
		t.Fatalf("expected unverified + Additive NetworkPolicy trap warning, got verified=%v warn=%q", res1.Verified, res1.CNIWarning)
	}

	// Case 2: Enhanced quarantine with DetachFromServices + CNINativeDeny
	res2, err := cl.QuarantinePodWithOptions(context.Background(), "prod", "web-0", QuarantineOptions{
		DetachFromServices: true,
		CNINativeDeny:      true,
	})
	if err != nil {
		t.Fatalf("QuarantinePodWithOptions failed: %v", err)
	}
	if !res2.Verified || res2.CNIType != "calico" || !createdCalicoNP || !strings.HasPrefix(res2.CNINativePolicy, "CalicoNetworkPolicy/") {
		t.Fatalf("expected verified Calico native deny quarantine, got %+v createdCalico=%v", res2, createdCalicoNP)
	}
	if res2.DetachedLabels["app"] != "web" || res2.DetachedLabels["tier"] != "frontend" {
		t.Fatalf("expected backed-up detached labels, got %+v", res2.DetachedLabels)
	}
	if !strings.Contains(res2.OwnerWarning, "ReplicaSet/web-rs") {
		t.Fatalf("expected owner controller warning, got %q", res2.OwnerWarning)
	}

	// Case 3: UnquarantinePod MUST restore original labels AND delete Calico policy!
	if err := cl.UnquarantinePod(context.Background(), "prod", "web-0"); err != nil {
		t.Fatalf("UnquarantinePod failed: %v", err)
	}
	if !deletedCalicoNP {
		t.Fatalf("expected UnquarantinePod to delete Calico native deny policy")
	}
	lastPatch := podPatches[len(podPatches)-1]
	if !strings.Contains(lastPatch, `"app":"web"`) || !strings.Contains(lastPatch, `"tier":"frontend"`) || !strings.Contains(lastPatch, `"k666s.io/quarantine-orig-labels":null`) {
		t.Fatalf("expected UnquarantinePod patch to restore original labels and clear backup annotation, got %s", lastPatch)
	}
}

func TestDetectCNICapabilitiesMatrix(t *testing.T) {
	cases := []struct {
		name        string
		podName     string
		wantCNI     string
		wantEnforce bool
	}{
		{"kindnet", "kindnet-abc", "kindnet", false},
		{"aws-vpc-no-policy", "aws-node-xyz", "aws-vpc-cni", false},
		{"cilium", "cilium-agent-1", "cilium", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/namespaces/kube-system/pods" {
					writeK8sJSON(w, http.StatusOK, corev1.PodList{
						Items: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: tc.podName, Namespace: "kube-system"}}},
					})
					return
				}
				writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
			}, true)
			caps := cl.DetectCNICapabilities(context.Background())
			if caps.PrimaryCNI != tc.wantCNI || caps.EnforcesNetworkPolicy != tc.wantEnforce {
				t.Fatalf("DetectCNICapabilities(%s): got %+v, want cni=%s enforce=%v", tc.name, caps, tc.wantCNI, tc.wantEnforce)
			}
			if !tc.wantEnforce && caps.Warning == "" {
				t.Fatalf("expected non-enforcing CNI %s to emit explicit warning", tc.name)
			}
		})
	}
}
