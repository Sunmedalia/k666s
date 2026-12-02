package k8s

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authzv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/klog/v2"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func writeK8sJSON(w http.ResponseWriter, status int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}

func newMockK8sClient(t *testing.T, handler http.HandlerFunc, readOnly bool) *Client {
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
	return NewClientFromInterfaces("test-ctx", cs, nil, nil, rc, readOnly)
}

func k8sStatusError(code int32, reason metav1.StatusReason, msg string) metav1.Status {
	return metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   metav1.StatusFailure,
		Message:  msg,
		Reason:   reason,
		Code:     code,
	}
}

func TestFetchSnapshotPartialForbiddenDegradesGracefully(t *testing.T) {
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			writeK8sJSON(w, http.StatusForbidden, k8sStatusError(403, metav1.StatusReasonForbidden, "nodes forbidden"))
		case "/api/v1/namespaces/app/pods":
			writeK8sJSON(w, http.StatusOK, corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "app"},
						Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:1.25"}}},
						Status: corev1.PodStatus{
							Phase: corev1.PodRunning,
							ContainerStatuses: []corev1.ContainerStatus{
								{Name: "web", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
							},
						},
					},
				},
			})
		case "/apis/apps/v1/namespaces/app/deployments":
			writeK8sJSON(w, http.StatusOK, appsv1.DeploymentList{
				Items: []appsv1.Deployment{
					{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app"}, Status: appsv1.DeploymentStatus{ReadyReplicas: 1, Replicas: 1}},
				},
			})
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{}})
		}
	}, false)

	snap, err := cl.FetchSnapshot(context.Background(), "app")
	if err != nil {
		t.Fatalf("FetchSnapshot should degrade on partial 403, got error: %v", err)
	}
	if len(snap.Pods) != 1 || snap.Pods[0].Name != "web-0" {
		t.Fatalf("expected 1 pod in degraded snapshot, got %d", len(snap.Pods))
	}
	if len(snap.Warnings) == 0 || !strings.Contains(strings.Join(snap.Warnings, ";"), "nodes: skipped") {
		t.Fatalf("expected nodes RBAC warning in snapshot, got: %v", snap.Warnings)
	}

	// Verify BuildListFromSnapshot derives matching lists without extra API calls
	podList, ok := BuildListFromSnapshot(snap, KindPods, "app")
	if !ok || len(podList.Items) != 1 || podList.Items[0].Name != "web-0" {
		t.Fatalf("BuildListFromSnapshot(KindPods) failed: ok=%v list=%+v", ok, podList)
	}
	if _, ok := BuildListFromSnapshot(snap, KindPods, "other-ns"); ok {
		t.Fatalf("BuildListFromSnapshot should return false when namespace differs")
	}
	if _, ok := BuildListFromSnapshot(snap, KindConfigMaps, "app"); ok {
		t.Fatalf("BuildListFromSnapshot should return false for kinds not in snapshot")
	}
}

func TestFetchIRSnapshotSurfacesForbiddenWarningsAndSkipsSecrets(t *testing.T) {
	var mu sync.Mutex
	requestedSecrets := false
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/secrets") {
			mu.Lock()
			requestedSecrets = true
			mu.Unlock()
		}
		switch r.URL.Path {
		case "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations":
			writeK8sJSON(w, http.StatusForbidden, k8sStatusError(403, metav1.StatusReasonForbidden, "webhooks forbidden"))
		case "/apis/batch/v1/cronjobs":
			writeK8sJSON(w, http.StatusOK, batchv1.CronJobList{
				Items: []batchv1.CronJob{{ObjectMeta: metav1.ObjectMeta{Name: "cj1", Namespace: "default"}}},
			})
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{}})
		}
	}, true)

	irSnap, err := cl.FetchIRSnapshot(context.Background(), "all")
	if err != nil {
		t.Fatalf("FetchIRSnapshot failed: %v", err)
	}
	if requestedSecrets {
		t.Fatalf("FetchIRSnapshot must NOT fetch cluster Secrets unnecessarily")
	}
	if len(irSnap.CronJobs) != 1 {
		t.Fatalf("expected 1 cronjob, got %d", len(irSnap.CronJobs))
	}
	if !strings.Contains(strings.Join(irSnap.Warnings, ";"), "mutatingwebhookconfigurations") {
		t.Fatalf("expected mutatingwebhookconfigurations warning, got %v", irSnap.Warnings)
	}
}

func TestQuarantinePodCollisionSafetyHostNetWarningAndRollback(t *testing.T) {
	longPod1 := "super-long-microservice-deployment-name-7f8d9c4b5-aaaaa"
	longPod2 := "super-long-microservice-deployment-name-7f8d9c4b5-bbbbb"
	if quarantinePolicyName(longPod1) == quarantinePolicyName(longPod2) {
		t.Fatalf("long pod names collided on quarantinePolicyName: %s", quarantinePolicyName(longPod1))
	}
	if len(quarantinePolicyName(longPod1)) > 63 {
		t.Fatalf("quarantinePolicyName exceeds 63 chars: %d", len(quarantinePolicyName(longPod1)))
	}
	if uniqueLabelValue(longPod1+"-extra-long-tail-1234567890") == uniqueLabelValue(longPod2+"-extra-long-tail-1234567890") {
		t.Fatalf("long pod names collided on uniqueLabelValue")
	}

	// Happy path: hostNetwork pod + Flannel in kube-system
	var mu sync.Mutex
	createdNP := false
	deletedNP := false
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/default/pods/hostnet-pod":
			writeK8sJSON(w, http.StatusOK, corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "hostnet-pod", Namespace: "default"},
				Spec:       corev1.PodSpec{HostNetwork: true},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/default/pods/hostnet-pod":
			writeK8sJSON(w, http.StatusOK, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "hostnet-pod", Namespace: "default"}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/"):
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		case r.Method == http.MethodPost && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies":
			mu.Lock()
			createdNP = true
			mu.Unlock()
			var np networkingv1.NetworkPolicy
			_ = json.NewDecoder(r.Body).Decode(&np)
			writeK8sJSON(w, http.StatusCreated, np)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/"):
			mu.Lock()
			deletedNP = true
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, metav1.Status{Status: metav1.StatusSuccess})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/kube-system/pods":
			writeK8sJSON(w, http.StatusOK, corev1.PodList{
				Items: []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "kube-flannel-ds-abc", Namespace: "kube-system"}}},
			})
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{}})
		}
	}, false)

	res, err := cl.QuarantinePod(context.Background(), "default", "hostnet-pod")
	if err != nil {
		t.Fatalf("QuarantinePod failed: %v", err)
	}
	if !createdNP {
		t.Fatalf("expected quarantine NetworkPolicy to be created")
	}
	if !strings.Contains(res.CNIWarning, "hostNetwork=true") || !strings.Contains(res.CNIWarning, "Flannel") {
		t.Fatalf("expected hostNetwork + Flannel warnings, got %q", res.CNIWarning)
	}

	if err := cl.UnquarantinePod(context.Background(), "default", "hostnet-pod"); err != nil {
		t.Fatalf("UnquarantinePod failed: %v", err)
	}
	if !deletedNP {
		t.Fatalf("expected quarantine NetworkPolicy to be deleted on UnquarantinePod")
	}

	// Failure path: NetworkPolicy creation fails -> must roll back pod quarantine label
	var patchBodies []string
	clFail := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/default/pods/target-pod":
			writeK8sJSON(w, http.StatusOK, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target-pod", Namespace: "default"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/default/pods/target-pod":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			patchBodies = append(patchBodies, string(b))
			mu.Unlock()
			writeK8sJSON(w, http.StatusOK, corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target-pod", Namespace: "default"}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/"):
			writeK8sJSON(w, http.StatusNotFound, k8sStatusError(404, metav1.StatusReasonNotFound, "not found"))
		case r.Method == http.MethodPost && r.URL.Path == "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies":
			writeK8sJSON(w, http.StatusInternalServerError, k8sStatusError(500, metav1.StatusReasonInternalError, "webhook rejected"))
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	if _, err := clFail.QuarantinePod(context.Background(), "default", "target-pod"); err == nil {
		t.Fatalf("expected error when NetworkPolicy creation fails")
	}
	if len(patchBodies) < 2 || !strings.Contains(patchBodies[1], `"k666s.io/quarantined":null`) {
		t.Fatalf("expected rollback merge patch clearing quarantine labels, got patches=%v", patchBodies)
	}
}

func TestProbePodNameRFC1123AndUniqueness(t *testing.T) {
	eksNode := "ip-10-0-123-45.ap-southeast-1.compute.internal_UPPER"
	n1 := probePodName(eksNode, 10001)
	n2 := probePodName(eksNode, 10002)
	if n1 == n2 {
		t.Fatalf("expected unique probe pod names for different nonces, both got %s", n1)
	}
	for _, name := range []string{n1, n2} {
		if len(name) > 63 {
			t.Fatalf("probe pod name exceeds 63 chars: %s (%d)", name, len(name))
		}
		if name != strings.ToLower(name) || strings.ContainsAny(name, "_.") {
			t.Fatalf("probe pod name not RFC-1123 lowercase label compliant: %s", name)
		}
	}
}

func TestExportSAKubeconfigPreservesTLSVerification(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origDir) }()

	// Case 1: Public CA (no CAData, Insecure=false) -> MUST NOT set insecure-skip-tls-verify
	clPublicCA := NewClientFromInterfaces("eks-prod", nil, nil, nil, &rest.Config{
		Host: "https://eks.example.com",
	}, false)
	fname, err := clPublicCA.ExportSAKubeconfig(&SATokenResult{Namespace: "default", Name: "ci-bot", Token: "jwt-token-123"})
	if err != nil {
		t.Fatalf("ExportSAKubeconfig failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(tmp, fname))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(raw)
	if err != nil {
		t.Fatalf("exported kubeconfig invalid YAML: %v", err)
	}
	if cfg.Clusters["eks-prod"].InsecureSkipTLSVerify {
		t.Fatalf("ExportSAKubeconfig must NOT downgrade TLS to InsecureSkipTLSVerify when restConfig.Insecure is false")
	}

	// Case 2: Explicit Insecure=true -> preserves InsecureSkipTLSVerify
	clInsecure := NewClientFromInterfaces("dev-insecure", nil, nil, nil, &rest.Config{
		Host:            "https://127.0.0.1:6443",
		TLSClientConfig: rest.TLSClientConfig{Insecure: true},
	}, false)
	fname2, err := clInsecure.ExportSAKubeconfig(&SATokenResult{Namespace: "dev", Name: "tester", Token: "jwt-456"})
	if err != nil {
		t.Fatalf("ExportSAKubeconfig (insecure) failed: %v", err)
	}
	raw2, err := os.ReadFile(filepath.Join(tmp, fname2))
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := clientcmd.Load(raw2)
	if err != nil {
		t.Fatalf("exported kubeconfig invalid YAML: %v", err)
	}
	if !cfg2.Clusters["dev-insecure"].InsecureSkipTLSVerify {
		t.Fatalf("expected InsecureSkipTLSVerify=true when restConfig.Insecure is true")
	}
}

func TestReadOnlyBlocksMutatingOperations(t *testing.T) {
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected HTTP call in read-only mode: %s %s", r.Method, r.URL.Path)
	}, true)
	ctx := context.Background()

	if err := cl.Delete(ctx, KindPods, "default", "p1", false); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on Delete, got %v", err)
	}
	if _, err := cl.QuarantinePod(ctx, "default", "p1"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on QuarantinePod, got %v", err)
	}
	if err := cl.SuspendCronJob(ctx, "default", "cj1", true); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on SuspendCronJob, got %v", err)
	}
	if err := cl.CreateServiceAccount(ctx, "default", "sa1"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on CreateServiceAccount, got %v", err)
	}
	if _, err := cl.BindServiceAccount(ctx, "default", "sa1", "ClusterRole", "view", "default"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on BindServiceAccount, got %v", err)
	}
	if _, err := cl.RunNodeProbePod(ctx, "node1", "kube-system", "busybox:1.36", []string{"/bin/sh", "-c", "id"}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on RunNodeProbePod, got %v", err)
	}
	crdGVR := schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	if err := cl.DeleteDynamic(ctx, crdGVR, true, "prod", "web-tls", false); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on DeleteDynamic, got %v", err)
	}
	if err := cl.ApplyYAMLDynamic(ctx, crdGVR, true, "prod", "web-tls", "apiVersion: cert-manager.io/v1\nkind: Certificate\n"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly on ApplyYAMLDynamic, got %v", err)
	}
}

func TestReadBoundedLinePreventsUnboundedAllocation(t *testing.T) {
	huge := strings.Repeat("A", 128*1024) + "\nnext-line\n"
	r := bufio.NewReaderSize(strings.NewReader(huge), 4096)

	l1, err := readBoundedLine(r, 1024)
	if err != nil {
		t.Fatalf("unexpected error reading huge line: %v", err)
	}
	if !strings.HasSuffix(l1, "... [truncated]") || len(l1) > 1060 {
		t.Fatalf("expected truncated line near 1024 bytes, got len=%d", len(l1))
	}

	l2, err := readBoundedLine(r, 1024)
	if err != nil {
		t.Fatalf("unexpected error reading second line: %v", err)
	}
	if l2 != "next-line" {
		t.Fatalf("expected 'next-line' after truncated line, got %q", l2)
	}
}

func TestMetricsUnavailableCooldown(t *testing.T) {
	cl := NewClientFromInterfaces("ctx", nil, nil, nil, nil, false)
	if cl.ShouldSkipMetrics() {
		t.Fatalf("expected metrics not skipped initially")
	}
	cl.MarkMetricsUnavailable(5 * time.Second)
	if !cl.ShouldSkipMetrics() {
		t.Fatalf("expected metrics skipped during cooldown")
	}
	cl.MarkMetricsAvailable()
	if cl.ShouldSkipMetrics() {
		t.Fatalf("expected metrics available after reset")
	}
}

func TestListResourcesAndRBACHelpers(t *testing.T) {
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/app/serviceaccounts":
			writeK8sJSON(w, http.StatusOK, corev1.ServiceAccountList{
				Items: []corev1.ServiceAccount{{ObjectMeta: metav1.ObjectMeta{Name: "ops", Namespace: "app"}}},
			})
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			writeK8sJSON(w, http.StatusOK, rbacv1.ClusterRoleBindingList{
				Items: []rbacv1.ClusterRoleBinding{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "ops-admin"},
						RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
						Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "ops"}},
					},
				},
			})
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	list, err := cl.ListResource(context.Background(), KindServiceAccounts, "app")
	if err != nil {
		t.Fatalf("ListResource(ServiceAccounts) failed: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].Status != "cluster-admin (!)" || list.Items[0].Health != HealthWarn {
		t.Fatalf("unexpected SA row: %+v", list.Items)
	}
}

func TestCheckPermissionSplitsSubresourceAndInfersAPIGroup(t *testing.T) {
	var gotSAR authzv1.SubjectAccessReview
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews" {
			_ = json.NewDecoder(r.Body).Decode(&gotSAR)
			gotSAR.Status.Allowed = true
			gotSAR.Status.Reason = "RBAC: allowed by RoleBinding"
			writeK8sJSON(w, http.StatusCreated, gotSAR)
			return
		}
		writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
	}, true)

	res, err := cl.CheckPermissionWithName(context.Background(), "prod", "ci-bot", "prod", "create", "pods/exec", "", "web-0")
	if err != nil {
		t.Fatalf("CheckPermissionWithName failed: %v", err)
	}
	if !res.Allowed || res.Resource != "pods/exec" || res.Subresource != "exec" || res.ResourceName != "web-0" {
		t.Fatalf("unexpected PermissionCheckResult: %+v", res)
	}
	ra := gotSAR.Spec.ResourceAttributes
	if ra == nil || ra.Resource != "pods" || ra.Subresource != "exec" || ra.Name != "web-0" || ra.Group != "" {
		t.Fatalf("SAR ResourceAttributes did not split subresource properly: %+v", ra)
	}

	// Verify extended API group inference
	if g := inferAPIGroup("certificatesigningrequests/approval"); g != "certificates.k8s.io" {
		t.Fatalf("expected certificates.k8s.io for CSR approval, got %q", g)
	}
	if g := inferAPIGroup("mutatingwebhookconfigurations"); g != "admissionregistration.k8s.io" {
		t.Fatalf("expected admissionregistration.k8s.io for webhooks, got %q", g)
	}
}

func TestServiceAccountDetailNoNPlusOneImplicitGroupsAndAggregatedOrigin(t *testing.T) {
	var mu sync.Mutex
	roleGetCount := 0
	crGetCount := 0

	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/prod/serviceaccounts/app-sa":
			writeK8sJSON(w, http.StatusOK, corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "app-sa",
					Namespace:   "prod",
					Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/app-role"},
				},
			})
		case "/apis/rbac.authorization.k8s.io/v1/roles":
			writeK8sJSON(w, http.StatusOK, rbacv1.RoleList{
				Items: []rbacv1.Role{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "secret-reader", Namespace: "prod"},
						Rules: []rbacv1.PolicyRule{
							{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
						},
					},
				},
			})
		case "/apis/rbac.authorization.k8s.io/v1/clusterroles":
			writeK8sJSON(w, http.StatusOK, rbacv1.ClusterRoleList{
				Items: []rbacv1.ClusterRole{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "edit"},
						AggregationRule: &rbacv1.AggregationRule{
							ClusterRoleSelectors: []metav1.LabelSelector{
								{MatchLabels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-edit": "true"}},
							},
						},
					},
					{
						ObjectMeta: metav1.ObjectMeta{
							Name:   "thirdparty-exec-ext",
							Labels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-edit": "true"},
						},
						Rules: []rbacv1.PolicyRule{
							{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
						},
					},
				},
			})
		case "/apis/rbac.authorization.k8s.io/v1/rolebindings":
			writeK8sJSON(w, http.StatusOK, rbacv1.RoleBindingList{
				Items: []rbacv1.RoleBinding{
					{
						ObjectMeta: metav1.ObjectMeta{Name: "direct-secrets", Namespace: "prod"},
						RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "secret-reader"},
						Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "app-sa"}},
					},
					{
						ObjectMeta: metav1.ObjectMeta{Name: "implicit-ns-edit", Namespace: "prod"},
						RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"},
						Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "system:serviceaccounts:prod"}},
					},
				},
			})
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			writeK8sJSON(w, http.StatusOK, rbacv1.ClusterRoleBindingList{})
		default:
			if strings.HasPrefix(r.URL.Path, "/apis/rbac.authorization.k8s.io/v1/namespaces/prod/roles/") {
				mu.Lock()
				roleGetCount++
				mu.Unlock()
			}
			if strings.HasPrefix(r.URL.Path, "/apis/rbac.authorization.k8s.io/v1/clusterroles/") {
				mu.Lock()
				crGetCount++
				mu.Unlock()
			}
			writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, true)

	det, err := cl.GetDetail(context.Background(), KindServiceAccounts, "prod", "app-sa")
	if err != nil {
		t.Fatalf("GetDetail SA failed: %v", err)
	}
	if roleGetCount != 0 || crGetCount != 0 {
		t.Fatalf("expected 0 per-binding Role/ClusterRole Get calls (no N+1), got roleGets=%d crGets=%d", roleGetCount, crGetCount)
	}
	if len(det.Rules) != 2 {
		t.Fatalf("expected 2 effective rules (direct secret read + implicit aggregated pods/exec), got %d: %+v", len(det.Rules), det.Rules)
	}
	foundSecret, foundImplicitAgg := false, false
	for _, r := range det.Rules {
		if r.Resources == "secrets" && r.HighRisk {
			foundSecret = true
		}
		if r.Resources == "pods/exec" && strings.Contains(r.Source, "Group:system:serviceaccounts:prod") && strings.Contains(r.Source, "Aggregated<-thirdparty-exec-ext") {
			foundImplicitAgg = true
		}
	}
	if !foundSecret {
		t.Fatalf("expected get secrets rule flagged HighRisk, got %+v", det.Rules)
	}
	if !foundImplicitAgg {
		t.Fatalf("expected implicit group + aggregated child source annotation, got %+v", det.Rules)
	}

	// Verify IsHighRiskRule bug fix: get secrets = true, wildcard verb on benign events = false
	if !IsHighRiskRule(rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}) {
		t.Fatalf("IsHighRiskRule must flag get secrets")
	}
	if IsHighRiskRule(rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"events"}, Verbs: []string{"*"}}) {
		t.Fatalf("IsHighRiskRule must NOT blindly flag wildcard verbs on benign resource 'events'")
	}
}

func TestFetchLegacySATokenSecretMetadataAndRemediationGuard(t *testing.T) {
	var gotAccept, gotFieldSelector string
	var gotDryRun string
	cl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/secrets":
			gotAccept = r.Header.Get("Accept")
			gotFieldSelector = r.URL.Query().Get("fieldSelector")
			writeK8sJSON(w, http.StatusOK, metav1.PartialObjectMetadataList{
				TypeMeta: metav1.TypeMeta{APIVersion: "meta.k8s.io/v1", Kind: "PartialObjectMetadataList"},
				Items: []metav1.PartialObjectMetadata{
					{
						ObjectMeta: metav1.ObjectMeta{
							Namespace:   "prod",
							Name:        "legacy-sa-token-abc",
							Annotations: map[string]string{"kubernetes.io/service-account.name": "legacy-sa"},
						},
					},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/namespaces/prod/serviceaccounts/legacy-sa":
			gotDryRun = r.URL.Query().Get("dryRun")
			writeK8sJSON(w, http.StatusOK, corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "legacy-sa"}})
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	meta, warns := cl.FetchLegacySATokenSecretMetadata(context.Background(), "all")
	if len(warns) != 0 || len(meta) != 1 || meta[0].ServiceAccountName != "legacy-sa" {
		t.Fatalf("unexpected SecretMeta: meta=%+v warns=%v", meta, warns)
	}
	if !strings.Contains(gotAccept, "PartialObjectMetadataList") || gotFieldSelector != "type=kubernetes.io/service-account-token" {
		t.Fatalf("expected PartialObjectMetadataList + type fieldSelector, got Accept=%q fieldSelector=%q", gotAccept, gotFieldSelector)
	}

	// Verify Server-Side Dry-Run query param is passed to API server
	msg, err := cl.ApplyRBACRemediation(context.Background(), KindServiceAccounts, "prod", "legacy-sa", "application/merge-patch+json", []byte(`{"automountServiceAccountToken":false}`), false, true)
	if err != nil || !strings.Contains(msg, "Dry-Run OK") || gotDryRun != metav1.DryRunAll {
		t.Fatalf("expected Dry-Run OK with dryRun=All, got msg=%q err=%v dryRun=%q", msg, err, gotDryRun)
	}

	// Verify --readonly strictly blocks ApplyRBACRemediation
	roCl := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected HTTP call in read-only mode: %s %s", r.Method, r.URL.Path)
	}, true)
	if _, err := roCl.ApplyRBACRemediation(context.Background(), KindServiceAccounts, "prod", "legacy-sa", "application/merge-patch+json", []byte(`{}`), false, false); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly in read-only mode, got %v", err)
	}
}

func TestSilenceKlogCapturesInMemoryRingBuffer(t *testing.T) {
	SilenceKlog()
	klog.Errorf("reflector-403-test-marker")
	klog.Flush()
	lines := RecentKlogLines(20)
	if !strings.Contains(strings.Join(lines, "\n"), "reflector-403-test-marker") {
		t.Fatalf("expected silenced klog ring buffer to capture marker, got %v", lines)
	}
}
