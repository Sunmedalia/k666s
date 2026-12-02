package ir

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k666s/internal/k8s"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newMockIRClient(t *testing.T, handler http.HandlerFunc, readOnly bool) *k8s.Client {
	t.Helper()
	rc := &rest.Config{
		Host: "http://mock.k8s.local",
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler(rec, r)
			return rec.Result(), nil
		}),
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig: %v", err)
	}
	return k8s.NewClientFromInterfaces("prod-east", cs, nil, nil, rc, readOnly)
}

func writeJSONResp(w http.ResponseWriter, status int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}

func TestChainOfCustodyCollectArchiveVerifyTamperDetectionAndRedaction(t *testing.T) {
	tmp := t.TempDir()

	// Write a sample audit log matching the target Pod
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLine := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"aid-1","stage":"ResponseComplete","verb":"create","requestReceivedTimestamp":"2026-12-01T10:00:00Z","user":{"username":"attacker@corp"},"sourceIPs":["203.0.113.9"],"userAgent":"kubectl/v1.31","objectRef":{"resource":"pods","subresource":"exec","namespace":"prod","name":"api-0"},"responseStatus":{"code":101}}`
	if err := os.WriteFile(auditPath, []byte(auditLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "api-0",
			Namespace:         "prod",
			Labels:            map[string]string{"app": "api"},
			CreationTimestamp: metav1.NewTime(now.Add(-30 * time.Minute)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs"}},
		},
		Spec: corev1.PodSpec{
			NodeName:           "worker-1",
			ServiceAccountName: "api-sa",
			Containers: []corev1.Container{
				{
					Name:  "api",
					Image: "registry.corp/api:v1.0",
					Env: []corev1.EnvVar{
						{
							Name: "DB_PASS",
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{Name: "db-creds"},
									Key:                  "password",
								},
							},
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{Name: "cfg", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "api-cfg"}}}},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending, // Pending skips ExecCapture in mock HTTP unit test while exercising all other collectors
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:        "api",
					Image:       "registry.corp/api:v1.0",
					ImageID:     "docker-pullable://registry.corp/api@sha256:1111111111111111111111111111111111111111111111111111111111111111",
					ContainerID: "containerd://abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
				},
			},
		},
	}

	cl := newMockIRClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/prod/pods/api-0":
			writeJSONResp(w, http.StatusOK, pod)
		case "/apis/apps/v1/namespaces/prod/replicasets/api-rs":
			writeJSONResp(w, http.StatusOK, appsv1.ReplicaSet{
				ObjectMeta: metav1.ObjectMeta{
					Name:            "api-rs",
					Namespace:       "prod",
					OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api-deploy"}},
				},
			})
		case "/apis/apps/v1/namespaces/prod/deployments/api-deploy":
			writeJSONResp(w, http.StatusOK, appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "api-deploy", Namespace: "prod"}})
		case "/api/v1/namespaces/prod/events":
			writeJSONResp(w, http.StatusOK, corev1.EventList{
				Items: []corev1.Event{{
					ObjectMeta:     metav1.ObjectMeta{Name: "ev-1", Namespace: "prod", CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Minute))},
					Type:           corev1.EventTypeWarning,
					Reason:         "BackOff",
					Message:        "Back-off restarting failed container",
					InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "prod", Name: "api-0"},
				}},
			})
		case "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies":
			writeJSONResp(w, http.StatusOK, networkingv1.NetworkPolicyList{
				Items: []networkingv1.NetworkPolicy{{
					ObjectMeta: metav1.ObjectMeta{Name: "allow-api", Namespace: "prod"},
					Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}},
				}},
			})
		case "/api/v1/namespaces/prod/secrets/db-creds":
			writeJSONResp(w, http.StatusOK, corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "db-creds", Namespace: "prod"},
				Data:       map[string][]byte{"password": []byte("SUPER-TOP-SECRET-PASSWORD-DO-NOT-LEAK")},
			})
		case "/api/v1/namespaces/prod/configmaps/api-cfg":
			writeJSONResp(w, http.StatusOK, corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "api-cfg", Namespace: "prod"},
				Data:       map[string]string{"app.conf": "listen=8080"},
			})
		case "/api/v1/nodes/worker-1":
			writeJSONResp(w, http.StatusOK, corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
				Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KernelVersion: "6.1.0-20-amd64"}},
			})
		case "/api/v1/namespaces/prod/pods/api-0/log":
			if r.URL.Query().Get("previous") == "true" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("2026-12-01T10:00:01Z starting api server\n"))
		default:
			writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, true) // read-only client!

	// Read-only client MUST reject IncludeFSDiff
	if _, err := CollectPodEvidenceWithOptions(context.Background(), cl, "prod", "api-0", CollectEvidenceOptions{
		OutDir:        tmp,
		IncludeFSDiff: true,
	}); !errors.Is(err, k8s.ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly for IncludeFSDiff on read-only client, got %v", err)
	}

	// Read-only collection + Archive + Audit Log correlation MUST succeed
	man, err := CollectPodEvidenceWithOptions(context.Background(), cl, "prod", "api-0", CollectEvidenceOptions{
		OutDir:       tmp,
		CaseID:       "INC-2026-999",
		K666sVersion: "v0.2.0-test",
		AuditLogPath: auditPath,
		Archive:      true,
	})
	if err != nil {
		t.Fatalf("CollectPodEvidenceWithOptions failed: %v", err)
	}

	wantArtifacts := []string{
		"controlplane/pod.yaml",
		"controlplane/owner_chain.yaml",
		"controlplane/events.json",
		"controlplane/networkpolicies.yaml",
		"controlplane/config_meta.json",
		"controlplane/node_info.json",
		"logs/api.log",
		"runtime/image_verify.json",
		"timeline/pod_timeline.jsonl",
		"timeline/audit_matched.jsonl",
	}
	for _, rel := range wantArtifacts {
		if _, ok := man.Files[rel]; !ok {
			t.Errorf("missing expected bundle artifact %q; got files=%v", rel, man.Files)
		}
	}

	// Verify Secret values are STRICTLY redacted in config_meta.json!
	cfgBytes, err := os.ReadFile(filepath.Join(man.BundleDir, "controlplane/config_meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgBytes), "SUPER-TOP-SECRET-PASSWORD") {
		t.Fatalf("SECURITY VIOLATION: raw Secret value leaked into config_meta.json!")
	}
	if !strings.Contains(string(cfgBytes), `"password"`) || !strings.Contains(string(cfgBytes), `"redacted": true`) {
		t.Fatalf("expected redacted key metadata in config_meta.json, got %s", string(cfgBytes))
	}

	// 1. Verify directory bundle passes
	vresDir, err := VerifyEvidenceBundle(man.BundleDir)
	if err != nil || !vresDir.Valid || vresDir.CheckedFiles < len(wantArtifacts) {
		t.Fatalf("VerifyEvidenceBundle(dir) failed: res=%+v err=%v", vresDir, err)
	}

	// 2. Verify .tar.gz archive + .tar.gz.sha256 passes
	vresTar, err := VerifyEvidenceBundle(man.ArchivePath)
	if err != nil || !vresTar.Valid || vresTar.ArchiveSHA256OK == nil || !*vresTar.ArchiveSHA256OK {
		t.Fatalf("VerifyEvidenceBundle(tar.gz) failed: res=%+v err=%v", vresTar, err)
	}

	// 3. Flip 1 byte in controlplane/pod.yaml -> VerifyEvidenceBundle MUST detect tampering!
	podFile := filepath.Join(man.BundleDir, "controlplane/pod.yaml")
	orig, _ := os.ReadFile(podFile)
	tampered := append([]byte(nil), orig...)
	tampered[0] ^= 0x01
	if err := os.WriteFile(podFile, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	vresTamper, err := VerifyEvidenceBundle(man.BundleDir)
	if err != nil {
		t.Fatal(err)
	}
	if vresTamper.Valid || len(vresTamper.TamperedFiles) != 1 || vresTamper.TamperedFiles[0] != "controlplane/pod.yaml" {
		t.Fatalf("expected VerifyEvidenceBundle to catch 1-byte tamper in controlplane/pod.yaml, got %+v", vresTamper)
	}
	// Restore file and inject unexpected extra file -> MUST detect ExtraFiles
	_ = os.WriteFile(podFile, orig, 0o600)
	_ = os.WriteFile(filepath.Join(man.BundleDir, "injected.txt"), []byte("evil"), 0o600)
	vresExtra, err := VerifyEvidenceBundle(man.BundleDir)
	if err != nil || vresExtra.Valid || len(vresExtra.ExtraFiles) != 1 || vresExtra.ExtraFiles[0] != "injected.txt" {
		t.Fatalf("expected VerifyEvidenceBundle to catch injected extra file, got %+v err=%v", vresExtra, err)
	}
}

func TestOverlayFSDiffScriptAndParser(t *testing.T) {
	cid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	script := buildOverlayFSDiffScript([]string{"app=" + cid})
	if !strings.Contains(script, "/proc/$target_pid/mountinfo") || !strings.Contains(script, "upperdir=") {
		t.Fatalf("expected OverlayFS mountinfo upperdir script, got:\n%s", script)
	}

	sample := "FSDIFF|app|" + cid + "|/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs|/tmp/.dropper|-rwxr-xr-x|4096|deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"
	diffs := ParseOverlayFSDiffOutput(sample)
	if len(diffs) != 1 || diffs[0].Path != "/tmp/.dropper" || diffs[0].Container != "app" || len(diffs[0].SHA256) != 64 {
		t.Fatalf("unexpected parsed OverlayFS diff: %+v", diffs)
	}
}

func TestStreaming100KAuditLogGzipAndTimelineExporters(t *testing.T) {
	tmp := t.TempDir()
	gzPath := filepath.Join(tmp, "audit-100k.jsonl.gz")

	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	bw := bufio.NewWriterSize(gz, 64*1024)

	// Write 99,990 benign health/get lines + 10 high-risk lines (including EKS/GKE envelopes + 6x 403 storm)
	benign := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"b","stage":"ResponseComplete","verb":"get","requestReceivedTimestamp":"2026-12-01T12:00:00Z","user":{"username":"system:kube-proxy"},"sourceIPs":["10.0.0.2"],"objectRef":{"resource":"endpoints","namespace":"kube-system","name":"kube-dns"},"responseStatus":{"code":200}}` + "\n"
	for i := 0; i < 99990; i++ {
		_, _ = bw.WriteString(benign)
	}
	// 1. Standard pods/exec
	_, _ = bw.WriteString(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"exec-1","stage":"ResponseComplete","verb":"create","requestReceivedTimestamp":"2026-12-01T12:05:00Z","user":{"username":"ops-compromised"},"sourceIPs":["198.51.100.77"],"userAgent":"kubectl/v1.31","objectRef":{"resource":"pods","subresource":"exec","namespace":"prod","name":"web-0"},"responseStatus":{"code":101}}` + "\n")
	// 2. EKS / CloudWatch wrapped message containing JSON audit event (clusterrolebindings create)
	eksInner := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"eks-1","stage":"ResponseComplete","verb":"create","requestReceivedTimestamp":"2026-12-01T12:06:00Z","user":{"username":"eks-hacker"},"sourceIPs":["203.0.113.5"],"objectRef":{"resource":"clusterrolebindings","name":"pwn-admin"},"responseStatus":{"code":201}}`
	eksWrapped, _ := json.Marshal(map[string]string{"message": eksInner})
	_, _ = bw.Write(eksWrapped)
	_, _ = bw.WriteString("\n")
	// 3. GKE / Cloud Logging jsonPayload wrapper (anonymous access)
	_, _ = bw.WriteString(`{"jsonPayload":{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"gke-1","stage":"ResponseComplete","verb":"list","requestReceivedTimestamp":"2026-12-01T12:07:00Z","user":{"username":"system:anonymous"},"sourceIPs":["45.33.32.156"],"objectRef":{"resource":"secrets","namespace":"prod"},"responseStatus":{"code":200}}}` + "\n")
	// 4. 7x HTTP 403 Forbidden storm from same SA
	for i := 0; i < 7; i++ {
		line := fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"f403-%d","stage":"ResponseComplete","verb":"list","requestReceivedTimestamp":"2026-12-01T12:08:0%dZ","user":{"username":"system:serviceaccount:prod:scanner"},"sourceIPs":["10.244.2.9"],"objectRef":{"resource":"secrets","namespace":"kube-system"},"responseStatus":{"code":403}}`+"\n", i, i)
		_, _ = bw.WriteString(line)
	}
	_ = bw.Flush()
	_ = gz.Close()
	_ = f.Close()

	events, _, stats, err := ImportAuditLogs(gzPath, AuditImportOptions{
		Cluster:      "prod-cluster",
		HighRiskOnly: true,
	})
	if err != nil {
		t.Fatalf("ImportAuditLogs(100k gz) failed: %v", err)
	}
	if stats.LinesRead != 100000 || stats.Forbidden403 != 7 {
		t.Fatalf("unexpected 100k streaming stats: %+v", stats)
	}
	foundExec, foundEKS, foundGKE, foundStorm := false, false, false, false
	for _, ev := range events {
		switch {
		case ev.AuditID == "exec-1" && ev.Actor == "ops-compromised":
			foundExec = true
		case ev.AuditID == "eks-1" && ev.Actor == "eks-hacker":
			foundEKS = true
		case ev.AuditID == "gke-1" && ev.Severity == SeverityCritical:
			foundGKE = true
		case ev.Action == "RBAC-403-Storm" && strings.Contains(ev.Actor, "scanner"):
			foundStorm = true
		}
	}
	if !foundExec || !foundEKS || !foundGKE || !foundStorm {
		t.Fatalf("missing expected audit detections: exec=%v eks=%v gke=%v storm=%v (events=%+v)", foundExec, foundEKS, foundGKE, foundStorm, events)
	}

	// Verify managedFields mutation extraction + MergeAndCorrelateTimeline
	now := time.Now().UTC()
	modTS := metav1.NewTime(now.Add(-2 * time.Minute))
	snap := &k8s.IRSnapshot{
		ClusterName: "prod-cluster",
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "web-0",
					Namespace:         "prod",
					CreationTimestamp: metav1.NewTime(now.Add(-1 * time.Hour)),
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "kubectl-patch", Time: &modTS},
					},
				},
			}},
		},
	}
	snapTL := BuildTimelineWithOptions(snap, TimelineOptions{Window: 2 * time.Hour})
	hasMod := false
	for _, ev := range snapTL {
		if ev.Action == "Modified" && ev.Actor == "kubectl-patch" {
			hasMod = true
		}
	}
	if !hasMod {
		t.Fatalf("expected managedFields Modified event from kubectl-patch, got %+v", snapTL)
	}

	merged := MergeAndCorrelateTimeline(snapTL, events, []IRFinding{
		{RuleID: "K6S-RT-001", Cluster: "prod-cluster", Severity: SeverityCritical, Category: "Runtime", MITRE: "T1620", Kind: k8s.KindPods, Namespace: "prod", Name: "web-0", Title: "memfd execution", Evidence: "pid=99", Timestamp: now},
	}, nil)

	// Verify Timesketch JSONL mandatory fields on EVERY line
	tsBytes, _, err := ExportTimeline(merged, "timesketch", filepath.Join(tmp, "timesketch.jsonl"))
	if err != nil {
		t.Fatalf("ExportTimeline timesketch failed: %v", err)
	}
	tsLines := strings.Split(strings.TrimSpace(string(tsBytes)), "\n")
	if len(tsLines) != len(merged) {
		t.Fatalf("timesketch line count mismatch: got %d want %d", len(tsLines), len(merged))
	}
	for i, line := range tsLines {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("timesketch line %d invalid JSON: %v", i, err)
		}
		for _, req := range []string{"message", "datetime", "timestamp_desc"} {
			if s, ok := row[req].(string); !ok || s == "" {
				t.Fatalf("timesketch line %d missing required field %q: %s", i, req, line)
			}
		}
		if _, perr := time.Parse(time.RFC3339Nano, row["datetime"].(string)); perr != nil {
			t.Fatalf("timesketch line %d invalid RFC3339Nano datetime: %v", i, perr)
		}
	}

	// Verify ECS JSONL schema
	ecsBytes, _, err := ExportTimeline(merged, "ecs", filepath.Join(tmp, "ecs.jsonl"))
	if err != nil {
		t.Fatalf("ExportTimeline ecs failed: %v", err)
	}
	firstECS := strings.Split(strings.TrimSpace(string(ecsBytes)), "\n")[0]
	var ecsObj map[string]any
	if err := json.Unmarshal([]byte(firstECS), &ecsObj); err != nil {
		t.Fatalf("invalid ECS JSON: %v", err)
	}
	if _, ok := ecsObj["@timestamp"]; !ok || ecsObj["event"] == nil || ecsObj["orchestrator"] == nil {
		t.Fatalf("ECS record missing mandatory fields: %s", firstECS)
	}

	// Verify CSV export
	csvBytes, _, err := ExportTimeline(merged, "csv", filepath.Join(tmp, "timeline.csv"))
	if err != nil {
		t.Fatalf("ExportTimeline csv failed: %v", err)
	}
	recs, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil || len(recs) != len(merged)+1 {
		t.Fatalf("unexpected CSV rows: got %d err=%v", len(recs), err)
	}
}
