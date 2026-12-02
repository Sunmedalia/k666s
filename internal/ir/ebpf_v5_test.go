package ir

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func TestEBPFKernelPreflightAndLeastPrivilegePodSpec(t *testing.T) {
	for _, old := range []string{"4.19.0-25-amd64", "5.4.0-170-generic", "3.10.0-1160.el7.x86_64"} {
		ok, reason := CheckEBPFKernelSupport(old)
		if ok || !strings.Contains(reason, "5.8") {
			t.Fatalf("expected kernel %s to fail >=5.8 check, got ok=%v reason=%q", old, ok, reason)
		}
	}
	for _, newer := range []string{"5.8.0", "5.15.0-105-generic", "6.6.14-talos"} {
		if ok, reason := CheckEBPFKernelSupport(newer); !ok {
			t.Fatalf("expected kernel %s to pass >=5.8 check, got reason=%q", newer, reason)
		}
	}

	// Verify least-privilege eBPF probe Pod manifest (NO blind privileged:true, NO SA token!)
	pod := k8s.BuildNodeProbePodSpec("k666s-ir-probe-w1-00001", k8s.NodeProbePodOptions{
		NodeName:       "worker-1",
		ProbeNamespace: "kube-system",
		ProbeImage:     "harbor.corp/k666s-ebpf-probe:v1",
		Mode:           "ebpf",
		Args:           []string{"--duration", "20s"},
	})
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Fatalf("eBPF probe pod MUST disable AutomountServiceAccountToken")
	}
	sc := pod.Spec.Containers[0].SecurityContext
	if sc == nil || sc.Privileged == nil || *sc.Privileged {
		t.Fatalf("eBPF probe pod MUST NOT run with privileged=true")
	}
	if sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Fatalf("eBPF probe pod MUST set ReadOnlyRootFilesystem=true")
	}
	if sc.Capabilities == nil || len(sc.Capabilities.Add) != 4 {
		t.Fatalf("expected 4 minimal eBPF capabilities (BPF/PERFMON/SYS_RESOURCE/DAC_READ_SEARCH), got %+v", sc.Capabilities)
	}
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Fatalf("eBPF probe pod MUST set AllowPrivilegeEscalation=false")
	}
	hasTracing, hasROBPF := false, false
	for _, vm := range pod.Spec.Containers[0].VolumeMounts {
		if vm.MountPath == "/sys/kernel/tracing" && vm.ReadOnly {
			hasTracing = true
		}
		if vm.MountPath == "/sys/fs/bpf" && vm.ReadOnly {
			hasROBPF = true
		}
	}
	if !hasTracing || !hasROBPF {
		t.Fatalf("expected RO /sys/kernel/tracing and RO /sys/fs/bpf mounts, got %+v", pod.Spec.Containers[0].VolumeMounts)
	}
}

func TestEBPFDegradationOnOldKernelAndMissingBTF(t *testing.T) {
	// 1. Old kernel 4.19 -> automatic fallback to Tier 2A static probe vs --strict-ebpf failure
	var (
		mu             sync.Mutex
		createdModes   []string
		createdPodName string
	)
	clOld := newMockIRClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			writeJSONResp(w, http.StatusOK, corev1.NodeList{
				Items: []corev1.Node{{
					ObjectMeta: metav1.ObjectMeta{Name: "legacy-node"},
					Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KernelVersion: "4.19.0-25-amd64"}},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/kube-system/pods":
			var p corev1.Pod
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			createdModes = append(createdModes, p.Labels["k666s.io/ir-probe-mode"])
			createdPodName = p.Name
			mu.Unlock()
			writeJSONResp(w, http.StatusCreated, p)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/kube-system/pods/") && !strings.HasSuffix(r.URL.Path, "/log"):
			mu.Lock()
			pn := createdPodName
			mu.Unlock()
			writeJSONResp(w, http.StatusOK, corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: pn, Namespace: "kube-system"},
				Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(markerProcs + "\n1|0|0|/sbin/init|/sbin/init\n"))
		case r.Method == http.MethodDelete:
			writeJSONResp(w, http.StatusOK, metav1.Status{Status: metav1.StatusSuccess})
		default:
			writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	mcOld := k8s.NewMultiClientFromSingle(clOld, nil)
	// Default (AllowPrivilegedFallback=false) MUST refuse silent escalation to privileged:true static probe
	resNoEsc := HuntNodesDeep(context.Background(), mcOld, NodeHuntOptions{
		Mode:         "ebpf",
		Duration:     5 * time.Second,
		StrictEBPF:   false,
		PollInterval: 5 * time.Millisecond,
	})
	if len(resNoEsc) != 1 || resNoEsc[0].Status != "Error" || !strings.Contains(resNoEsc[0].Error, "allow-privileged-fallback") || len(createdModes) != 0 {
		t.Fatalf("expected default ebpf mode to refuse silent escalation to privileged static probe, got res=%+v modes=%v", resNoEsc, createdModes)
	}

	// Explicit opt-in graceful degradation (AllowPrivilegedFallback=true)
	resFallback := HuntNodesDeep(context.Background(), mcOld, NodeHuntOptions{
		Mode:                    "ebpf",
		Duration:                5 * time.Second,
		StrictEBPF:              false,
		AllowPrivilegedFallback: true,
		PollInterval:            5 * time.Millisecond,
	})
	if len(resFallback) != 1 || resFallback[0].CollectionMode != "node-static (fallback)" || !strings.Contains(resFallback[0].DegradationReason, "4.19") {
		t.Fatalf("expected graceful degradation to static probe on 4.19 kernel, got %+v", resFallback)
	}
	if len(createdModes) != 1 || createdModes[0] != "static" {
		t.Fatalf("expected only static fallback probe created for 4.19 kernel, got modes=%v", createdModes)
	}

	// --strict-ebpf MUST fail explicitly without creating any probe pod
	createdModes = nil
	resStrict := HuntNodesDeep(context.Background(), mcOld, NodeHuntOptions{
		Mode:         "ebpf",
		Duration:     5 * time.Second,
		StrictEBPF:   true,
		PollInterval: 5 * time.Millisecond,
	})
	if len(resStrict) != 1 || resStrict[0].Status != "Error" || !strings.Contains(resStrict[0].Error, "strict eBPF mode failed") || len(createdModes) != 0 {
		t.Fatalf("expected strict-ebpf error with zero probes created, got res=%+v modes=%v", resStrict, createdModes)
	}

	// 2. Kernel 5.15 with missing BTF -> probe emits status btfAvailable=false -> auto fallback to static
	var (
		btfMu       sync.Mutex
		btfModes    []string
		lastPodMode string
		lastPodName string
	)
	clNoBTF := newMockIRClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			writeJSONResp(w, http.StatusOK, corev1.NodeList{
				Items: []corev1.Node{{
					ObjectMeta: metav1.ObjectMeta{Name: "nobtf-node"},
					Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KernelVersion: "5.15.0-nobtf"}},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/kube-system/pods":
			var p corev1.Pod
			_ = json.NewDecoder(r.Body).Decode(&p)
			btfMu.Lock()
			lastPodMode = p.Labels["k666s.io/ir-probe-mode"]
			lastPodName = p.Name
			btfModes = append(btfModes, lastPodMode)
			btfMu.Unlock()
			writeJSONResp(w, http.StatusCreated, p)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/kube-system/pods/") && !strings.HasSuffix(r.URL.Path, "/log"):
			btfMu.Lock()
			pn := lastPodName
			btfMu.Unlock()
			writeJSONResp(w, http.StatusOK, corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: pn, Namespace: "kube-system"},
				Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log"):
			btfMu.Lock()
			m := lastPodMode
			btfMu.Unlock()
			w.WriteHeader(http.StatusOK)
			if m == "ebpf" {
				_, _ = w.Write([]byte(`{"type":"status","btfAvailable":false,"error":"CO-RE BTF unavailable at /sys/kernel/btf/vmlinux"}` + "\n"))
			} else {
				_, _ = w.Write([]byte(markerProcs + "\n1|0|0|/sbin/init|/sbin/init\n"))
			}
		case r.Method == http.MethodDelete:
			writeJSONResp(w, http.StatusOK, metav1.Status{Status: metav1.StatusSuccess})
		default:
			writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	mcNoBTF := k8s.NewMultiClientFromSingle(clNoBTF, nil)
	resNoBTF := HuntNodesDeep(context.Background(), mcNoBTF, NodeHuntOptions{
		Mode:                    "ebpf",
		Duration:                5 * time.Second,
		StrictEBPF:              false,
		AllowPrivilegedFallback: true,
		PollInterval:            5 * time.Millisecond,
	})
	if len(resNoBTF) != 1 || resNoBTF[0].CollectionMode != "node-static (fallback)" || !strings.Contains(resNoBTF[0].DegradationReason, "BTF unavailable") {
		t.Fatalf("expected BTF missing degradation fallback, got %+v", resNoBTF)
	}
	if len(btfModes) != 2 || btfModes[0] != "ebpf" || btfModes[1] != "static" {
		t.Fatalf("expected ebpf -> static probe sequence, got %v", btfModes)
	}

	// 3. --readonly MUST block eBPF probe immediately without fallback or POST mutations
	roPostCount := 0
	clRO := newMockIRClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			writeJSONResp(w, http.StatusOK, corev1.NodeList{
				Items: []corev1.Node{{
					ObjectMeta: metav1.ObjectMeta{Name: "ro-node"},
					Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KernelVersion: "6.1.0-20-amd64"}},
				}},
			})
		case r.Method == http.MethodPost:
			roPostCount++
			writeJSONResp(w, http.StatusInternalServerError, metav1.Status{Message: "unexpected write"})
		default:
			writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, true)
	mcRO := k8s.NewMultiClientFromSingle(clRO, nil)
	resRO := HuntNodesDeep(context.Background(), mcRO, NodeHuntOptions{
		Mode:         "ebpf",
		Duration:     5 * time.Second,
		PollInterval: 5 * time.Millisecond,
	})
	if len(resRO) != 1 || resRO[0].Status != "Error" || !strings.Contains(resRO[0].Error, "read-only") || resRO[0].DegradationReason != "" || roPostCount != 0 {
		t.Fatalf("expected immediate read-only block without fallback or writes, got res=%+v posts=%d", resRO, roPostCount)
	}
}

func TestEBPFHappyPathClientPodEnrichmentAlertsAndTimeline(t *testing.T) {
	cid := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	ndjson := strings.Join([]string{
		`{"type":"exec","timestamp":"2026-12-02T05:00:01Z","pid":4200,"ppid":100,"uid":0,"comm":"curl","exe":"/usr/bin/curl","cmdline":"curl -s http://169.254.169.254/latest/meta-data/","cgroup":"0::/kubepods.slice/cri-containerd-` + cid + `.scope"}`,
		`{"type":"tcp","timestamp":"2026-12-02T05:00:02Z","pid":4200,"comm":"curl","srcIP":"10.244.2.5","srcPort":50123,"dstIP":"169.254.169.254","dstPort":80,"proto":"tcp","containerID":"` + cid + `"}`,
		`{"type":"dns","timestamp":"2026-12-02T05:00:03Z","pid":4200,"comm":"curl","domain":"c2.evil.test","qtype":"A","dstIP":"10.96.0.10","containerID":"` + cid + `"}`,
		`{"type":"open","timestamp":"2026-12-02T05:00:04Z","pid":4200,"comm":"curl","path":"/var/run/secrets/kubernetes.io/serviceaccount/token","containerID":"` + cid + `"}`,
	}, "\n")

	var (
		mu      sync.Mutex
		podName string
	)
	cl := newMockIRClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			writeJSONResp(w, http.StatusOK, corev1.NodeList{
				Items: []corev1.Node{{
					ObjectMeta: metav1.ObjectMeta{Name: "worker-ebpf"},
					Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KernelVersion: "6.1.0-20-amd64"}},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pods":
			writeJSONResp(w, http.StatusOK, corev1.PodList{
				Items: []corev1.Pod{{
					ObjectMeta: metav1.ObjectMeta{Name: "payments-0", Namespace: "prod"},
					Spec:       corev1.PodSpec{NodeName: "worker-ebpf"},
					Status: corev1.PodStatus{
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "app", Image: "corp/payments:v2", ContainerID: "containerd://" + cid},
						},
					},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/kube-system/pods":
			var p corev1.Pod
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			podName = p.Name
			mu.Unlock()
			writeJSONResp(w, http.StatusCreated, p)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/kube-system/pods/") && !strings.HasSuffix(r.URL.Path, "/log"):
			mu.Lock()
			pn := podName
			mu.Unlock()
			writeJSONResp(w, http.StatusOK, corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: pn, Namespace: "kube-system"},
				Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(ndjson + "\n"))
		case r.Method == http.MethodDelete:
			writeJSONResp(w, http.StatusOK, metav1.Status{Status: metav1.StatusSuccess})
		default:
			writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}})
		}
	}, false)

	mc := k8s.NewMultiClientFromSingle(cl, nil)
	ioc := &IOCQuery{Domains: []string{"c2.evil.test"}}
	results := HuntNodesDeep(context.Background(), mc, NodeHuntOptions{
		Mode:         "ebpf",
		Duration:     5 * time.Second,
		IOC:          ioc,
		PollInterval: 5 * time.Millisecond,
	})
	if len(results) != 1 || results[0].CollectionMode != "node-ebpf" {
		t.Fatalf("expected node-ebpf result, got %+v", results)
	}
	res := results[0]
	if len(res.EBPFEvents) != 4 {
		t.Fatalf("expected 4 parsed eBPF events, got %d", len(res.EBPFEvents))
	}
	for _, ev := range res.EBPFEvents {
		if ev.PodRef != "[Pod: prod/payments-0 (app)]" {
			t.Fatalf("expected client-side Pod enrichment [Pod: prod/payments-0 (app)], got %q", ev.PodRef)
		}
	}

	var alertText strings.Builder
	for _, al := range res.Alerts {
		alertText.WriteString(al.Title + " | " + al.Evidence + "\n")
	}
	for _, want := range []string{
		"cloud metadata service 169.254.169.254:80",
		"reading ServiceAccount token",
		`IOC domain "c2.evil.test" resolved via DNS`,
		"[Pod: prod/payments-0 (app)]",
	} {
		if !strings.Contains(alertText.String(), want) {
			t.Errorf("expected eBPF-derived alert containing %q, got:\n%s", want, alertText.String())
		}
	}

	// Verify AttachRuntimeResults merges eBPF events into MultiIRReport.Timeline without duplication
	rep := &MultiIRReport{GeneratedAt: time.Now()}
	AttachRuntimeResults(rep, results)
	AttachRuntimeResults(rep, results)
	ebpfTL := 0
	for _, ev := range rep.Timeline {
		if ev.Source == "eBPF" {
			ebpfTL++
		}
	}
	if ebpfTL != 4 {
		t.Fatalf("expected exactly 4 deduplicated eBPF timeline events after repeated attach, got %d", ebpfTL)
	}
}
