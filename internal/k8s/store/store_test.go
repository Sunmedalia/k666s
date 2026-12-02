package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k666s/internal/k8s"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, obj any) *http.Response {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(obj)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(&buf),
	}
}

// streamingWatchResponse creates an in-memory chunked JSON watch response backed by io.Pipe,
// closing cleanly when r.Context() is canceled or streamFn returns.
func streamingWatchResponse(r *http.Request, streamFn func(ctx context.Context, w io.Writer)) *http.Response {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		done := make(chan struct{})
		go func() {
			select {
			case <-r.Context().Done():
				_ = pw.CloseWithError(r.Context().Err())
				_ = pr.CloseWithError(r.Context().Err())
			case <-done:
			}
		}()
		streamFn(r.Context(), pw)
		close(done)
	}()
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       pr,
	}
}

func makeUnstructuredPod(ns, name, phase, rv string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":            name,
			"namespace":       ns,
			"resourceVersion": rv,
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "image": "nginx:1.25"},
			},
		},
		"status": map[string]any{
			"phase": phase,
		},
	}
}

func makeListResponse(kind, rv string, items []map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       kind,
		"metadata":   map[string]any{"resourceVersion": rv},
		"items":      items,
	}
}

func k8sForbidden(msg string) metav1.Status {
	return metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   metav1.StatusFailure,
		Message:  msg,
		Reason:   metav1.StatusReasonForbidden,
		Code:     http.StatusForbidden,
	}
}

func k8sExpired(msg string) metav1.Status {
	return metav1.Status{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
		Status:   metav1.StatusFailure,
		Message:  msg,
		Reason:   metav1.StatusReasonExpired,
		Code:     http.StatusGone,
	}
}

func newTestClientForRT(t *testing.T, ctxName string, fn rtFunc) *k8s.Client {
	t.Helper()
	rc := &rest.Config{
		Host:      "http://mock.k8s.local",
		Transport: fn,
		QPS:       200,
		Burst:     400,
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig: %v", err)
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}
	return k8s.NewClientFromInterfaces(ctxName, cs, dyn, nil, rc, false)
}

func TestInformerStoreWatchDelta410RelistAndZeroPollingStorm(t *testing.T) {
	var podListCount atomic.Int32
	var podWatchCount atomic.Int32
	watchSend := make(chan map[string]any, 8)

	cl := newTestClientForRT(t, "test-watch", func(r *http.Request) (*http.Response, error) {
		isWatch := r.URL.Query().Get("watch") == "true"

		if r.URL.Path == "/api/v1/pods" {
			if !isWatch {
				n := podListCount.Add(1)
				rv := fmt.Sprintf("%d0", n)
				items := []map[string]any{
					makeUnstructuredPod("prod", "api-0", "Running", rv),
					makeUnstructuredPod("kube-system", "coredns-0", "Running", rv),
				}
				if n >= 2 {
					items = append(items, makeUnstructuredPod("prod", "api-relisted", "Running", rv))
				}
				return jsonResponse(http.StatusOK, makeListResponse("PodList", rv, items)), nil
			}

			wn := podWatchCount.Add(1)
			if wn == 1 {
				return streamingWatchResponse(r, func(ctx context.Context, w io.Writer) {
					events := []map[string]any{
						{"type": "ADDED", "object": makeUnstructuredPod("prod", "api-1", "Pending", "11")},
						{"type": "MODIFIED", "object": makeUnstructuredPod("prod", "api-1", "Running", "12")},
						{"type": "ERROR", "object": k8sExpired("too old resource version")},
					}
					for _, ev := range events {
						_ = json.NewEncoder(w).Encode(ev)
					}
				}), nil
			}
			return streamingWatchResponse(r, func(ctx context.Context, w io.Writer) {
				for {
					select {
					case <-ctx.Done():
						return
					case ev := <-watchSend:
						_ = json.NewEncoder(w).Encode(ev)
					}
				}
			}), nil
		}

		if !isWatch {
			return jsonResponse(http.StatusOK, makeListResponse("List", "1", nil)), nil
		}
		return streamingWatchResponse(r, func(ctx context.Context, w io.Writer) {
			<-ctx.Done()
		}), nil
	})

	st := NewClusterStore(cl, Options{Debounce: 20 * time.Millisecond, MaxWait: 60 * time.Millisecond})
	defer st.Shutdown()

	ch, err := st.StartScope(context.Background(), 1, "all")
	if err != nil {
		t.Fatalf("StartScope: %v", err)
	}

	// Wait until 410 Gone relist completed and api-relisted is in cache.
	deadline := time.After(4 * time.Second)
	synced := false
	for !synced {
		select {
		case <-ch:
			snap := st.SnapshotFromCache("all")
			for _, p := range snap.Pods {
				if p.Name == "api-relisted" {
					synced = true
					break
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for watch + 410 relist; pods=%v warnings=%v", st.SnapshotFromCache("all").Pods, st.Warnings())
		}
	}

	// Push a DELETED event over watch #2 and verify cache removes api-0.
	watchSend <- map[string]any{"type": "DELETED", "object": makeUnstructuredPod("prod", "api-0", "Running", "25")}
	deadline = time.After(3 * time.Second)
	deleted := false
	for !deleted {
		select {
		case <-ch:
			snap := st.SnapshotFromCache("prod")
			found := false
			for _, p := range snap.Pods {
				if p.Name == "api-0" {
					found = true
				}
			}
			if !found {
				deleted = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for DELETED pod removal")
		}
	}

	// Verify 0ms namespace switch in cluster-wide mode causes ZERO new pod List requests!
	listsBefore := podListCount.Load()
	ch2, err := st.StartScope(context.Background(), 2, "kube-system")
	if err != nil {
		t.Fatalf("StartScope ns switch: %v", err)
	}
	if ch2 != ch {
		t.Fatalf("expected cluster-wide NS switch to reuse watch channel without reconnect")
	}
	select {
	case b := <-ch2:
		if b.Generation != 2 {
			t.Fatalf("expected generation 2 on instant NS switch, got %d", b.Generation)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected immediate batch on local NS switch")
	}
	snapKS := st.SnapshotFromCache("kube-system")
	if len(snapKS.Pods) != 1 || snapKS.Pods[0].Name != "coredns-0" {
		t.Fatalf("expected 1 pod (coredns-0) in kube-system cache, got %+v", snapKS.Pods)
	}
	// Stay idle briefly and verify no background polling List calls occur.
	time.Sleep(150 * time.Millisecond)
	if podListCount.Load() != listsBefore {
		t.Fatalf("expected zero extra List calls on cluster-wide NS switch / idle, before=%d after=%d", listsBefore, podListCount.Load())
	}
}

func TestInformerStore403CircuitBreakerAndSingleNSFallback(t *testing.T) {
	var nodeRequests atomic.Int32
	var clusterPodRequests atomic.Int32
	var appPodRequests atomic.Int32

	cl := newTestClientForRT(t, "restricted-ctx", func(r *http.Request) (*http.Response, error) {
		isWatch := r.URL.Query().Get("watch") == "true"

		switch r.URL.Path {
		case "/api/v1/nodes":
			nodeRequests.Add(1)
			return jsonResponse(http.StatusForbidden, k8sForbidden("nodes forbidden")), nil
		case "/api/v1/pods":
			clusterPodRequests.Add(1)
			return jsonResponse(http.StatusForbidden, k8sForbidden("cluster-wide pods forbidden")), nil
		case "/api/v1/namespaces/app/pods":
			if !isWatch {
				appPodRequests.Add(1)
				return jsonResponse(http.StatusOK, makeListResponse("PodList", "5", []map[string]any{
					makeUnstructuredPod("app", "scoped-web-0", "Running", "5"),
				})), nil
			}
			return streamingWatchResponse(r, func(ctx context.Context, w io.Writer) {
				<-ctx.Done()
			}), nil
		default:
			if !isWatch {
				return jsonResponse(http.StatusOK, makeListResponse("List", "1", nil)), nil
			}
			return streamingWatchResponse(r, func(ctx context.Context, w io.Writer) {
				<-ctx.Done()
			}), nil
		}
	})

	st := NewClusterStore(cl, Options{Debounce: 20 * time.Millisecond, MaxWait: 60 * time.Millisecond})
	defer st.Shutdown()

	ch, err := st.StartScope(context.Background(), 1, "app")
	if err != nil {
		t.Fatalf("StartScope: %v", err)
	}

	nodesGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}
	deadline := time.After(4 * time.Second)
	for {
		snap := st.SnapshotFromCache("app")
		if len(snap.Pods) == 1 && snap.Pods[0].Name == "scoped-web-0" && st.AccessState(nodesGVR) == AccessDenied {
			break
		}
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("timed out waiting for 403 fallback & circuit break: pods=%d nodeState=%v warnings=%v",
				len(snap.Pods), st.AccessState(nodesGVR), st.Warnings())
		}
	}

	if !st.IsNamespaceScopedFallback() {
		t.Fatalf("expected IsNamespaceScopedFallback() == true after cluster-wide 403")
	}
	if !strings.Contains(strings.Join(st.Warnings(), ";"), "nodes: skipped (RBAC forbidden)") {
		t.Fatalf("expected deduplicated nodes RBAC warning, got %v", st.Warnings())
	}

	// Wait 250ms and confirm nodes 403 did NOT enter a retry storm!
	nodesBefore := nodeRequests.Load()
	time.Sleep(250 * time.Millisecond)
	nodesAfter := nodeRequests.Load()
	if nodesBefore > 2 || nodesAfter != nodesBefore {
		t.Fatalf("403 circuit breaker failed to halt retries: before=%d after=%d", nodesBefore, nodesAfter)
	}
	if appPodRequests.Load() != 1 {
		t.Fatalf("expected single initial List on fallback namespace app, got %d", appPodRequests.Load())
	}
}

func TestWatchCoalescerFolds200BurstEvents(t *testing.T) {
	podGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
	c := NewWatchCoalescer(1, 50*time.Millisecond, 150*time.Millisecond, nil, nil)
	defer c.Close()

	for i := 0; i < 200; i++ {
		c.MarkDirty(podGVR)
	}

	batches := 0
	timeout := time.After(200 * time.Millisecond)
	for {
		select {
		case b := <-c.Channel():
			batches++
			if _, ok := b.DirtyGVRs[podGVR]; !ok {
				t.Fatalf("expected podGVR in coalesced batch")
			}
		case <-timeout:
			if batches < 1 || batches > 2 {
				t.Fatalf("expected 200 rapid events to coalesce into 1~2 batches, got %d", batches)
			}
			return
		}
	}
}

func TestRapidScopeSwitchesZeroGoroutineLeak(t *testing.T) {
	cl := newTestClientForRT(t, "leak-ctx", func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("watch") != "true" {
			return jsonResponse(http.StatusOK, makeListResponse("List", "1", nil)), nil
		}
		return streamingWatchResponse(r, func(ctx context.Context, w io.Writer) {
			<-ctx.Done()
		}), nil
	})

	// Warm up once before measuring goroutine baseline.
	stWarm := NewClusterStore(cl, Options{Debounce: 10 * time.Millisecond, MaxWait: 30 * time.Millisecond})
	_, _ = stWarm.StartScope(context.Background(), 1, "all")
	time.Sleep(30 * time.Millisecond)
	stWarm.Shutdown()
	runtime.GC()
	time.Sleep(40 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	st := NewClusterStore(cl, Options{Debounce: 10 * time.Millisecond, MaxWait: 30 * time.Millisecond})
	for i := 1; i <= 20; i++ {
		ns := fmt.Sprintf("ns-%d", i)
		if _, err := st.StartScope(context.Background(), uint64(i), ns); err != nil {
			t.Fatalf("iteration %d StartScope failed: %v", i, err)
		}
		if i%2 == 0 {
			st.Shutdown()
		}
	}
	st.Shutdown()

	var after int
	for attempt := 0; attempt < 25; attempt++ {
		runtime.GC()
		after = runtime.NumGoroutine()
		if after <= baseline+2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after > baseline+2 {
		t.Fatalf("goroutine leak detected after 20 scope switches: baseline=%d after=%d", baseline, after)
	}
}

func TestWatchCoalescerConcurrentFlushNowAndClose(t *testing.T) {
	podGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
	for iter := 0; iter < 50; iter++ {
		c := NewWatchCoalescer(uint64(iter+1), 5*time.Millisecond, 15*time.Millisecond, nil, nil)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				c.FlushNow([]schema.GroupVersionResource{podGVR})
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Millisecond)
			c.Close()
		}()
		for range c.Channel() {
		}
		wg.Wait()
	}
}

func BenchmarkWatchCoalescerThroughput(b *testing.B) {
	podGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}
	c := NewWatchCoalescer(1, 50*time.Millisecond, 150*time.Millisecond, nil, nil)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range c.Channel() {
		}
	}()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.MarkDirty(podGVR)
	}
	b.StopTimer()
	c.Close()
	wg.Wait()
}
