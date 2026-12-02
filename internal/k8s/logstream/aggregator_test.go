package logstream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k666s/internal/k8s"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body any) *http.Response {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(body)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(&buf),
	}
}

func pipeStreamResp(r *http.Request, fn func(ctx context.Context, w io.Writer)) *http.Response {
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
		fn(r.Context(), pw)
		close(done)
	}()
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       pr,
	}
}

func TestRingBufferO1EvictionAndJSONProjection(t *testing.T) {
	rb := NewRingBuffer(4)
	for i := 0; i < 6; i++ {
		rb.Push(LogEntry{RawText: fmt.Sprintf("line-%d", i)})
	}
	if rb.Len() != 4 {
		t.Fatalf("expected len 4, got %d", rb.Len())
	}
	if rb.At(0).RawText != "line-2" || rb.At(3).RawText != "line-5" {
		t.Fatalf("unexpected ring window: first=%q last=%q", rb.At(0).RawText, rb.At(3).RawText)
	}

	jsonLine := `{"ts":"2026-12-02T10:00:00Z","level":"error","msg":"payment failed","http":{"status":502,"latency_ms":412},"trace_id":"abc-99"}`
	compact, lvl, ok := FormatCompactJSON(jsonLine, nil)
	if !ok || lvl != "error" || !strings.Contains(compact, "ERROR") || !strings.Contains(compact, "payment failed") || !strings.Contains(compact, "trace_id=abc-99") {
		t.Fatalf("unexpected default compact JSON: ok=%v lvl=%q out=%q", ok, lvl, compact)
	}

	proj, _, ok := FormatCompactJSON(jsonLine, []string{"level", "http.status", "http.latency_ms", "msg"})
	if !ok || proj != "level=error http.status=502 http.latency_ms=412 msg=payment failed" {
		t.Fatalf("unexpected custom JSON projection: %q", proj)
	}

	// Non-JSON line returns ok=false cleanly
	if _, _, ok := FormatCompactJSON("plain log line", nil); ok {
		t.Fatalf("expected non-JSON line to return ok=false")
	}
}

func TestAggregatorDynamicRolloutAttachDetachAndRetry(t *testing.T) {
	var podBAttempts atomic.Int32
	watchCh := make(chan map[string]any, 4)

	podA := corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "api-old", Namespace: "prod", Labels: map[string]string{"app": "api"}, ResourceVersion: "10"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api"}}},
	}
	podB := corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "api-new", Namespace: "prod", Labels: map[string]string{"app": "api"}, ResourceVersion: "11"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api"}}},
	}

	rc := &rest.Config{
		Host: "http://mock.k8s.local",
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Path == "/apis/apps/v1/namespaces/prod/deployments/api":
				return jsonResp(http.StatusOK, appsv1.Deployment{
					ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
					Spec:       appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}}},
				}), nil
			case r.URL.Path == "/api/v1/namespaces/prod/pods" && r.URL.Query().Get("watch") != "true":
				return jsonResp(http.StatusOK, corev1.PodList{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
					ListMeta: metav1.ListMeta{ResourceVersion: "10"},
					Items:    []corev1.Pod{podA},
				}), nil
			case r.URL.Path == "/api/v1/namespaces/prod/pods" && r.URL.Query().Get("watch") == "true":
				resp := pipeStreamResp(r, func(ctx context.Context, w io.Writer) {
					for {
						select {
						case <-ctx.Done():
							return
						case ev := <-watchCh:
							_ = json.NewEncoder(w).Encode(ev)
						}
					}
				})
				resp.Header.Set("Content-Type", "application/json")
				return resp, nil
			case r.URL.Path == "/api/v1/namespaces/prod/pods/api-old/log":
				return pipeStreamResp(r, func(ctx context.Context, w io.Writer) {
					_, _ = io.WriteString(w, "2026-12-02T10:00:00.100Z old-pod-serving\n")
					<-ctx.Done()
				}), nil
			case r.URL.Path == "/api/v1/namespaces/prod/pods/api-new/log":
				// First attempt simulates ContainerCreating -> aggregator must backoff and retry!
				if podBAttempts.Add(1) == 1 {
					return jsonResp(http.StatusBadRequest, metav1.Status{
						TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
						Status:   metav1.StatusFailure,
						Message:  "container api in pod api-new is waiting to start: ContainerCreating",
						Code:     400,
					}), nil
				}
				return pipeStreamResp(r, func(ctx context.Context, w io.Writer) {
					_, _ = io.WriteString(w, "2026-12-02T10:00:02.200Z new-pod-ready\n")
					<-ctx.Done()
				}), nil
			default:
				return jsonResp(http.StatusNotFound, metav1.Status{Code: 404}), nil
			}
		}),
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	cl := k8s.NewClientFromInterfaces("test", cs, nil, nil, rc, false)

	agg := NewAggregator(cl, nil)
	agg.retryDelay = 25 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, err := agg.Start(ctx, Query{
		Mode:       TargetWorkload,
		Kind:       k8s.KindDeployments,
		Namespace:  "prod",
		Name:       "api",
		Follow:     true,
		Timestamps: true,
		MaxStreams: 8,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Simulate rolling update: Pod B added, then Pod A deleted!
	go func() {
		time.Sleep(40 * time.Millisecond)
		watchCh <- map[string]any{"type": "ADDED", "object": podB}
		time.Sleep(120 * time.Millisecond)
		watchCh <- map[string]any{"type": "DELETED", "object": podA}
	}()

	var sawOld, sawNew, sawPlusB, sawMinusA bool
	deadline := time.After(3 * time.Second)
	for !(sawOld && sawNew && sawPlusB && sawMinusA) {
		select {
		case e := <-ch:
			if strings.Contains(e.RawText, "old-pod-serving") {
				sawOld = true
			}
			if strings.Contains(e.RawText, "new-pod-ready") {
				sawNew = true
			}
			if e.IsSystem && e.SystemEvent == "+" && e.PodName == "api-new" {
				sawPlusB = true
			}
			if e.IsSystem && e.SystemEvent == "-" && e.PodName == "api-old" {
				sawMinusA = true
			}
		case <-deadline:
			t.Fatalf("rollout stream assertions incomplete: old=%v new=%v +B=%v -A=%v", sawOld, sawNew, sawPlusB, sawMinusA)
		}
	}

	cancel()
	// Verify channel closes cleanly on cancel.
	closeTimeout := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-closeTimeout:
			t.Fatalf("aggregator channel did not close cleanly after cancel")
		}
	}
}

func TestAggregatorMaxStreamsCapBackpressure(t *testing.T) {
	pods := make([]corev1.Pod, 5)
	for i := range pods {
		pods[i] = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("worker-%d", i), Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "main"}}},
		}
	}
	rc := &rest.Config{
		Host: "http://mock.k8s.local",
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/v1/namespaces/prod/pods" {
				return jsonResp(http.StatusOK, corev1.PodList{Items: pods}), nil
			}
			return pipeStreamResp(r, func(ctx context.Context, w io.Writer) {
				_, _ = io.WriteString(w, "hello\n")
				<-ctx.Done()
			}), nil
		}),
	}
	cs, _ := kubernetes.NewForConfig(rc)
	cl := k8s.NewClientFromInterfaces("test", cs, nil, nil, rc, false)
	agg := NewAggregator(cl, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, err := agg.Start(ctx, Query{
		Mode:       TargetPodRegex,
		Namespace:  "prod",
		PodRegex:   regexp.MustCompile(`^worker-`),
		Follow:     true,
		MaxStreams: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	sawCap := false
	deadline := time.After(2 * time.Second)
	for !sawCap {
		select {
		case e := <-ch:
			if e.IsSystem && e.SystemEvent == "cap" {
				sawCap = true
			}
		case <-deadline:
			t.Fatalf("expected MaxStreams cap system event")
		}
	}
	if len(agg.ActiveTargets()) > 2 {
		t.Fatalf("expected at most 2 active streams, got %d", len(agg.ActiveTargets()))
	}
	waitCap := time.Now().Add(1 * time.Second)
	for agg.CappedCount() < 3 && time.Now().Before(waitCap) {
		time.Sleep(5 * time.Millisecond)
	}
	if agg.CappedCount() != 3 {
		t.Fatalf("expected 3 capped streams out of 5 pods, got %d", agg.CappedCount())
	}
}

func BenchmarkRingBufferPush20K(b *testing.B) {
	rb := NewRingBuffer(DefaultRingCapacity)
	e := LogEntry{PodName: "api-0", ContainerName: "app", RawText: `{"level":"info","msg":"request ok","latency_ms":12}`}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rb.Push(e)
	}
}
