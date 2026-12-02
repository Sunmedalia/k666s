package explain

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k666s/internal/diag"
	"k666s/internal/k8s"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newMockHTTPClient(handler http.HandlerFunc, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				handler(rec, r)
			}()
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-done:
				return rec.Result(), nil
			}
		}),
	}
}

func TestAnonymizerZeroLeakageAndRoundTrip(t *testing.T) {
	const (
		secretJWT    = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		secretBearer = "sk-live-supersecret987654321"
		secretPass   = "ProdDbP@ssw0rd99"
		rawCluster   = "prod-fin-us-east"
		rawNS        = "payments-prod"
		rawPod       = "checkout-api-7f8d9c"
		rawNode      = "ip-10-42-8-11.ec2.internal"
		rawIP        = "10.42.7.19"
		rawCIDR      = "192.168.100.0/24"
		rawDomain    = "db-primary.payments-prod.svc.cluster.local"
		rawURL       = "https://internal-registry.corp.local/v2/checkout"
	)

	finding := diag.Finding{
		RuleID:     "K6D-AVAIL-006",
		Severity:   diag.SeverityCritical,
		Pillar:     diag.PillarAvailability,
		Category:   "CrashLoop",
		Cluster:    rawCluster,
		Kind:       k8s.KindPods,
		Namespace:  rawNS,
		Name:       rawPod,
		Container:  "checkout-worker",
		Title:      "CrashLoopBackOff (checkout-worker)",
		RootCause:  "Pod checkout-api-7f8d9c on ip-10-42-8-11.ec2.internal failed connecting to db-primary.payments-prod.svc.cluster.local (10.42.7.19) CIDR 192.168.100.0/24 url https://internal-registry.corp.local/v2/checkout",
		Evidence:   []string{"Authorization: Bearer " + secretBearer, "jwt=" + secretJWT, "password=" + secretPass},
		Suggestion: "Inspect checkout-api-7f8d9c logs in payments-prod",
		Related: []k8s.ResourceRef{
			{Relation: "Node", Kind: k8s.KindNodes, Name: rawNode, Status: "Ready"},
		},
	}

	var calls atomic.Int32
	mockClient := newMockHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		receivedBody := string(b)

		// Verify ZERO sensitive raw values ever leave the local machine
		for _, forbidden := range []string{
			secretJWT, secretBearer, secretPass,
			rawCluster, rawNS, rawPod, rawNode, rawIP, rawCIDR, rawDomain, rawURL, "checkout-worker",
		} {
			if strings.Contains(receivedBody, forbidden) {
				t.Errorf("PRIVACY LEAK: raw value %q appeared in outbound LLM request body!", forbidden)
			}
		}

		// Reply referencing the anonymized tokens so we verify round-trip restoration
		replyJSON := `{"summary":"Pod <POD_1> in <NS_1> on <NODE_1> cannot reach <IP_1> (<URL_1>).","steps":["Verify network policy in <NS_1> for <POD_1>","Check container <CONTAINER_1> logs"]}`
		resp := chatCompletionResp{
			Choices: []struct {
				Message chatMessage `json:"message"`
			}{
				{Message: chatMessage{Role: "assistant", Content: replyJSON}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}, 5*time.Second)

	cacheDir := t.TempDir()
	cfg := Config{
		Enabled:     true,
		Provider:    "openai-compatible",
		Endpoint:    "http://mock-llm.local/v1",
		Model:       "qwen2.5:14b",
		Anonymize:   true,
		MaxFindings: 5,
		Timeout:     5 * time.Second,
		CacheDir:    cacheDir,
		HTTPClient:  mockClient,
	}

	exp, err := NewExplainer(cfg)
	if err != nil {
		t.Fatalf("NewExplainer failed: %v", err)
	}

	// First call -> hits mock HTTP handler
	out1, err := exp.Explain(context.Background(), finding)
	if err != nil {
		t.Fatalf("Explain #1 failed: %v", err)
	}
	if calls.Load() != 1 || out1.Cached {
		t.Fatalf("expected 1 network call and Cached=false, got calls=%d cached=%v", calls.Load(), out1.Cached)
	}
	// Verify topology identifiers restored accurately in local explanation!
	for _, want := range []string{rawPod, rawNS, rawNode, rawIP, rawURL} {
		if !strings.Contains(out1.Summary, want) {
			t.Errorf("expected restored token %q in Summary, got: %q", want, out1.Summary)
		}
	}
	if len(out1.Steps) != 2 || !strings.Contains(out1.Steps[1], "checkout-worker") {
		t.Errorf("expected restored container name in Steps, got: %+v", out1.Steps)
	}

	// Second call -> MUST hit local disk cache (zero additional HTTP requests!)
	out2, err := exp.Explain(context.Background(), finding)
	if err != nil {
		t.Fatalf("Explain #2 failed: %v", err)
	}
	if calls.Load() != 1 || !out2.Cached {
		t.Fatalf("expected cache hit (calls=1, cached=true), got calls=%d cached=%v", calls.Load(), out2.Cached)
	}
	if !strings.Contains(out2.Summary, rawPod) {
		t.Errorf("expected cached response to also deanonymize cleanly, got: %q", out2.Summary)
	}
}

func TestNoopZeroNetworkAndGracefulTimeoutDegradation(t *testing.T) {
	// 1. Disabled config -> NoopExplainer, zero network calls
	noop, err := NewExplainer(Config{Enabled: false})
	if err != nil {
		t.Fatalf("NewExplainer(disabled): %v", err)
	}
	if res, err := noop.Explain(context.Background(), diag.Finding{RuleID: "K6D-AVAIL-001"}); err != nil || res != nil {
		t.Fatalf("expected NoopExplainer to return (nil, nil), got (%+v, %v)", res, err)
	}

	// 2. Slow server triggers timeout -> EnrichReport degrades gracefully to warnings without breaking report
	slowClient := newMockHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusGatewayTimeout)
	}, 120*time.Millisecond)

	rep := &diag.MultiDiagReport{
		Findings: []diag.Finding{
			{RuleID: "K6D-AVAIL-001", Severity: diag.SeverityCritical, Kind: k8s.KindNodes, Name: "worker-1", Title: "Node NotReady"},
		},
	}
	warns, err := EnrichReport(context.Background(), rep, Config{
		Enabled:     true,
		Provider:    "ollama",
		Endpoint:    "http://slow-llm.local/v1",
		Model:       "llama3",
		Anonymize:   true,
		MaxFindings: 1,
		Timeout:     120 * time.Millisecond,
		HTTPClient:  slowClient,
	})
	if err != nil {
		t.Fatalf("EnrichReport should degrade gracefully on timeout, got err: %v", err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "AI explain failed") {
		t.Fatalf("expected graceful warning on timeout, got: %v", warns)
	}
	if rep.Findings[0].Explanation != nil {
		t.Fatalf("expected nil Explanation after timeout")
	}

	// 3. Dry-run preview scrubs raw data with zero network calls and preserves clean <TOKEN> formatting
	dry := RenderDryRun([]diag.Finding{
		{RuleID: "K6D-AVAIL-003", Severity: diag.SeverityCritical, Namespace: "secret-ns", Name: "secret-pod", RootCause: "failed at 10.99.88.77"},
	}, true, 5)
	if strings.Contains(dry, "secret-ns") || strings.Contains(dry, "secret-pod") || strings.Contains(dry, "10.99.88.77") {
		t.Fatalf("dry-run preview leaked raw identifiers:\n%s", dry)
	}
	if !strings.Contains(dry, "<NS_1>") || !strings.Contains(dry, "<IP_1>") {
		t.Fatalf("dry-run preview missing clean anonymized tokens:\n%s", dry)
	}
}
