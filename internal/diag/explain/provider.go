package explain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k666s/internal/diag"
)

// Config configures optional LLM root-cause explanation (pure stdlib net/http, disabled by default).
type Config struct {
	Enabled     bool
	Provider    string // "openai-compatible" | "ollama" | "none"
	Endpoint    string
	Model       string
	APIKeyEnv   string
	APIKey      string // Optional direct key (usually loaded from APIKeyEnv)
	Anonymize   bool
	DryRun      bool
	MaxFindings int
	Timeout     time.Duration
	CacheDir    string
	HTTPClient  *http.Client // Optional custom HTTP client (defaults to stdlib net/http with Timeout)
}

// ConfigFromDiag converts a diag.ExplainConfig into a resolved explain.Config.
func ConfigFromDiag(ec diag.ExplainConfig, anonymize bool) Config {
	timeout := 25 * time.Second
	if strings.TrimSpace(ec.Timeout) != "" {
		if d, err := time.ParseDuration(strings.TrimSpace(ec.Timeout)); err == nil && d > 0 {
			timeout = d
		}
	}
	maxF := ec.MaxFindings
	if maxF <= 0 {
		maxF = 10
	}
	apiKeyEnv := strings.TrimSpace(ec.APIKeyEnv)
	if apiKeyEnv == "" {
		apiKeyEnv = "K666S_LLM_API_KEY"
	}
	apiKey := ""
	if ValidateAPIKeyEnv(apiKeyEnv) == nil {
		apiKey = strings.TrimSpace(os.Getenv(apiKeyEnv))
	}
	return Config{
		Enabled:     ec.Enabled,
		Provider:    strings.TrimSpace(ec.Provider),
		Endpoint:    strings.TrimSpace(ec.Endpoint),
		Model:       strings.TrimSpace(ec.Model),
		APIKeyEnv:   apiKeyEnv,
		APIKey:      apiKey,
		Anonymize:   anonymize,
		MaxFindings: maxF,
		Timeout:     timeout,
		CacheDir:    expandHomePath(strings.TrimSpace(ec.CacheDir)),
	}
}

// ValidateAPIKeyEnv restricts explain.apiKeyEnv to a strict allowlist so untrusted configs
// cannot exfiltrate arbitrary host environment variables (e.g. AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN).
func ValidateAPIKeyEnv(envName string) error {
	name := strings.TrimSpace(envName)
	if name == "" {
		return nil
	}
	for _, r := range name {
		if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return fmt.Errorf("invalid explain.apiKeyEnv %q: must use uppercase ASCII letters, digits, or '_'", envName)
		}
	}
	if strings.HasPrefix(name, "K666S_LLM_") || name == "OPENAI_API_KEY" || name == "OLLAMA_API_KEY" {
		return nil
	}
	return fmt.Errorf("disallowed explain.apiKeyEnv %q: must start with K666S_LLM_ (or be OPENAI_API_KEY / OLLAMA_API_KEY)", envName)
}

// ValidateEndpoint guards against SSRF and cleartext credential leakage:
// allows https:// endpoints or http:// strictly on loopback (127.0.0.1, ::1, localhost),
// and blocks cloud metadata / link-local addresses and embedded URL credentials.
func ValidateEndpoint(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("explain.endpoint is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid explain.endpoint %q: %w", raw, err)
	}
	if u.User != nil {
		return fmt.Errorf("explain.endpoint must not contain embedded userinfo credentials")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("explain.endpoint missing hostname: %q", raw)
	}
	if host == "metadata.google.internal" || host == "metadata.goog" || host == "169.254.169.254" || host == "fd00:ec2::254" {
		return fmt.Errorf("explain.endpoint host %q is blocked (cloud metadata endpoint)", host)
	}
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("explain.endpoint IP %q is blocked (link-local/unspecified)", host)
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("explain.endpoint %q uses cleartext http:// on non-loopback host (use https:// or loopback 127.0.0.1/localhost)", raw)
	default:
		return fmt.Errorf("explain.endpoint %q has unsupported scheme %q (expected https or loopback http)", raw, u.Scheme)
	}
}

// Explainer enriches a diagnostic Finding with a natural-language root-cause summary and remediation steps.
type Explainer interface {
	Name() string
	Explain(ctx context.Context, finding diag.Finding) (*diag.AIExplanation, error)
}

// NoopExplainer guarantees zero external network activity when --explain is not enabled.
type NoopExplainer struct{}

func (n *NoopExplainer) Name() string { return "none" }
func (n *NoopExplainer) Explain(_ context.Context, _ diag.Finding) (*diag.AIExplanation, error) {
	return nil, nil
}

// NewExplainer constructs an Explainer for cfg (returns NoopExplainer whenever disabled or provider=="none").
func NewExplainer(cfg Config) (Explainer, error) {
	prov := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if !cfg.Enabled || prov == "none" {
		return &NoopExplainer{}, nil
	}
	if prov == "" {
		prov = "openai-compatible"
	}
	switch prov {
	case "openai-compatible", "openai", "ollama":
		if strings.TrimSpace(cfg.Endpoint) == "" {
			if prov == "ollama" {
				cfg.Endpoint = "http://127.0.0.1:11434/v1"
			} else {
				return nil, fmt.Errorf("explain.endpoint is required when --explain is enabled (e.g. http://127.0.0.1:11434/v1)")
			}
		}
		if strings.TrimSpace(cfg.Model) == "" {
			return nil, fmt.Errorf("explain.model is required when --explain is enabled")
		}
		if err := ValidateAPIKeyEnv(cfg.APIKeyEnv); err != nil {
			return nil, err
		}
		if err := ValidateEndpoint(cfg.Endpoint); err != nil {
			return nil, err
		}
		if cfg.Timeout <= 0 {
			cfg.Timeout = 25 * time.Second
		}
		cfg.Provider = prov
		hc := cfg.HTTPClient
		if hc == nil {
			hc = &http.Client{
				Timeout: cfg.Timeout,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 3 {
						return fmt.Errorf("LLM request exceeded redirect limit")
					}
					if len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme)) {
						return fmt.Errorf("blocked cross-host/scheme LLM redirect to %s://%s", req.URL.Scheme, req.URL.Host)
					}
					return nil
				},
			}
		}
		return &OpenAICompatibleProvider{
			cfg:    cfg,
			client: hc,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported explain provider %q (expected: openai-compatible, ollama, none)", cfg.Provider)
	}
}

// OpenAICompatibleProvider speaks the standard OpenAI Chat Completions JSON API over Go stdlib net/http.
// Compatible with Ollama (/v1), vLLM, LiteLLM, OpenAI, and internal enterprise gateways.
type OpenAICompatibleProvider struct {
	cfg    Config
	client *http.Client
}

func (p *OpenAICompatibleProvider) Name() string { return p.cfg.Provider }

const systemPrompt = `You are a senior Kubernetes SRE assistant. Given a structured Kubernetes diagnostic finding (identifiers may be anonymized like <NS_1>, <POD_1>, <IP_1>), explain the most likely root cause concisely and list 2-4 concrete verification/remediation steps. Keep all anonymized placeholder tokens verbatim in your response. Respond strictly as JSON: {"summary": "...", "steps": ["step 1", "step 2"]}.`

type chatCompletionReq struct {
	Model       string        `json:"model"`
	Temperature float64       `json:"temperature"`
	Messages    []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResp struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type parsedAIJSON struct {
	Summary string   `json:"summary"`
	Steps   []string `json:"steps"`
}

func (p *OpenAICompatibleProvider) Explain(ctx context.Context, finding diag.Finding) (*diag.AIExplanation, error) {
	var payload PromptPayload
	var anon *Anonymizer
	if p.cfg.Anonymize {
		anon = NewAnonymizer()
		payload = anon.AnonymizeFinding(finding)
	} else {
		payload = RawPayload(finding)
	}

	payloadJSON, err := marshalPrettyJSON(payload)
	if err != nil {
		return nil, err
	}
	userPrompt := "Diagnose this Kubernetes finding and provide remediation steps:\n" + string(payloadJSON)

	// Check local content-hash cache first.
	cacheKey := computeCacheKey(p.cfg.Provider, p.cfg.Model, userPrompt)
	if cached, ok := readCachedExplanation(p.cfg.CacheDir, cacheKey); ok {
		res := deanonymizeExplanation(cached, anon)
		res.Cached = true
		return res, nil
	}

	reqBody := chatCompletionReq{
		Model:       p.cfg.Model,
		Temperature: 0.1,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt},
		},
	}
	bodyBytes, err := marshalCompactJSON(reqBody)
	if err != nil {
		return nil, err
	}

	endpointURL := normalizeChatEndpoint(p.cfg.Endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	apiKey := p.cfg.APIKey
	if apiKey == "" && p.cfg.APIKeyEnv != "" && ValidateAPIKeyEnv(p.cfg.APIKeyEnv) == nil {
		apiKey = strings.TrimSpace(os.Getenv(p.cfg.APIKeyEnv))
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("LLM request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, fmt.Errorf("read LLM response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		return nil, fmt.Errorf("LLM HTTP %d: %s", resp.StatusCode, msg)
	}

	var cr chatCompletionResp
	if err := json.Unmarshal(respBytes, &cr); err != nil {
		return nil, fmt.Errorf("decode LLM response: %w", err)
	}
	if cr.Error != nil && cr.Error.Message != "" {
		return nil, fmt.Errorf("LLM API error: %s", cr.Error.Message)
	}
	if len(cr.Choices) == 0 {
		return nil, fmt.Errorf("LLM returned empty choices")
	}

	summary, steps := parseAssistantContent(cr.Choices[0].Message.Content)
	rawExp := &diag.AIExplanation{
		Summary:     summary,
		Steps:       steps,
		Provider:    p.cfg.Provider,
		Model:       p.cfg.Model,
		Anonymized:  p.cfg.Anonymize,
		GeneratedAt: time.Now().UTC(),
	}

	// Persist anonymized response to cache only when anonymize=true (never write raw cluster data to disk).
	if p.cfg.Anonymize {
		_ = writeCachedExplanation(p.cfg.CacheDir, cacheKey, rawExp)
	}

	return deanonymizeExplanation(rawExp, anon), nil
}

// RenderDryRun renders the exact payloads that would be sent to the LLM, without making any network calls.
func RenderDryRun(findings []diag.Finding, anonymize bool, maxFindings int) string {
	if maxFindings <= 0 {
		maxFindings = 10
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("k666s AI Explain Dry-Run Preview (anonymize=%v, zero network calls)\n", anonymize))
	b.WriteString(strings.Repeat("─", 80) + "\n")
	if len(findings) == 0 {
		b.WriteString("No active findings to explain.\n")
		return b.String()
	}
	limit := len(findings)
	if limit > maxFindings {
		limit = maxFindings
	}
	for i := 0; i < limit; i++ {
		f := findings[i]
		var payload PromptPayload
		if anonymize {
			anon := NewAnonymizer()
			payload = anon.AnonymizeFinding(f)
		} else {
			payload = RawPayload(f)
		}
		js, _ := marshalPrettyJSON(payload)
		indented := strings.ReplaceAll(strings.TrimRight(string(js), "\n"), "\n", "\n  ")
		b.WriteString(fmt.Sprintf("\n[%d/%d] %s (%s)\n  %s\n", i+1, limit, f.RuleID, f.Severity.String(), indented))
	}
	return b.String()
}

// EnrichReport enriches up to cfg.MaxFindings top-severity findings in rep.
// Individual LLM errors degrade gracefully into warnings without failing the main diagnostic report.
func EnrichReport(ctx context.Context, rep *diag.MultiDiagReport, cfg Config) ([]string, error) {
	if rep == nil || !cfg.Enabled || len(rep.Findings) == 0 {
		return nil, nil
	}
	exp, err := NewExplainer(cfg)
	if err != nil {
		return nil, err
	}
	if _, isNoop := exp.(*NoopExplainer); isNoop {
		return nil, nil
	}
	maxF := cfg.MaxFindings
	if maxF <= 0 {
		maxF = 10
	}
	limit := len(rep.Findings)
	if limit > maxF {
		limit = maxF
	}

	var warns []string
	for i := 0; i < limit; i++ {
		if ctx.Err() != nil {
			warns = append(warns, fmt.Sprintf("AI explain stopped early: %v", ctx.Err()))
			break
		}
		res, err := exp.Explain(ctx, rep.Findings[i])
		if err != nil {
			warns = append(warns, fmt.Sprintf("AI explain failed for %s (%s): %v", rep.Findings[i].RuleID, rep.Findings[i].TargetID(), err))
			continue
		}
		rep.Findings[i].Explanation = res
		// Keep nested per-cluster report findings in sync for JSON serialization.
		f := rep.Findings[i]
		for _, sub := range rep.Reports {
			if sub == nil {
				continue
			}
			for j := range sub.Findings {
				sf := &sub.Findings[j]
				if sf.RuleID == f.RuleID && sf.Cluster == f.Cluster && sf.Kind == f.Kind &&
					sf.Namespace == f.Namespace && sf.Name == f.Name && sf.Container == f.Container && sf.Title == f.Title {
					sf.Explanation = res
				}
			}
		}
	}
	return warns, nil
}

func normalizeChatEndpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		s := strings.TrimRight(trimmed, "/")
		if strings.HasSuffix(s, "/chat/completions") {
			return s
		}
		return s + "/chat/completions"
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/chat/completions") {
		u.Path = p + "/chat/completions"
	} else {
		u.Path = p
	}
	return u.String()
}

func parseAssistantContent(content string) (string, []string) {
	trimmed := strings.TrimSpace(content)
	// Strip optional markdown code fences (```json ... ```)
	if strings.HasPrefix(trimmed, "```") {
		if idx := strings.Index(trimmed, "\n"); idx >= 0 {
			trimmed = trimmed[idx+1:]
		}
		trimmed = strings.TrimSuffix(strings.TrimSpace(trimmed), "```")
		trimmed = strings.TrimSpace(trimmed)
	}
	var parsed parsedAIJSON
	if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil && strings.TrimSpace(parsed.Summary) != "" {
		return strings.TrimSpace(parsed.Summary), parsed.Steps
	}
	// Fallback: parse plain prose + bullet lines
	lines := strings.Split(trimmed, "\n")
	var summaryParts []string
	var steps []string
	for _, ln := range lines {
		l := strings.TrimSpace(ln)
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "* ") || (len(l) > 3 && l[0] >= '1' && l[0] <= '9' && (l[1] == '.' || l[1] == ')')) {
			step := strings.TrimSpace(strings.TrimLeft(l, "-*0123456789.) "))
			if step != "" {
				steps = append(steps, step)
			}
			continue
		}
		summaryParts = append(summaryParts, l)
	}
	summary := strings.Join(summaryParts, " ")
	if summary == "" {
		summary = trimmed
	}
	return summary, steps
}

func deanonymizeExplanation(exp *diag.AIExplanation, anon *Anonymizer) *diag.AIExplanation {
	if exp == nil {
		return nil
	}
	cp := *exp
	if anon == nil {
		return &cp
	}
	cp.Summary = anon.Deanonymize(exp.Summary)
	if len(exp.Steps) > 0 {
		cp.Steps = make([]string, len(exp.Steps))
		for i, s := range exp.Steps {
			cp.Steps[i] = anon.Deanonymize(s)
		}
	}
	return &cp
}

func computeCacheKey(provider, model, prompt string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + model + "\x00" + prompt))
	return hex.EncodeToString(sum[:16])
}

func readCachedExplanation(cacheDir, key string) (*diag.AIExplanation, bool) {
	if cacheDir == "" || key == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(cacheDir, key+".json"))
	if err != nil {
		return nil, false
	}
	var exp diag.AIExplanation
	if err := json.Unmarshal(data, &exp); err != nil || exp.Summary == "" {
		return nil, false
	}
	return &exp, true
}

func writeCachedExplanation(cacheDir, key string, exp *diag.AIExplanation) error {
	if cacheDir == "" || key == "" || exp == nil {
		return nil
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cacheDir, key+".json"), data, 0o600)
}

func expandHomePath(p string) string {
	if p == "" || !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	return filepath.Join(home, p[2:])
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func marshalCompactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
