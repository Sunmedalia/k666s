package diag

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// ThresholdsConfig is the YAML/JSON-serializable form of Thresholds.
type ThresholdsConfig struct {
	PodHighRestarts         *int32   `json:"podHighRestarts,omitempty"`
	OOMRecentWindow         string   `json:"oomRecentWindow,omitempty"`
	NodeCPUWarnPct          *float64 `json:"nodeCPUWarnPct,omitempty"`
	NodeCPUCritPct          *float64 `json:"nodeCPUCritPct,omitempty"`
	NodeMemWarnPct          *float64 `json:"nodeMemWarnPct,omitempty"`
	NodeMemCritPct          *float64 `json:"nodeMemCritPct,omitempty"`
	NodePodDensityWarnPct   *float64 `json:"nodePodDensityWarnPct,omitempty"`
	PodCPUUsageLimitWarnPct *float64 `json:"podCPUUsageLimitWarnPct,omitempty"`
	PodMemUsageLimitWarnPct *float64 `json:"podMemUsageLimitWarnPct,omitempty"`
	LimitToRequestMaxRatio  *float64 `json:"limitToRequestMaxRatio,omitempty"`
	TLSCertExpireWarnDays   *int     `json:"tlsCertExpireWarnDays,omitempty"`
	TLSCertExpireCritDays   *int     `json:"tlsCertExpireCritDays,omitempty"`
	PendingPodGracePeriod   string   `json:"pendingPodGracePeriod,omitempty"`
	FailedJobRetentionHours *int     `json:"failedJobRetentionHours,omitempty"`
}

// ExcludeRule defines a Spinach-style suppression rule.
// All specified fields are combined with logical AND; items within a slice use logical OR.
// Strings prefixed with "rx:" are compiled as regular expressions.
type ExcludeRule struct {
	Name          string            `json:"name,omitempty"`
	Namespaces    []string          `json:"namespaces,omitempty"`
	Kinds         []string          `json:"kinds,omitempty"`
	Names         []string          `json:"names,omitempty"`
	Rules         []string          `json:"rules,omitempty"`
	Pillars       []string          `json:"pillars,omitempty"`
	LabelSelector map[string]string `json:"labelSelector,omitempty"`
	ExpiresAt     string            `json:"expiresAt,omitempty"`
	Reason        string            `json:"reason,omitempty"`
}

// AnnotationConfig controls in-place Kubernetes resource annotation exemptions.
type AnnotationConfig struct {
	Enabled   *bool  `json:"enabled,omitempty"`
	IgnoreKey string `json:"ignoreKey,omitempty"`
}

// ExplainConfig holds optional AI root-cause explanation settings (disabled by default).
type ExplainConfig struct {
	Enabled     bool   `json:"enabled,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	Model       string `json:"model,omitempty"`
	APIKeyEnv   string `json:"apiKeyEnv,omitempty"`
	Anonymize   *bool  `json:"anonymize,omitempty"`
	MaxFindings int    `json:"maxFindings,omitempty"`
	Timeout     string `json:"timeout,omitempty"`
	CacheDir    string `json:"cacheDir,omitempty"`
}

// DiagConfig is the externalized YAML configuration model for k666s diagnostics.
type DiagConfig struct {
	APIVersion      string                  `json:"apiVersion,omitempty"`
	Kind            string                  `json:"kind,omitempty"`
	Profile         string                  `json:"profile,omitempty"`
	Thresholds      ThresholdsConfig        `json:"thresholds,omitempty"`
	PillarWeights   map[string]int          `json:"pillarWeights,omitempty"`
	Rules           map[string]RuleOverride `json:"rules,omitempty"`
	Excludes        []ExcludeRule           `json:"excludes,omitempty"`
	Annotations     AnnotationConfig        `json:"annotations,omitempty"`
	Explain         ExplainConfig           `json:"explain,omitempty"`
	LoadedFromLocal bool                    `json:"-"` // True when auto-discovered from ./.k666s-diag.yaml
}

// DefaultConfig returns a valid built-in zero-config DiagConfig.
func DefaultConfig() *DiagConfig {
	t := true
	f := false
	return &DiagConfig{
		APIVersion: SchemaVersion,
		Kind:       "DiagConfig",
		Profile:    string(ProfileAudit),
		Annotations: AnnotationConfig{
			Enabled:   &f,
			IgnoreKey: "k666s.io/ignore-rules",
		},
		Explain: ExplainConfig{
			Enabled:     false,
			Provider:    "none",
			APIKeyEnv:   "K666S_LLM_API_KEY",
			Anonymize:   &t,
			MaxFindings: 10,
			Timeout:     "25s",
		},
	}
}

// AnnotationsEnabled returns whether resource annotation exemptions are enabled (default: false).
func (c *DiagConfig) AnnotationsEnabled() bool {
	if c == nil || c.Annotations.Enabled == nil {
		return false
	}
	return *c.Annotations.Enabled
}

// AnnotationIgnoreKey returns the annotation key used for in-place rule exemptions.
func (c *DiagConfig) AnnotationIgnoreKey() string {
	if c == nil || strings.TrimSpace(c.Annotations.IgnoreKey) == "" {
		return "k666s.io/ignore-rules"
	}
	return strings.TrimSpace(c.Annotations.IgnoreKey)
}

// ExplainAnonymize returns whether anonymization is enabled for AI explain (default: true).
func (c *DiagConfig) ExplainAnonymize() bool {
	if c == nil || c.Explain.Anonymize == nil {
		return true
	}
	return *c.Explain.Anonymize
}

// ResolveThresholds merges custom ThresholdsConfig fields on top of DefaultThresholds().
func (c *DiagConfig) ResolveThresholds() (Thresholds, error) {
	th := DefaultThresholds()
	if c == nil {
		return th, nil
	}
	tc := c.Thresholds
	if tc.PodHighRestarts != nil && *tc.PodHighRestarts > 0 {
		th.PodHighRestarts = *tc.PodHighRestarts
	}
	if strings.TrimSpace(tc.OOMRecentWindow) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(tc.OOMRecentWindow))
		if err != nil {
			return th, fmt.Errorf("invalid thresholds.oomRecentWindow %q: %w", tc.OOMRecentWindow, err)
		}
		th.OOMRecentWindow = d
	}
	if tc.NodeCPUWarnPct != nil && *tc.NodeCPUWarnPct > 0 {
		th.NodeCPUWarnPct = *tc.NodeCPUWarnPct
	}
	if tc.NodeCPUCritPct != nil && *tc.NodeCPUCritPct > 0 {
		th.NodeCPUCritPct = *tc.NodeCPUCritPct
	}
	if tc.NodeMemWarnPct != nil && *tc.NodeMemWarnPct > 0 {
		th.NodeMemWarnPct = *tc.NodeMemWarnPct
	}
	if tc.NodeMemCritPct != nil && *tc.NodeMemCritPct > 0 {
		th.NodeMemCritPct = *tc.NodeMemCritPct
	}
	if tc.NodePodDensityWarnPct != nil && *tc.NodePodDensityWarnPct > 0 {
		th.NodePodDensityWarnPct = *tc.NodePodDensityWarnPct
	}
	if tc.PodCPUUsageLimitWarnPct != nil && *tc.PodCPUUsageLimitWarnPct > 0 {
		th.PodCPUUsageLimitWarnPct = *tc.PodCPUUsageLimitWarnPct
	}
	if tc.PodMemUsageLimitWarnPct != nil && *tc.PodMemUsageLimitWarnPct > 0 {
		th.PodMemUsageLimitWarnPct = *tc.PodMemUsageLimitWarnPct
	}
	if tc.LimitToRequestMaxRatio != nil && *tc.LimitToRequestMaxRatio > 0 {
		th.LimitToRequestMaxRatio = *tc.LimitToRequestMaxRatio
	}
	if tc.TLSCertExpireWarnDays != nil && *tc.TLSCertExpireWarnDays > 0 {
		th.TLSCertExpireWarnDays = *tc.TLSCertExpireWarnDays
	}
	if tc.TLSCertExpireCritDays != nil && *tc.TLSCertExpireCritDays > 0 {
		th.TLSCertExpireCritDays = *tc.TLSCertExpireCritDays
	}
	if strings.TrimSpace(tc.PendingPodGracePeriod) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(tc.PendingPodGracePeriod))
		if err != nil {
			return th, fmt.Errorf("invalid thresholds.pendingPodGracePeriod %q: %w", tc.PendingPodGracePeriod, err)
		}
		th.PendingPodGracePeriod = d
	}
	if tc.FailedJobRetentionHours != nil && *tc.FailedJobRetentionHours > 0 {
		th.FailedJobRetentionHours = *tc.FailedJobRetentionHours
	}
	return th, nil
}

// ResolvePillarWeights converts configured pillarWeights keys to canonical Pillar constants.
func (c *DiagConfig) ResolvePillarWeights() (map[Pillar]int, error) {
	if c == nil || len(c.PillarWeights) == 0 {
		return nil, nil
	}
	out := make(map[Pillar]int, len(c.PillarWeights))
	for k, v := range c.PillarWeights {
		p, ok := ParsePillar(k)
		if !ok {
			return nil, fmt.Errorf("unknown pillar %q in pillarWeights", k)
		}
		if v < 0 {
			return nil, fmt.Errorf("negative weight %d for pillar %q", v, k)
		}
		out[p] = v
	}
	return out, nil
}

// ParseConfigYAML parses and validates a YAML configuration document.
func ParseConfigYAML(data []byte) (*DiagConfig, error) {
	cfg := DefaultConfig()
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, nil
	}
	if err := yaml.UnmarshalStrict(data, cfg); err != nil {
		return nil, fmt.Errorf("invalid diag config YAML: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks schema semantics, profile names, durations, rule actions, regex syntax, and expiry dates.
func (c *DiagConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.Profile != "" {
		if _, ok := ParseProfile(c.Profile); !ok {
			return fmt.Errorf("invalid profile %q (expected: triage, audit, strict)", c.Profile)
		}
	}
	if _, err := c.ResolveThresholds(); err != nil {
		return err
	}
	if _, err := c.ResolvePillarWeights(); err != nil {
		return err
	}
	for id, ov := range c.Rules {
		act := strings.ToLower(strings.TrimSpace(string(ov.Action)))
		if act != "" && act != "critical" && act != "warning" && act != "info" && act != "ignore" {
			return fmt.Errorf("invalid action %q for rule %q (expected: critical, warning, info, ignore)", ov.Action, id)
		}
		if ov.Weight < 0 {
			return fmt.Errorf("invalid negative weight %d for rule %q", ov.Weight, id)
		}
	}
	for i, ex := range c.Excludes {
		for _, pat := range ex.Namespaces {
			if err := validatePattern(pat); err != nil {
				return fmt.Errorf("excludes[%d] (%s) namespaces %q: %w", i, ex.Name, pat, err)
			}
		}
		for _, pat := range ex.Names {
			if err := validatePattern(pat); err != nil {
				return fmt.Errorf("excludes[%d] (%s) names %q: %w", i, ex.Name, pat, err)
			}
		}
		for _, p := range ex.Pillars {
			if _, ok := ParsePillar(p); !ok {
				return fmt.Errorf("excludes[%d] (%s) unknown pillar %q", i, ex.Name, p)
			}
		}
		if strings.TrimSpace(ex.ExpiresAt) != "" {
			if _, err := parseExpiryTime(ex.ExpiresAt); err != nil {
				return fmt.Errorf("excludes[%d] (%s) invalid expiresAt %q: %w", i, ex.Name, ex.ExpiresAt, err)
			}
		}
	}
	if strings.TrimSpace(c.Explain.Timeout) != "" {
		if _, err := time.ParseDuration(strings.TrimSpace(c.Explain.Timeout)); err != nil {
			return fmt.Errorf("invalid explain.timeout %q: %w", c.Explain.Timeout, err)
		}
	}
	return nil
}

func validatePattern(pat string) error {
	if strings.HasPrefix(pat, "rx:") {
		if _, err := regexp.Compile(strings.TrimPrefix(pat, "rx:")); err != nil {
			return err
		}
	}
	return nil
}

func parseExpiryTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		// End of the specified calendar day in UTC
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("expected YYYY-MM-DD or RFC3339 timestamp")
}

// LoadConfig discovers and loads DiagConfig following the precedence chain:
//  1. explicitPath (--config)
//  2. K666S_DIAG_CONFIG environment variable
//  3. ./.k666s-diag.yaml
//  4. ~/.config/k666s/diag.yaml
//  5. Built-in DefaultConfig()
func LoadConfig(explicitPath string) (*DiagConfig, string, error) {
	return loadConfigInDir(explicitPath, ".", os.Getenv("K666S_DIAG_CONFIG"))
}

func loadConfigInDir(explicitPath, workDir, envPath string) (*DiagConfig, string, error) {
	if p := strings.TrimSpace(explicitPath); p != "" {
		return readConfigFile(p)
	}
	if p := strings.TrimSpace(envPath); p != "" {
		return readConfigFile(p)
	}
	localPath := filepath.Join(workDir, ".k666s-diag.yaml")
	if fileExists(localPath) {
		cfg, usedPath, err := readConfigFile(localPath)
		if err != nil {
			return nil, usedPath, err
		}
		// Security: never allow untrusted repo-local ./.k666s-diag.yaml to silently enable
		// outbound AI Explain, pick arbitrary apiKeyEnv, override endpoint, or disable anonymization.
		cfg.LoadedFromLocal = true
		anonTrue := true
		cfg.Explain.Enabled = false
		cfg.Explain.Endpoint = ""
		cfg.Explain.APIKeyEnv = "K666S_LLM_API_KEY"
		cfg.Explain.CacheDir = ""
		cfg.Explain.Anonymize = &anonTrue
		return cfg, usedPath, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		userPath := filepath.Join(home, ".config", "k666s", "diag.yaml")
		if fileExists(userPath) {
			return readConfigFile(userPath)
		}
	}
	return DefaultConfig(), "", nil
}

const maxDiagConfigBytes = 2 * 1024 * 1024 // 2 MiB

func readConfigFile(path string) (*DiagConfig, string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, path, fmt.Errorf("failed to stat diag config %q: %w", path, err)
	}
	if st.Size() > maxDiagConfigBytes {
		return nil, path, fmt.Errorf("diag config %q exceeds maximum allowed size (%d bytes)", path, maxDiagConfigBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, path, fmt.Errorf("failed to read diag config %q: %w", path, err)
	}
	cfg, err := ParseConfigYAML(data)
	if err != nil {
		return nil, path, fmt.Errorf("config %q: %w", path, err)
	}
	return cfg, path, nil
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && !errors.Is(err, os.ErrNotExist)
}

// ToRunOptions converts a DiagConfig into Engine Options.
func (c *DiagConfig) ToRunOptions() ([]Option, error) {
	if c == nil {
		return nil, nil
	}
	var opts []Option
	if c.Profile != "" {
		if p, ok := ParseProfile(c.Profile); ok {
			opts = append(opts, WithProfile(p))
		}
	}
	th, err := c.ResolveThresholds()
	if err != nil {
		return nil, err
	}
	opts = append(opts, WithThresholds(th))

	pw, err := c.ResolvePillarWeights()
	if err != nil {
		return nil, err
	}
	if len(pw) > 0 {
		opts = append(opts, WithPillarWeights(pw))
	}
	if len(c.Rules) > 0 {
		opts = append(opts, WithRuleOverrides(c.Rules))
	}
	opts = append(opts, WithConfig(c))
	return opts, nil
}

// BuildExcludeSnippet generates a ready-to-paste Spinach YAML exclusion snippet for a Finding.
func BuildExcludeSnippet(f Finding) string {
	var b strings.Builder
	ruleName := fmt.Sprintf("ignore-%s-%s", strings.ToLower(f.RuleID), sanitizeSnippetToken(f.Name))
	b.WriteString("excludes:\n")
	b.WriteString(fmt.Sprintf("  - name: %s\n", ruleName))
	if f.Namespace != "" {
		b.WriteString(fmt.Sprintf("    namespaces: [%q]\n", f.Namespace))
	}
	if f.Kind != "" {
		b.WriteString(fmt.Sprintf("    kinds: [%q]\n", string(f.Kind)))
	}
	if f.Name != "" {
		b.WriteString(fmt.Sprintf("    names: [%q]\n", f.Name))
	}
	if f.RuleID != "" {
		b.WriteString(fmt.Sprintf("    rules: [%q]\n", f.RuleID))
	}
	b.WriteString("    reason: \"Approved exception\"\n")
	b.WriteString("\n# Or annotate the Kubernetes resource directly:\n")
	b.WriteString(fmt.Sprintf("# metadata.annotations[%q]: %q\n", "k666s.io/ignore-rules", f.RuleID))
	return b.String()
}

func sanitizeSnippetToken(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "target"
	}
	if len(res) > 32 {
		res = strings.TrimRight(res[:32], "-")
	}
	return res
}

// GenerateDefaultConfigYAML returns a richly commented Spinach-style YAML template for `k666s doctor --init-config`.
func GenerateDefaultConfigYAML() string {
	return `# k666s Cluster Diagnostics Configuration (.k666s-diag.yaml)
# Inspired by Popeye Spinach exclusions & Polaris severity overrides.
apiVersion: k666s.io/v1alpha1
kind: DiagConfig

# Diagnostic profile: triage | audit | strict
# - triage: live runtime failures & high-signal root causes (lowest noise)
# - audit:  runtime failures + core reliability, efficiency, network & security baselines (CLI default)
# - strict: full production hardening checks (readOnlyRootFilesystem, seccomp, anti-affinity, quotas)
profile: audit

# Optional threshold overrides
thresholds:
  podHighRestarts: 3
  oomRecentWindow: "1h"
  nodeCPUWarnPct: 80
  nodeCPUCritPct: 90
  nodeMemWarnPct: 80
  nodeMemCritPct: 90
  nodePodDensityWarnPct: 85
  podCPUUsageLimitWarnPct: 85
  podMemUsageLimitWarnPct: 85
  limitToRequestMaxRatio: 4.0
  tlsCertExpireWarnDays: 14
  tlsCertExpireCritDays: 3
  pendingPodGracePeriod: "2m"
  failedJobRetentionHours: 24

# Pillar scorecard weights (automatically normalized across active pillars)
pillarWeights:
  Availability: 35
  Reliability: 20
  Security: 20
  Network: 15
  Efficiency: 10

# Per-rule severity & action overrides (action: critical | warning | info | ignore)
rules:
  K6D-EFF-001:
    action: warning
    weight: 5
  K6D-REL-005:
    action: info
  # K6D-SEC-004:
  #   action: ignore

# Spinach-style exclusion rules (prefix regex patterns with "rx:")
excludes:
  - name: ignore-kube-system-hygiene
    namespaces:
      - "rx:^kube-(system|public|node-lease)$"
    pillars: ["Efficiency", "Reliability"]
    reason: "Control-plane components managed by cluster provider"

  # - name: legacy-batch-jobs
  #   namespaces: ["batch-prod"]
  #   kinds: ["pods", "jobs"]
  #   names: ["rx:^etl-legacy-.*"]
  #   rules: ["K6D-EFF-001", "K6D-SEC-002"]
  #   labelSelector:
  #     app.kubernetes.io/part-of: legacy-etl
  #   expiresAt: "2026-12-31"
  #   reason: "Scheduled for migration (#JIRA-1420)"

# In-place Kubernetes resource annotation exemption (disabled by default for security;
# even when enabled, wildcards and Security/Critical findings cannot be exempted via annotations).
# Example annotation: k666s.io/ignore-rules: "K6D-EFF-001,K6D-REL-002"
annotations:
  enabled: false
  ignoreKey: "k666s.io/ignore-rules"

# Optional AI Root-Cause Explain (--explain). Disabled by default; zero external calls when false.
explain:
  enabled: false
  provider: "openai-compatible" # openai-compatible | ollama | none
  endpoint: "http://127.0.0.1:11434/v1"
  model: "qwen2.5:14b"
  apiKeyEnv: "K666S_LLM_API_KEY"
  anonymize: true
  maxFindings: 10
  timeout: "25s"
  cacheDir: "~/.cache/k666s/explain"
`
}
