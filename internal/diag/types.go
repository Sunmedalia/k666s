package diag

import (
	"fmt"
	"strings"
	"time"

	"k666s/internal/k8s"
)

// SchemaVersion identifies the serialized diagnostic report format version.
const SchemaVersion = "k666s.io/v1alpha1"

// Severity ranks diagnostic findings.
// Values Critical(0), Warning(1), Info(2) are preserved for backward compatibility.
type Severity int

const (
	SeverityCritical Severity = iota
	SeverityWarning
	SeverityInfo
	SeverityPass // Internal statistical use only; not included in active findings.
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityWarning:
		return "WARNING"
	case SeverityInfo:
		return "INFO"
	case SeverityPass:
		return "PASS"
	default:
		return "INFO"
	}
}

// ParseSeverity parses a case-insensitive severity string.
func ParseSeverity(raw string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "danger", "error":
		return SeverityCritical, true
	case "warning", "warn":
		return SeverityWarning, true
	case "info", "note", "low":
		return SeverityInfo, true
	case "pass", "ok":
		return SeverityPass, true
	default:
		return SeverityInfo, false
	}
}

// Pillar groups diagnostic rules into five operational health domains.
type Pillar string

const (
	PillarAvailability Pillar = "Availability"
	PillarReliability  Pillar = "Reliability"
	PillarEfficiency   Pillar = "Efficiency"
	PillarSecurity     Pillar = "Security"
	PillarNetwork      Pillar = "Network"
)

// AllPillars returns the five pillars in canonical display order.
func AllPillars() []Pillar {
	return []Pillar{
		PillarAvailability,
		PillarReliability,
		PillarEfficiency,
		PillarNetwork,
		PillarSecurity,
	}
}

// ParsePillar parses a case-insensitive pillar string.
func ParsePillar(raw string) (Pillar, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "availability", "avail":
		return PillarAvailability, true
	case "reliability", "rel":
		return PillarReliability, true
	case "efficiency", "eff":
		return PillarEfficiency, true
	case "security", "sec":
		return PillarSecurity, true
	case "network", "net":
		return PillarNetwork, true
	default:
		return "", false
	}
}

// Profile controls the breadth and strictness of rules evaluated during a run.
type Profile string

const (
	ProfileTriage Profile = "triage" // Live failures & high-signal root causes (low noise)
	ProfileAudit  Profile = "audit"  // Failures + core reliability/efficiency/network/security baselines
	ProfileStrict Profile = "strict" // Full strict production hardening baselines
)

// ParseProfile parses a case-insensitive profile name.
func ParseProfile(raw string) (Profile, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "triage", "fast":
		return ProfileTriage, true
	case "audit", "standard", "default":
		return ProfileAudit, true
	case "strict", "full":
		return ProfileStrict, true
	default:
		return "", false
	}
}

// ProfileRank returns an ordinal strictness level for comparing profiles.
func ProfileRank(p Profile) int {
	switch p {
	case ProfileTriage:
		return 1
	case ProfileAudit:
		return 2
	case ProfileStrict:
		return 3
	default:
		return 1
	}
}

// Thresholds holds configurable numeric thresholds for diagnostic checks.
type Thresholds struct {
	PodHighRestarts         int32
	OOMRecentWindow         time.Duration
	NodeCPUWarnPct          float64
	NodeCPUCritPct          float64
	NodeMemWarnPct          float64
	NodeMemCritPct          float64
	NodePodDensityWarnPct   float64
	PodCPUUsageLimitWarnPct float64
	PodMemUsageLimitWarnPct float64
	LimitToRequestMaxRatio  float64
	TLSCertExpireWarnDays   int
	TLSCertExpireCritDays   int
	PendingPodGracePeriod   time.Duration
	FailedJobRetentionHours int
}

// DefaultThresholds returns production-tuned default diagnostic thresholds.
func DefaultThresholds() Thresholds {
	return Thresholds{
		PodHighRestarts:         3,
		OOMRecentWindow:         time.Hour,
		NodeCPUWarnPct:          80,
		NodeCPUCritPct:          90,
		NodeMemWarnPct:          80,
		NodeMemCritPct:          90,
		NodePodDensityWarnPct:   85,
		PodCPUUsageLimitWarnPct: 85,
		PodMemUsageLimitWarnPct: 85,
		LimitToRequestMaxRatio:  4.0,
		TLSCertExpireWarnDays:   14,
		TLSCertExpireCritDays:   3,
		PendingPodGracePeriod:   2 * time.Minute,
		FailedJobRetentionHours: 24,
	}
}

// RuleAction defines the override policy for a rule (Polaris-style tri-state + critical).
type RuleAction string

const (
	RuleActionDefault  RuleAction = ""
	RuleActionCritical RuleAction = "critical"
	RuleActionWarning  RuleAction = "warning"
	RuleActionInfo     RuleAction = "info"
	RuleActionIgnore   RuleAction = "ignore"
)

// RuleOverride customizes a single rule's action/severity and weight.
type RuleOverride struct {
	Action RuleAction `json:"action,omitempty" yaml:"action,omitempty"`
	Weight int        `json:"weight,omitempty" yaml:"weight,omitempty"`
}

// AIExplanation stores an optional LLM-generated root-cause explanation.
type AIExplanation struct {
	Summary     string    `json:"summary"`
	Steps       []string  `json:"steps,omitempty"`
	Provider    string    `json:"provider"`
	Model       string    `json:"model"`
	Anonymized  bool      `json:"anonymized"`
	Cached      bool      `json:"cached,omitempty"`
	GeneratedAt time.Time `json:"generatedAt"`
}

// SuppressionMatch records why a finding was muted by config or resource annotation.
type SuppressionMatch struct {
	Source    string `json:"source"`             // "config" | "annotation" | "session"
	RuleName  string `json:"ruleName,omitempty"` // Exclusion rule name from config
	Reason    string `json:"reason,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	Expired   bool   `json:"expired,omitempty"` // True when expiresAt is in the past (no longer suppressing)
}

// Finding represents a single diagnosed issue with root cause, evidence, correlation chain, and remediation hint.
// All legacy exported fields are preserved for full backward compatibility.
type Finding struct {
	// Legacy compatible fields
	Severity   Severity         `json:"severityLevel"`
	Category   string           `json:"category"`
	Kind       k8s.ResourceKind `json:"kind"`
	Namespace  string           `json:"namespace,omitempty"`
	Name       string           `json:"name"`
	Title      string           `json:"title"`
	RootCause  string           `json:"rootCause"`
	Suggestion string           `json:"suggestion"`

	// Evolved engine fields
	RuleID      string            `json:"ruleId"`
	SeverityStr string            `json:"severity"`
	Pillar      Pillar            `json:"pillar"`
	Cluster     string            `json:"cluster,omitempty"`
	Container   string            `json:"container,omitempty"`
	Weight      int               `json:"weight"`
	Evidence    []string          `json:"evidence,omitempty"`
	Related     []k8s.ResourceRef `json:"related,omitempty"`
	GroupKey    string            `json:"groupKey,omitempty"`
	TUIHint     string            `json:"tuiHint,omitempty"`
	Labels      map[string]string `json:"-"`
	Annotations map[string]string `json:"-"`
	DocURL      string            `json:"docUrl,omitempty"`
	Explanation *AIExplanation    `json:"explanation,omitempty"`
	Suppressed  *SuppressionMatch `json:"suppressed,omitempty"`
}

// TargetID returns namespace/name or name for cluster-scoped resources.
func (f Finding) TargetID() string {
	if f.Namespace != "" {
		return f.Namespace + "/" + f.Name
	}
	return f.Name
}

// CheckStat records evaluated object counts for a rule/kind as the scorecard denominator.
type CheckStat struct {
	RuleID     string           `json:"ruleId"`
	Pillar     Pillar           `json:"pillar"`
	Kind       k8s.ResourceKind `json:"kind"`
	Evaluated  int              `json:"evaluated"`
	Passed     int              `json:"passed"`
	Critical   int              `json:"critical"`
	Warning    int              `json:"warning"`
	Info       int              `json:"info"`
	Suppressed int              `json:"suppressed"`
	Weight     int              `json:"weight"`
}

// PillarScore summarizes the health score and breakdown for a single Pillar.
type PillarScore struct {
	Pillar     Pillar `json:"pillar"`
	Score      int    `json:"score"`
	Grade      string `json:"grade"`
	Available  bool   `json:"available"`
	Weight     int    `json:"weight"`
	Evaluated  int    `json:"evaluated"`
	Critical   int    `json:"critical"`
	Warning    int    `json:"warning"`
	Info       int    `json:"info"`
	Suppressed int    `json:"suppressed"`
}

// KindScore summarizes the health score and counts for a single Kubernetes ResourceKind.
type KindScore struct {
	Kind       k8s.ResourceKind `json:"kind"`
	Score      int              `json:"score"`
	Grade      string           `json:"grade"`
	Evaluated  int              `json:"evaluated"`
	Critical   int              `json:"critical"`
	Warning    int              `json:"warning"`
	Info       int              `json:"info"`
	Suppressed int              `json:"suppressed"`
}

// CorrelationGroup clusters findings sharing a common root cause (e.g. a NotReady node or failing webhook).
type CorrelationGroup struct {
	GroupKey   string          `json:"groupKey"`
	Title      string          `json:"title"`
	Severity   Severity        `json:"severityLevel"`
	Pillar     Pillar          `json:"pillar"`
	RootTarget k8s.ResourceRef `json:"rootTarget"`
	Findings   []Finding       `json:"findings"`
	Count      int             `json:"count"`
}

// Scorecard captures weighted cluster health scoring (0-100) and A-F grading.
type Scorecard struct {
	Overall         int           `json:"overall"`
	Grade           string        `json:"grade"`
	Capped          bool          `json:"capped,omitempty"`
	CapReason       string        `json:"capReason,omitempty"`
	RuntimeScore    int           `json:"runtimeScore"`
	ComplianceScore int           `json:"complianceScore"`
	TotalEvaluated  int           `json:"totalEvaluated"`
	Pillars         []PillarScore `json:"pillars"`
	Kinds           []KindScore   `json:"kinds,omitempty"`
}

// Report aggregates all diagnostic findings, statistics, suppressions, and scorecard for a cluster.
type Report struct {
	// Legacy compatible fields
	Findings      []Finding `json:"findings"`
	CriticalCount int       `json:"criticalCount"`
	WarningCount  int       `json:"warningCount"`
	InfoCount     int       `json:"infoCount"`

	// Evolved engine fields
	SchemaVersion      string             `json:"schemaVersion"`
	GeneratedAt        time.Time          `json:"generatedAt"`
	Cluster            string             `json:"cluster,omitempty"`
	ServerVersion      string             `json:"serverVersion,omitempty"`
	Namespace          string             `json:"namespace,omitempty"`
	Profile            Profile            `json:"profile"`
	Scorecard          Scorecard          `json:"scorecard"`
	Stats              []CheckStat        `json:"stats,omitempty"`
	SuppressedFindings []Finding          `json:"suppressedFindings,omitempty"`
	SuppressedCount    int                `json:"suppressedCount"`
	Correlations       []CorrelationGroup `json:"correlations,omitempty"`
	Warnings           []string           `json:"warnings,omitempty"`
	SkippedRules       []string           `json:"skippedRules,omitempty"`
	ActiveRules        []RuleMeta         `json:"activeRules,omitempty"`
	DurationMs         int64              `json:"durationMs"`
	NodeCount          int                `json:"nodeCount"`
	ReadyNodeCount     int                `json:"readyNodeCount"`
	PodCount           int                `json:"podCount"`
	DeploymentCount    int                `json:"deploymentCount"`
	ServiceCount       int                `json:"serviceCount"`
}

// Summary returns a concise English status summary.
func (r *Report) Summary() string {
	if r == nil || len(r.Findings) == 0 {
		return "Cluster Healthy: no issues detected"
	}
	return fmt.Sprintf("Found %d issue(s) (Critical: %d, Warning: %d, Info: %d)", len(r.Findings), r.CriticalCount, r.WarningCount, r.InfoCount)
}

// Grade returns the A-F cluster grade from the scorecard (defaults to "A" when empty).
func (r *Report) Grade() string {
	if r == nil || r.Scorecard.Grade == "" {
		return "A"
	}
	return r.Scorecard.Grade
}

// Score returns the 0-100 overall cluster health score.
func (r *Report) Score() int {
	if r == nil {
		return 100
	}
	if r.Scorecard.Grade == "" && len(r.Findings) == 0 {
		return 100
	}
	return r.Scorecard.Overall
}
