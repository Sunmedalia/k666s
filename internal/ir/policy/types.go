package policy

import (
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

// APIVersionV1Alpha1 is the canonical schema version for k666s IR policy manifests.
const APIVersionV1Alpha1 = "k666s.io/v1alpha1"

// SecurityRule defines a single data-driven control-plane security check.
type SecurityRule struct {
	APIVersion string       `json:"apiVersion" yaml:"apiVersion"`
	Kind       string       `json:"kind" yaml:"kind"`
	Metadata   RuleMetadata `json:"metadata" yaml:"metadata"`
	Spec       RuleSpec     `json:"spec" yaml:"spec"`
}

// RuleMetadata contains identity, severity, compliance mappings, and suppression redline flags.
type RuleMetadata struct {
	ID              string              `json:"id" yaml:"id"`
	Name            string              `json:"name" yaml:"name"`
	Title           string              `json:"title" yaml:"title"`
	Description     string              `json:"description,omitempty" yaml:"description,omitempty"`
	Category        string              `json:"category" yaml:"category"`
	Severity        string              `json:"severity" yaml:"severity"`
	Confidence      string              `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	MITRELabel      string              `json:"mitreLabel,omitempty" yaml:"mitreLabel,omitempty"`
	NonSuppressible bool                `json:"nonSuppressible,omitempty" yaml:"nonSuppressible,omitempty"`
	Frameworks      map[string][]string `json:"frameworks,omitempty" yaml:"frameworks,omitempty"`
}

// RuleSpec describes target resource kinds, match criteria, and remediation guidance.
type RuleSpec struct {
	Enabled              *bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Engine               string    `json:"engine,omitempty" yaml:"engine,omitempty"` // "", "declarative", "cel", or future "rego"
	TargetKinds          []string  `json:"targetKinds" yaml:"targetKinds"`
	SkipSystemPods       bool      `json:"skipSystemPods,omitempty" yaml:"skipSystemPods,omitempty"`
	SkipSystemNamespaces bool      `json:"skipSystemNamespaces,omitempty" yaml:"skipSystemNamespaces,omitempty"`
	Match                RuleMatch `json:"match" yaml:"match"`
	EvidenceTemplate     string    `json:"evidenceTemplate,omitempty" yaml:"evidenceTemplate,omitempty"`
	Remediation          string    `json:"remediation" yaml:"remediation"`
}

// IsEnabled returns true unless explicitly disabled in YAML.
func (r *SecurityRule) IsEnabled() bool {
	if r == nil {
		return false
	}
	if r.Spec.Enabled != nil {
		return *r.Spec.Enabled
	}
	return true
}

// EffectiveEngine returns the evaluator engine name for a rule.
func (r *SecurityRule) EffectiveEngine() string {
	if r == nil {
		return ""
	}
	if r.Spec.Engine != "" {
		return r.Spec.Engine
	}
	if r.Spec.Match.CEL != "" {
		return "cel"
	}
	return "declarative"
}

// RuleMatch specifies either a CEL expression or a declarative matcher tree.
type RuleMatch struct {
	CEL         string              `json:"cel,omitempty" yaml:"cel,omitempty"`
	Declarative *DeclarativeMatcher `json:"declarative,omitempty" yaml:"declarative,omitempty"`
}

// DeclarativeMatcher supports zero-code YAML predicates or built-in multi-object checks.
type DeclarativeMatcher struct {
	BuiltinCheck string                `json:"builtinCheck,omitempty" yaml:"builtinCheck,omitempty"`
	Field        string                `json:"field,omitempty" yaml:"field,omitempty"`
	Equals       any                   `json:"equals,omitempty" yaml:"equals,omitempty"`
	NotEquals    any                   `json:"notEquals,omitempty" yaml:"notEquals,omitempty"`
	Contains     string                `json:"contains,omitempty" yaml:"contains,omitempty"`
	Regex        string                `json:"regex,omitempty" yaml:"regex,omitempty"`
	In           []string              `json:"in,omitempty" yaml:"in,omitempty"`
	Exists       *bool                 `json:"exists,omitempty" yaml:"exists,omitempty"`
	AnyContainer *DeclarativeMatcher   `json:"anyContainer,omitempty" yaml:"anyContainer,omitempty"`
	AnyVolume    *DeclarativeMatcher   `json:"anyVolume,omitempty" yaml:"anyVolume,omitempty"`
	AllOf        []*DeclarativeMatcher `json:"allOf,omitempty" yaml:"allOf,omitempty"`
	AnyOf        []*DeclarativeMatcher `json:"anyOf,omitempty" yaml:"anyOf,omitempty"`
	Not          *DeclarativeMatcher   `json:"not,omitempty" yaml:"not,omitempty"`
}

// FrameworkSpec groups security rules into compliance controls (MITRE, NSA-CISA, CIS).
type FrameworkSpec struct {
	APIVersion string            `json:"apiVersion" yaml:"apiVersion"`
	Kind       string            `json:"kind" yaml:"kind"`
	Metadata   FrameworkMetadata `json:"metadata" yaml:"metadata"`
	Spec       FrameworkBody     `json:"spec" yaml:"spec"`
}

// FrameworkMetadata describes a compliance framework.
type FrameworkMetadata struct {
	ID          string `json:"id" yaml:"id"` // "mitre", "nsa", "cis"
	Name        string `json:"name" yaml:"name"`
	Version     string `json:"version" yaml:"version"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// FrameworkBody holds ordered control definitions.
type FrameworkBody struct {
	Controls []FrameworkControl `json:"controls" yaml:"controls"`
}

// FrameworkControl maps a framework control ID to one or more SecurityRule IDs.
type FrameworkControl struct {
	ID          string   `json:"id" yaml:"id"`
	Name        string   `json:"name" yaml:"name"`
	Weight      float64  `json:"weight,omitempty" yaml:"weight,omitempty"`
	RuleIDs     []string `json:"ruleIDs" yaml:"ruleIDs"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
}

// ExceptionPolicy suppresses findings for approved workloads, namespaces, or clusters.
// Rules marked nonSuppressible: true are immune to ExceptionPolicy suppression.
type ExceptionPolicy struct {
	APIVersion string            `json:"apiVersion" yaml:"apiVersion"`
	Kind       string            `json:"kind" yaml:"kind"`
	Metadata   ExceptionMetadata `json:"metadata" yaml:"metadata"`
	Spec       ExceptionSpec     `json:"spec" yaml:"spec"`
}

// ExceptionMetadata records governance metadata and optional expiration timestamp.
type ExceptionMetadata struct {
	Name      string `json:"name" yaml:"name"`
	Reason    string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Owner     string `json:"owner,omitempty" yaml:"owner,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty" yaml:"expiresAt,omitempty"` // RFC3339 UTC
}

// ExceptionSpec defines target selectors for an exception.
type ExceptionSpec struct {
	RuleIDs     []string          `json:"ruleIDs,omitempty" yaml:"ruleIDs,omitempty"`
	Clusters    []string          `json:"clusters,omitempty" yaml:"clusters,omitempty"`
	Namespaces  []string          `json:"namespaces,omitempty" yaml:"namespaces,omitempty"`
	Kinds       []string          `json:"kinds,omitempty" yaml:"kinds,omitempty"`
	Names       []string          `json:"names,omitempty" yaml:"names,omitempty"`
	NameRegex   string            `json:"nameRegex,omitempty" yaml:"nameRegex,omitempty"`
	MatchLabels map[string]string `json:"matchLabels,omitempty" yaml:"matchLabels,omitempty"`
}

// ControlScore reports pass/fail/excepted/skipped status for one framework control.
type ControlScore struct {
	ControlID string   `json:"controlID"`
	Name      string   `json:"name"`
	Status    string   `json:"status"` // "PASSED", "FAILED", "EXCEPTED", "SKIPPED"
	Failed    int      `json:"failedCount"`
	Excepted  int      `json:"exceptedCount"`
	RuleIDs   []string `json:"ruleIDs,omitempty"`
}

// FrameworkScore aggregates compliance metrics for a single framework.
type FrameworkScore struct {
	FrameworkID   string         `json:"frameworkID"`
	FrameworkName string         `json:"frameworkName"`
	Version       string         `json:"version,omitempty"`
	TotalControls int            `json:"totalControls"`
	Passed        int            `json:"passed"`
	Failed        int            `json:"failed"`
	Excepted      int            `json:"excepted"`
	Skipped       int            `json:"skipped,omitempty"`
	ScorePercent  float64        `json:"scorePercent"`
	Controls      []ControlScore `json:"controls,omitempty"`
}

// Finding is a policy engine evaluation finding ready for conversion into ir.IRFinding.
type Finding struct {
	RuleID        string
	Cluster       string
	Severity      string
	Confidence    string
	Category      string
	MITRE         string
	Frameworks    map[string][]string
	Kind          k8s.ResourceKind
	Namespace     string
	Name          string
	NodeName      string
	ContainerName string
	Title         string
	Evidence      string
	Remediation   string
	Timestamp     time.Time
	Suppressed    bool
	ExceptionName string
	Labels        map[string]string
}

// EvalOutput holds all findings, suppressed findings, compliance scores, and warnings from one snapshot evaluation.
type EvalOutput struct {
	Findings         []Finding
	Suppressed       []Finding
	Compliance       []FrameworkScore
	Warnings         []string
	EvaluatedObjects int
}

// EvalContext caches pre-indexed snapshot metadata shared across all rules during a single snapshot pass.
type EvalContext struct {
	Cluster            string
	RBACIndex          *rbac.IndexedRBAC
	RBACWhitelist      *rbac.Whitelist
	HighPrivSAs        map[string]string // "ns/sa" -> reason
	GroupHighPriv      map[string]string // implicit SA group -> reason
	SAAutoMount        map[string]bool   // "ns/sa" -> automount value
	RoleMap            map[string]rbacv1.Role
	ClusterRoleMap     map[string]rbacv1.ClusterRole
	NamespacesWithNP   map[string]bool
	ExposedNamespaces  map[string]bool
	MutatingByName     map[string]admissionv1.MutatingWebhookConfiguration
	ValidatingByName   map[string]admissionv1.ValidatingWebhookConfiguration
	HasValidAdmissionP bool
}

// EvalInput supplies both normalized JSON-like map data (for CEL/declarative/Rego)
// and typed Kubernetes objects (for fast-path built-in checks).
type EvalInput struct {
	Cluster          string
	Kind             string
	ResourceKind     k8s.ResourceKind
	Namespace        string
	Name             string
	NodeName         string
	Labels           map[string]string
	Annotations      map[string]string
	Timestamp        time.Time
	IsSystemNS       bool
	IsKnownSystemPod bool
	Object           map[string]any
	Raw              any
	Snapshot         *k8s.IRSnapshot
	Context          *EvalContext
}

// RuleMatchResult represents one matched violation produced by a PolicyEvaluator.
type RuleMatchResult struct {
	Matched       bool
	Severity      string
	Confidence    string
	MITRE         string
	Title         string
	Evidence      string
	Remediation   string
	ContainerName string
}

// PolicyEvaluator is the pluggable evaluation backend abstraction.
// Built-in implementations include DeclarativeEvaluator and CELEvaluator;
// enterprise OPA/Rego or custom evaluators can register by implementing this interface.
type PolicyEvaluator interface {
	Name() string
	Supports(rule *SecurityRule) bool
	Compile(rule *SecurityRule) error
	Evaluate(rule *SecurityRule, input *EvalInput) ([]RuleMatchResult, error)
}

// RuntimeSignaturePack defines data-driven Falco/Tracee-style runtime intrusion signatures.
type RuntimeSignaturePack struct {
	APIVersion string             `json:"apiVersion" yaml:"apiVersion"`
	Kind       string             `json:"kind" yaml:"kind"`
	Metadata   RuleMetadata       `json:"metadata" yaml:"metadata"`
	Spec       RuntimePackSpec    `json:"spec" yaml:"spec"`
}

// RuntimePackSpec configures risky ports, process trees, capabilities, and runtime patterns.
type RuntimePackSpec struct {
	RiskyPorts          map[int]string     `json:"riskyPorts,omitempty" yaml:"riskyPorts,omitempty"`
	IMDSIPs             []string           `json:"imdsIPs,omitempty" yaml:"imdsIPs,omitempty"`
	WebParentProcs      []string           `json:"webParentProcs,omitempty" yaml:"webParentProcs,omitempty"`
	ShellChildProcs     []string           `json:"shellChildProcs,omitempty" yaml:"shellChildProcs,omitempty"`
	SuspiciousEnvKeys   []string           `json:"suspiciousEnvKeys,omitempty" yaml:"suspiciousEnvKeys,omitempty"`
	BenignDeletedPaths  []string           `json:"benignDeletedPaths,omitempty" yaml:"benignDeletedPaths,omitempty"`
	HighRiskCaps        []string           `json:"highRiskCaps,omitempty" yaml:"highRiskCaps,omitempty"`
	FakeKernelThreadRe  string             `json:"fakeKernelThreadRegex,omitempty" yaml:"fakeKernelThreadRegex,omitempty"`
	CommandSignatures   []RuntimeSignature `json:"commandSignatures,omitempty" yaml:"commandSignatures,omitempty"`
}

// RuntimeSignature describes a regex-based runtime process or command intrusion pattern.
type RuntimeSignature struct {
	ID          string              `json:"id" yaml:"id"`
	Title       string              `json:"title" yaml:"title"`
	Pattern     string              `json:"pattern" yaml:"pattern"`
	Severity    string              `json:"severity" yaml:"severity"`
	Confidence  string              `json:"confidence,omitempty" yaml:"confidence,omitempty"`
	Category    string              `json:"category" yaml:"category"`
	MITRE       string              `json:"mitre" yaml:"mitre"`
	Frameworks  map[string][]string `json:"frameworks,omitempty" yaml:"frameworks,omitempty"`
	Remediation string              `json:"remediation,omitempty" yaml:"remediation,omitempty"`
}

// ValidationReport summarizes static validation of built-in and custom policy files.
type ValidationReport struct {
	RuleCount      int      `json:"ruleCount"`
	FrameworkCount int      `json:"frameworkCount"`
	ExceptionCount int      `json:"exceptionCount"`
	RuntimeSigCnt  int      `json:"runtimeSignatureCount"`
	Errors         []string `json:"errors,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// Valid returns true when validation produced zero errors.
func (v *ValidationReport) Valid() bool {
	return v != nil && len(v.Errors) == 0
}
