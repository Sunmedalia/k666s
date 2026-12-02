package diag

import (
	"context"
	"sort"
	"strings"
	"sync"

	"k666s/internal/k8s"
)

// ResourceKey identifies a snapshot dataset required or optionally consumed by an Analyzer.
type ResourceKey string

const (
	ResNodes               ResourceKey = "nodes"
	ResNamespaces          ResourceKey = "namespaces"
	ResPods                ResourceKey = "pods"
	ResDeployments         ResourceKey = "deployments"
	ResStatefulSets        ResourceKey = "statefulsets"
	ResDaemonSets          ResourceKey = "daemonsets"
	ResReplicaSets         ResourceKey = "replicasets"
	ResJobs                ResourceKey = "jobs"
	ResCronJobs            ResourceKey = "cronjobs"
	ResServices            ResourceKey = "services"
	ResEndpoints           ResourceKey = "endpoints"
	ResEndpointSlices      ResourceKey = "endpointslices"
	ResIngresses           ResourceKey = "ingresses"
	ResIngressClasses      ResourceKey = "ingressclasses"
	ResNetworkPolicies     ResourceKey = "networkpolicies"
	ResPVCs                ResourceKey = "pvcs"
	ResPVs                 ResourceKey = "pvs"
	ResStorageClasses      ResourceKey = "storageclasses"
	ResHPAs                ResourceKey = "hpas"
	ResPDBs                ResourceKey = "pdbs"
	ResResourceQuotas      ResourceKey = "resourcequotas"
	ResLimitRanges         ResourceKey = "limitranges"
	ResConfigMaps          ResourceKey = "configmaps"
	ResSecrets             ResourceKey = "secrets"
	ResServiceAccounts     ResourceKey = "serviceaccounts"
	ResRoles               ResourceKey = "roles"
	ResClusterRoles        ResourceKey = "clusterroles"
	ResRoleBindings        ResourceKey = "rolebindings"
	ResClusterRoleBindings ResourceKey = "clusterrolebindings"
	ResMutatingWebhooks    ResourceKey = "mutatingwebhooks"
	ResValidatingWebhooks  ResourceKey = "validatingwebhooks"
	ResEvents              ResourceKey = "events"
	ResMetrics             ResourceKey = "metrics"
)

// RuleMeta describes the static contract of a built-in rule.
// Used for --list-rules, TUI Scorecard Active Rules, SARIF driver rules, and scoring.
type RuleMeta struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Pillar          Pillar        `json:"pillar"`
	DefaultSeverity Severity      `json:"defaultSeverity"`
	DefaultWeight   int           `json:"defaultWeight"`
	MinProfile      Profile       `json:"minProfile"`
	Description     string        `json:"description"`
	Remediation     string        `json:"remediation"`
	RequiredRes     []ResourceKey `json:"requiredResources,omitempty"`
}

// AnalyzerResult holds findings, check statistics, and non-fatal warnings produced by a single Analyzer.
type AnalyzerResult struct {
	Findings []Finding
	Stats    []CheckStat
	Warnings []string
}

// Analyzer is the pluggable diagnostic check contract (combining K8sGPT Analyzer & Popeye Linter).
type Analyzer interface {
	ID() string
	Description() string
	Rules() []RuleMeta
	RequiredResources() []ResourceKey
	OptionalResources() []ResourceKey
	Analyze(ctx context.Context, ac *AnalysisContext) (AnalyzerResult, error)
}

// Registry manages registered Analyzers and their rule metadata in a thread-safe manner.
type Registry struct {
	mu        sync.RWMutex
	analyzers map[string]Analyzer
	rules     map[string]RuleMeta
}

// NewRegistry creates an empty Analyzer registry.
func NewRegistry() *Registry {
	return &Registry{
		analyzers: make(map[string]Analyzer),
		rules:     make(map[string]RuleMeta),
	}
}

// Register adds or replaces an Analyzer and indexes all of its declared rules.
func (r *Registry) Register(a Analyzer) {
	if a == nil || a.ID() == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.analyzers[a.ID()] = a
	for _, rm := range a.Rules() {
		if rm.ID != "" {
			r.rules[rm.ID] = rm
		}
	}
}

// Get retrieves an Analyzer by its ID.
func (r *Registry) Get(id string) (Analyzer, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.analyzers[id]
	return a, ok
}

// All returns all registered Analyzers sorted deterministically by ID.
func (r *Registry) All() []Analyzer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Analyzer, 0, len(r.analyzers))
	for _, a := range r.analyzers {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID() < out[j].ID()
	})
	return out
}

// AllRules returns all registered rule metadata sorted by Rule ID.
func (r *Registry) AllRules() []RuleMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RuleMeta, 0, len(r.rules))
	for _, rm := range r.rules {
		out = append(out, rm)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// RuleByID looks up metadata for a specific rule ID.
func (r *Registry) RuleByID(id string) (RuleMeta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rm, ok := r.rules[id]
	return rm, ok
}

// AnalysisContext provides read-only indexed cluster state, rule toggles, and thresholds to Analyzers.
type AnalysisContext struct {
	Cluster    string
	Namespace  string
	Profile    Profile
	Thresholds Thresholds
	Index      *SnapshotIndex

	pillarFilter  map[Pillar]bool
	includeRules  map[string]bool
	excludeRules  map[string]bool
	ruleOverrides map[string]RuleOverride
	rulesByID     map[string]RuleMeta
	availRes      map[ResourceKey]bool
}

// HasResource reports whether the given resource dataset was collected and is available for inspection.
func (ac *AnalysisContext) HasResource(key ResourceKey) bool {
	if ac == nil || len(ac.availRes) == 0 {
		return true
	}
	return ac.availRes[key]
}

// IsRuleEnabled checks whether a rule should run given the active profile, pillar filter,
// include/exclude lists, rule overrides, and required resource availability.
func (ac *AnalysisContext) IsRuleEnabled(ruleID string) bool {
	if ac == nil {
		return true
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	if ac.excludeRules[id] {
		return false
	}
	if ov, ok := ac.ruleOverrides[id]; ok && ov.Action == RuleActionIgnore {
		return false
	}
	if len(ac.includeRules) > 0 {
		if !ac.includeRules[id] {
			return false
		}
		// Explicitly included rules bypass MinProfile gate, still check resource availability.
		if meta, ok := ac.rulesByID[id]; ok {
			for _, rk := range meta.RequiredRes {
				if !ac.HasResource(rk) {
					return false
				}
			}
		}
		return true
	}
	meta, ok := ac.rulesByID[id]
	if ok {
		if len(ac.pillarFilter) > 0 && !ac.pillarFilter[meta.Pillar] {
			return false
		}
		if ProfileRank(ac.Profile) < ProfileRank(meta.MinProfile) {
			return false
		}
		for _, rk := range meta.RequiredRes {
			if !ac.HasResource(rk) {
				return false
			}
		}
	}
	return true
}

// EffectiveSeverity returns the final severity for a rule after applying RuleOverrides.
func (ac *AnalysisContext) EffectiveSeverity(ruleID string, defaultSev Severity) Severity {
	if ac == nil {
		return defaultSev
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	if ov, ok := ac.ruleOverrides[id]; ok && ov.Action != RuleActionDefault {
		if parsed, ok := ParseSeverity(string(ov.Action)); ok {
			return parsed
		}
	}
	return defaultSev
}

// EffectiveWeight returns the final scoring weight for a rule after applying RuleOverrides.
func (ac *AnalysisContext) EffectiveWeight(ruleID string, defaultWeight int) int {
	if defaultWeight <= 0 {
		defaultWeight = 5
	}
	if ac == nil {
		return defaultWeight
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	if ov, ok := ac.ruleOverrides[id]; ok && ov.Weight > 0 {
		return ov.Weight
	}
	return defaultWeight
}

// NewFinding builds a Finding pre-populated with rule metadata, effective severity/weight, and cluster context.
func (ac *AnalysisContext) NewFinding(meta RuleMeta, sev Severity, category string, kind k8s.ResourceKind, ns, name string) Finding {
	effSev := ac.EffectiveSeverity(meta.ID, sev)
	effWeight := ac.EffectiveWeight(meta.ID, meta.DefaultWeight)
	return Finding{
		Severity:    effSev,
		SeverityStr: effSev.String(),
		Category:    category,
		Kind:        kind,
		Namespace:   ns,
		Name:        name,
		RuleID:      meta.ID,
		Pillar:      meta.Pillar,
		Cluster:     ac.Cluster,
		Weight:      effWeight,
	}
}

type statKey struct {
	ruleID string
	kind   k8s.ResourceKind
}

// statTracker accumulates per-rule, per-kind evaluated counts inside an Analyzer.
type statTracker struct {
	entries map[statKey]*CheckStat
}

func newStatTracker() *statTracker {
	return &statTracker{entries: make(map[statKey]*CheckStat)}
}

func (st *statTracker) eval(ac *AnalysisContext, meta RuleMeta, kind k8s.ResourceKind, n int) {
	if n <= 0 {
		return
	}
	k := statKey{ruleID: meta.ID, kind: kind}
	cs, ok := st.entries[k]
	if !ok {
		cs = &CheckStat{
			RuleID: meta.ID,
			Pillar: meta.Pillar,
			Kind:   kind,
			Weight: ac.EffectiveWeight(meta.ID, meta.DefaultWeight),
		}
		st.entries[k] = cs
	}
	cs.Evaluated += n
}

func (st *statTracker) finalize(findings []Finding) []CheckStat {
	for _, f := range findings {
		k := statKey{ruleID: f.RuleID, kind: f.Kind}
		cs, ok := st.entries[k]
		if !ok {
			cs = &CheckStat{
				RuleID:    f.RuleID,
				Pillar:    f.Pillar,
				Kind:      f.Kind,
				Evaluated: 1,
				Weight:    f.Weight,
			}
			st.entries[k] = cs
		}
		switch f.Severity {
		case SeverityCritical:
			cs.Critical++
		case SeverityWarning:
			cs.Warning++
		case SeverityInfo:
			cs.Info++
		}
	}
	out := make([]CheckStat, 0, len(st.entries))
	for _, cs := range st.entries {
		failed := cs.Critical + cs.Warning + cs.Info
		if cs.Evaluated < failed {
			cs.Evaluated = failed
		}
		cs.Passed = cs.Evaluated - failed
		out = append(out, *cs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}
