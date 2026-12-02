package diag

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"k666s/internal/k8s"
)

// RunOptions configures a single diagnostic Engine run.
type RunOptions struct {
	Cluster         string
	Profile         Profile
	Pillars         []Pillar
	IncludeRules    []string
	ExcludeRules    []string
	RuleOverrides   map[string]RuleOverride
	Thresholds      Thresholds
	PillarWeights   map[Pillar]int
	MinSeverity     Severity
	HasMinSeverity  bool
	ShowSuppressed  bool
	Config          *DiagConfig
	SessionExcludes []ExcludeRule
	Now             time.Time
}

// Option mutates RunOptions when constructing or invoking an Engine.
type Option func(*RunOptions)

func WithCluster(cluster string) Option {
	return func(o *RunOptions) { o.Cluster = cluster }
}

func WithProfile(p Profile) Option {
	return func(o *RunOptions) {
		if p != "" {
			o.Profile = p
		}
	}
}

func WithPillars(pillars ...Pillar) Option {
	return func(o *RunOptions) { o.Pillars = append([]Pillar(nil), pillars...) }
}

func WithIncludeRules(ids ...string) Option {
	return func(o *RunOptions) { o.IncludeRules = append([]string(nil), ids...) }
}

func WithExcludeRules(ids ...string) Option {
	return func(o *RunOptions) { o.ExcludeRules = append([]string(nil), ids...) }
}

func WithRuleOverrides(ov map[string]RuleOverride) Option {
	return func(o *RunOptions) {
		if len(ov) == 0 {
			return
		}
		if o.RuleOverrides == nil {
			o.RuleOverrides = make(map[string]RuleOverride, len(ov))
		}
		for k, v := range ov {
			o.RuleOverrides[strings.ToUpper(strings.TrimSpace(k))] = v
		}
	}
}

func WithThresholds(th Thresholds) Option {
	return func(o *RunOptions) { o.Thresholds = th }
}

func WithPillarWeights(pw map[Pillar]int) Option {
	return func(o *RunOptions) {
		if len(pw) == 0 {
			return
		}
		o.PillarWeights = make(map[Pillar]int, len(pw))
		for k, v := range pw {
			o.PillarWeights[k] = v
		}
	}
}

func WithMinSeverity(sev Severity) Option {
	return func(o *RunOptions) {
		o.MinSeverity = sev
		o.HasMinSeverity = true
	}
}

func WithShowSuppressed(show bool) Option {
	return func(o *RunOptions) { o.ShowSuppressed = show }
}

func WithConfig(cfg *DiagConfig) Option {
	return func(o *RunOptions) { o.Config = cfg }
}

func WithSessionExcludes(excludes []ExcludeRule) Option {
	return func(o *RunOptions) { o.SessionExcludes = append([]ExcludeRule(nil), excludes...) }
}

func WithNow(now time.Time) Option {
	return func(o *RunOptions) { o.Now = now }
}

// DefaultRegistry returns a Registry pre-populated with all built-in k666s Analyzers.
func DefaultRegistry() *Registry {
	reg := NewRegistry()
	reg.Register(&nodeAnalyzer{})
	reg.Register(&podAnalyzer{})
	reg.Register(&workloadAnalyzer{})
	reg.Register(&storageAnalyzer{})
	reg.Register(&autoscaleAnalyzer{})
	reg.Register(&disruptionAnalyzer{})
	reg.Register(&webhookAnalyzer{})
	reg.Register(&efficiencyAnalyzer{})
	reg.Register(&quotaAnalyzer{})
	reg.Register(&networkAnalyzer{})
	reg.Register(&securityAnalyzer{})
	reg.Register(&rbacAnalyzer{})
	return reg
}

// Engine orchestrates concurrent Analyzer execution, panic isolation, post-processing, and scoring.
type Engine struct {
	registry *Registry
	baseOpts RunOptions
}

// NewEngine creates a diagnostic Engine using a custom Registry and base options.
func NewEngine(reg *Registry, opts ...Option) *Engine {
	if reg == nil {
		reg = DefaultRegistry()
	}
	ro := RunOptions{
		Profile:    ProfileAudit,
		Thresholds: DefaultThresholds(),
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&ro)
		}
	}
	return &Engine{
		registry: reg,
		baseOpts: ro,
	}
}

// DefaultEngine creates an Engine backed by DefaultRegistry().
func DefaultEngine(opts ...Option) *Engine {
	return NewEngine(DefaultRegistry(), opts...)
}

// Registry returns the underlying Analyzer registry for introspection (--list-rules, TUI Active Rules).
func (e *Engine) Registry() *Registry {
	return e.registry
}

func (e *Engine) effectiveOptions(opts ...Option) RunOptions {
	ro := e.baseOpts
	if ro.Profile == "" {
		ro.Profile = ProfileAudit
	}
	if ro.Thresholds.PodHighRestarts <= 0 {
		ro.Thresholds = DefaultThresholds()
	}
	if len(ro.RuleOverrides) > 0 {
		cp := make(map[string]RuleOverride, len(ro.RuleOverrides))
		for k, v := range ro.RuleOverrides {
			cp[k] = v
		}
		ro.RuleOverrides = cp
	}
	if len(ro.PillarWeights) > 0 {
		cp := make(map[Pillar]int, len(ro.PillarWeights))
		for k, v := range ro.PillarWeights {
			cp[k] = v
		}
		ro.PillarWeights = cp
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&ro)
		}
	}
	return ro
}

// Run executes all eligible Analyzers concurrently against a Tier 1 ClusterSnapshot.
func (e *Engine) Run(ctx context.Context, snap *k8s.ClusterSnapshot, opts ...Option) *Report {
	if snap == nil {
		return e.RunDiag(ctx, nil, opts...)
	}
	ro := e.effectiveOptions(opts...)
	return e.RunDiag(ctx, k8s.NewDiagSnapshotFromBase(snap, ro.Cluster), opts...)
}

// RunDiag executes all eligible Analyzers concurrently against a full or partial DiagSnapshot.
func (e *Engine) RunDiag(ctx context.Context, ds *k8s.DiagSnapshot, opts ...Option) *Report {
	start := time.Now()
	ro := e.effectiveOptions(opts...)

	rep := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   start,
		Cluster:       ro.Cluster,
		Profile:       ro.Profile,
	}
	if ds == nil {
		rep.Scorecard = ComputeScorecard(nil, nil, nil, ro.PillarWeights)
		return rep
	}
	if rep.Cluster == "" && ds.ClusterName != "" {
		rep.Cluster = ds.ClusterName
		ro.Cluster = ds.ClusterName
	}

	snap := ds.ClusterSnapshot
	if snap != nil {
		rep.ServerVersion = snap.ServerVersion
		rep.Namespace = snap.Namespace
		rep.NodeCount = len(snap.Nodes)
		for i := range snap.Nodes {
			if st, _ := k8s.NodeStatusSummary(&snap.Nodes[i]); strings.HasPrefix(st, "Ready") {
				rep.ReadyNodeCount++
			}
		}
		rep.PodCount = len(snap.Pods)
		rep.DeploymentCount = len(snap.Deployments)
		rep.ServiceCount = len(snap.Services)
		if len(snap.Warnings) > 0 {
			rep.Warnings = append(rep.Warnings, snap.Warnings...)
		}
	}
	if len(ds.DiagWarnings) > 0 {
		rep.Warnings = append(rep.Warnings, ds.DiagWarnings...)
	}

	idx := BuildDiagSnapshotIndex(ds)
	ac := e.buildContext(idx, ro)

	// Record active rules for transparency (--list-rules, SARIF driver, TUI Scorecard).
	allRules := e.registry.AllRules()
	for _, rm := range allRules {
		if ac.IsRuleEnabled(rm.ID) {
			rep.ActiveRules = append(rep.ActiveRules, rm)
		}
	}

	analyzers := e.registry.All()
	type runOut struct {
		analyzerID string
		res        AnalyzerResult
		err        error
		panicked   bool
		panicVal   any
	}
	results := make([]runOut, len(analyzers))

	if ctx == nil {
		ctx = context.Background()
	}

	var wg sync.WaitGroup
	for i, a := range analyzers {
		// Check required resources before dispatching.
		missing := missingResources(a.RequiredResources(), ac)
		if len(missing) > 0 {
			for _, rm := range a.Rules() {
				rep.SkippedRules = append(rep.SkippedRules, fmt.Sprintf("%s (missing: %s)", rm.ID, strings.Join(missing, ",")))
			}
			continue
		}

		// Skip analyzer if none of its declared rules are enabled.
		if len(a.Rules()) > 0 {
			anyEnabled := false
			for _, rm := range a.Rules() {
				if ac.IsRuleEnabled(rm.ID) {
					anyEnabled = true
					break
				}
			}
			if !anyEnabled {
				continue
			}
		}

		wg.Add(1)
		go func(slot int, an Analyzer) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					results[slot] = runOut{
						analyzerID: an.ID(),
						panicked:   true,
						panicVal:   r,
					}
				}
			}()
			if err := ctx.Err(); err != nil {
				results[slot] = runOut{analyzerID: an.ID(), err: err}
				return
			}
			res, err := an.Analyze(ctx, ac)
			results[slot] = runOut{
				analyzerID: an.ID(),
				res:        res,
				err:        err,
			}
		}(i, a)
	}
	wg.Wait()

	var allFindings []Finding
	var allStats []CheckStat
	for _, r := range results {
		if r.panicked {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("analyzer %q recovered from panic: %v", r.analyzerID, r.panicVal))
			continue
		}
		if r.err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("analyzer %q error: %v", r.analyzerID, r.err))
			continue
		}
		allFindings = append(allFindings, r.res.Findings...)
		allStats = append(allStats, r.res.Stats...)
		rep.Warnings = append(rep.Warnings, r.res.Warnings...)
	}

	// Normalize fields before correlation
	for i := range allFindings {
		if allFindings[i].SeverityStr == "" {
			allFindings[i].SeverityStr = allFindings[i].Severity.String()
		}
		if allFindings[i].Cluster == "" {
			allFindings[i].Cluster = ro.Cluster
		}
		if allFindings[i].Weight <= 0 {
			allFindings[i].Weight = ac.EffectiveWeight(allFindings[i].RuleID, 5)
		}
	}

	// Apply Spinach YAML exclusions, session mutes, and resource annotation exemptions.
	now := ro.Now
	if now.IsZero() {
		now = time.Now()
	}
	suppressor := NewSuppressor(ro.Config, ro.SessionExcludes, now)
	activeFindings, suppressedFindings, suppWarnings := suppressor.Filter(allFindings)
	if len(suppWarnings) > 0 {
		rep.Warnings = append(rep.Warnings, suppWarnings...)
	}

	// Cross-resource correlation & grouping on active unsuppressed findings.
	correlated, groups := correlateFindings(activeFindings, idx)

	// Compute Scorecard on full active unsuppressed findings BEFORE --min-severity display filter
	// so hiding warnings/info does not artificially inflate the cluster health grade.
	mergedStats := mergeStats(allStats)
	scorecard := ComputeScorecard(correlated, suppressedFindings, mergedStats, ro.PillarWeights)

	// Apply optional MinSeverity filter
	var filtered []Finding
	for _, f := range correlated {
		if ro.HasMinSeverity && f.Severity > ro.MinSeverity {
			continue
		}
		filtered = append(filtered, f)
	}

	sortFindings(filtered)
	sortFindings(suppressedFindings)

	for _, f := range filtered {
		switch f.Severity {
		case SeverityCritical:
			rep.CriticalCount++
		case SeverityWarning:
			rep.WarningCount++
		case SeverityInfo:
			rep.InfoCount++
		}
	}

	rep.Findings = filtered
	rep.SuppressedFindings = suppressedFindings
	rep.SuppressedCount = len(suppressedFindings)
	rep.Correlations = groups
	rep.Stats = mergedStats
	rep.Scorecard = scorecard
	rep.Warnings = dedupeStrings(rep.Warnings)
	rep.SkippedRules = dedupeStrings(rep.SkippedRules)
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep
}

func (e *Engine) buildContext(idx *SnapshotIndex, ro RunOptions) *AnalysisContext {
	ac := &AnalysisContext{
		Cluster:       ro.Cluster,
		Profile:       ro.Profile,
		Thresholds:    ro.Thresholds,
		Index:         idx,
		pillarFilter:  make(map[Pillar]bool),
		includeRules:  make(map[string]bool),
		excludeRules:  make(map[string]bool),
		ruleOverrides: make(map[string]RuleOverride),
		rulesByID:     make(map[string]RuleMeta),
		availRes:      resolveAvailableResources(idx),
	}
	if idx != nil && idx.Snap != nil {
		ac.Namespace = idx.Snap.Namespace
	}
	for _, p := range ro.Pillars {
		ac.pillarFilter[p] = true
	}
	for _, id := range ro.IncludeRules {
		if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" {
			ac.includeRules[norm] = true
		}
	}
	for _, id := range ro.ExcludeRules {
		if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" {
			ac.excludeRules[norm] = true
		}
	}
	for id, ov := range ro.RuleOverrides {
		ac.ruleOverrides[strings.ToUpper(strings.TrimSpace(id))] = ov
	}
	for _, rm := range e.registry.AllRules() {
		ac.rulesByID[strings.ToUpper(rm.ID)] = rm
	}
	return ac
}

func resolveAvailableResources(idx *SnapshotIndex) map[ResourceKey]bool {
	if idx == nil {
		return map[ResourceKey]bool{}
	}
	ds := idx.Diag
	if ds != nil && len(ds.CollectedResources) > 0 {
		avail := make(map[ResourceKey]bool, len(ds.CollectedResources))
		for k, state := range ds.CollectedResources {
			avail[ResourceKey(k)] = state == k8s.CollectionCollected
		}
		return avail
	}

	avail := defaultTier1Resources(idx.Snap)
	if ds != nil {
		if ds.Tier2Loaded {
			for _, rk := range []ResourceKey{
				ResNamespaces, ResReplicaSets, ResJobs, ResCronJobs,
				ResIngresses, ResIngressClasses, ResNetworkPolicies, ResEndpointSlices,
				ResPVCs, ResPVs, ResStorageClasses,
				ResHPAs, ResPDBs, ResResourceQuotas, ResLimitRanges,
				ResMutatingWebhooks, ResValidatingWebhooks,
				ResConfigMaps, ResSecrets,
			} {
				avail[rk] = true
			}
		} else {
			// Synthetic unit tests constructing DiagSnapshot directly without Tier2Loaded:
			// auto-enable any Tier 2 resource slice that was populated.
			if len(ds.Namespaces) > 0 {
				avail[ResNamespaces] = true
			}
			if len(ds.ReplicaSets) > 0 {
				avail[ResReplicaSets] = true
			}
			if len(ds.Jobs) > 0 {
				avail[ResJobs] = true
			}
			if len(ds.CronJobs) > 0 {
				avail[ResCronJobs] = true
			}
			if len(ds.Ingresses) > 0 {
				avail[ResIngresses] = true
			}
			if len(ds.IngressClasses) > 0 {
				avail[ResIngressClasses] = true
			}
			if len(ds.NetworkPolicies) > 0 {
				avail[ResNetworkPolicies] = true
			}
			if len(ds.EndpointSlices) > 0 {
				avail[ResEndpointSlices] = true
			}
			if len(ds.PVCs) > 0 {
				avail[ResPVCs] = true
			}
			if len(ds.PVs) > 0 {
				avail[ResPVs] = true
			}
			if len(ds.StorageClasses) > 0 {
				avail[ResStorageClasses] = true
			}
			if len(ds.HPAs) > 0 {
				avail[ResHPAs] = true
			}
			if len(ds.PDBs) > 0 {
				avail[ResPDBs] = true
			}
			if len(ds.ResourceQuotas) > 0 {
				avail[ResResourceQuotas] = true
			}
			if len(ds.LimitRanges) > 0 {
				avail[ResLimitRanges] = true
			}
			if len(ds.MutatingWebhooks) > 0 {
				avail[ResMutatingWebhooks] = true
			}
			if len(ds.ValidatingWebhooks) > 0 {
				avail[ResValidatingWebhooks] = true
			}
			if len(ds.ConfigMaps) > 0 {
				avail[ResConfigMaps] = true
			}
			if len(ds.Secrets) > 0 {
				avail[ResSecrets] = true
			}
		}
	}
	return avail
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := make([]string, 0, len(in))
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func defaultTier1Resources(snap *k8s.ClusterSnapshot) map[ResourceKey]bool {
	avail := map[ResourceKey]bool{
		ResNodes:               true,
		ResPods:                true,
		ResDeployments:         true,
		ResStatefulSets:        true,
		ResDaemonSets:          true,
		ResServices:            true,
		ResEndpoints:           true,
		ResEvents:              true,
		ResServiceAccounts:     true,
		ResRoles:               true,
		ResClusterRoles:        true,
		ResRoleBindings:        true,
		ResClusterRoleBindings: true,
	}
	if snap != nil {
		if snap.HasMetrics || len(snap.NodeMetrics) > 0 || len(snap.PodMetrics) > 0 {
			avail[ResMetrics] = true
		}
		// Detect RBAC-skipped warnings from FetchSnapshot so analyzers don't produce false positives.
		for _, w := range snap.Warnings {
			lw := strings.ToLower(w)
			if !strings.Contains(lw, "skipped (rbac forbidden)") {
				continue
			}
			if idx := strings.Index(lw, ":"); idx > 0 {
				resName := strings.TrimSpace(lw[:idx])
				avail[ResourceKey(resName)] = false
			}
		}
	}
	return avail
}

func missingResources(required []ResourceKey, ac *AnalysisContext) []string {
	var missing []string
	for _, rk := range required {
		if !ac.HasResource(rk) {
			missing = append(missing, string(rk))
		}
	}
	return missing
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity < findings[j].Severity
		}
		if findings[i].Pillar != findings[j].Pillar {
			return findings[i].Pillar < findings[j].Pillar
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].TargetID() != findings[j].TargetID() {
			return findings[i].TargetID() < findings[j].TargetID()
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Container != findings[j].Container {
			return findings[i].Container < findings[j].Container
		}
		return findings[i].Title < findings[j].Title
	})
}

func mergeStats(stats []CheckStat) []CheckStat {
	if len(stats) == 0 {
		return nil
	}
	byKey := make(map[statKey]*CheckStat, len(stats))
	for _, s := range stats {
		k := statKey{ruleID: s.RuleID, kind: s.Kind}
		if ex, ok := byKey[k]; ok {
			ex.Evaluated += s.Evaluated
			ex.Passed += s.Passed
			ex.Critical += s.Critical
			ex.Warning += s.Warning
			ex.Info += s.Info
			ex.Suppressed += s.Suppressed
		} else {
			cp := s
			byKey[k] = &cp
		}
	}
	out := make([]CheckStat, 0, len(byKey))
	for _, s := range byKey {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// Analyze inspects a ClusterSnapshot with the default Triage profile for full backward compatibility.
func Analyze(snap *k8s.ClusterSnapshot) *Report {
	return DefaultEngine(WithProfile(ProfileTriage)).Run(context.Background(), snap)
}
