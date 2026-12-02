package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

// EvalOptions controls framework selection and suppressed finding visibility.
type EvalOptions struct {
	Frameworks        []string // e.g. ["mitre", "nsa", "cis"]; empty = all frameworks & all rules
	IncludeSuppressed bool
	Now               time.Time // optional clock override for deterministic expiration tests
}

type compiledException struct {
	policy    *ExceptionPolicy
	nameRe    *regexp.Regexp
	expiresAt time.Time
	hasExpiry bool
}

// Engine compiles and executes SecurityRules across pluggable PolicyEvaluators,
// applies ExceptionPolicies (enforcing NonSuppressible redlines), and computes compliance scores.
type Engine struct {
	mu              sync.RWMutex
	bundle          *Bundle
	evaluators      []PolicyEvaluator
	ruleEvaluator   map[string]PolicyEvaluator
	exceptions      []compiledException
	compileWarnings []string
}

var (
	defaultEngineOnce sync.Once
	defaultEngine     *Engine
	defaultEngineErr  error
)

// DefaultEngine returns a cached, concurrency-safe policy Engine initialized from the embedded library.
func DefaultEngine() (*Engine, error) {
	defaultEngineOnce.Do(func() {
		b, err := LoadBundle(LoadOptions{})
		if err != nil {
			defaultEngineErr = err
			return
		}
		defaultEngine, defaultEngineErr = NewEngine(b)
	})
	return defaultEngine, defaultEngineErr
}

// NewEngine creates and compiles a policy Engine from the provided Bundle.
func NewEngine(b *Bundle, extraEvaluators ...PolicyEvaluator) (*Engine, error) {
	if b == nil {
		return nil, fmt.Errorf("policy bundle is nil")
	}
	celEval, err := NewCELEvaluator()
	if err != nil {
		return nil, err
	}
	evals := []PolicyEvaluator{
		NewDeclarativeEvaluator(),
		celEval,
	}
	evals = append(evals, extraEvaluators...)

	eng := &Engine{
		bundle:        b,
		evaluators:    evals,
		ruleEvaluator: make(map[string]PolicyEvaluator, len(b.Rules)),
	}
	if err := eng.compileAll(); err != nil {
		return nil, err
	}
	return eng, nil
}

// RegisterEvaluator adds a custom PolicyEvaluator (for example, an OPA/Rego adapter) and recompiles rules.
func (e *Engine) RegisterEvaluator(ev PolicyEvaluator) error {
	if ev == nil {
		return fmt.Errorf("evaluator cannot be nil")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evaluators = append(e.evaluators, ev)
	return e.compileAllLocked()
}

// CompileWarnings returns non-fatal warnings encountered during compilation.
func (e *Engine) CompileWarnings() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, len(e.compileWarnings))
	copy(out, e.compileWarnings)
	return out
}

// Rules returns all loaded rules in deterministic ID order.
func (e *Engine) Rules() []*SecurityRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.bundle == nil {
		return nil
	}
	out := make([]*SecurityRule, len(e.bundle.Rules))
	copy(out, e.bundle.Rules)
	return out
}

// Frameworks returns all loaded compliance frameworks.
func (e *Engine) Frameworks() []*FrameworkSpec {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.bundle == nil {
		return nil
	}
	out := make([]*FrameworkSpec, len(e.bundle.Frameworks))
	copy(out, e.bundle.Frameworks)
	return out
}

func (e *Engine) compileAll() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.compileAllLocked()
}

func (e *Engine) compileAllLocked() error {
	e.ruleEvaluator = make(map[string]PolicyEvaluator, len(e.bundle.Rules))
	e.compileWarnings = nil

	for _, r := range e.bundle.Rules {
		if !r.IsEnabled() {
			continue
		}
		var chosen PolicyEvaluator
		for _, ev := range e.evaluators {
			if ev.Supports(r) {
				chosen = ev
				break
			}
		}
		if chosen == nil {
			return fmt.Errorf("no PolicyEvaluator registered for rule %s (engine=%q)", r.Metadata.ID, r.EffectiveEngine())
		}
		if err := chosen.Compile(r); err != nil {
			return err
		}
		e.ruleEvaluator[r.Metadata.ID] = chosen
	}

	e.exceptions = nil
	for _, ex := range e.bundle.Exceptions {
		ce := compiledException{policy: ex}
		if ex.Spec.NameRegex != "" {
			re, err := regexp.Compile(ex.Spec.NameRegex)
			if err != nil {
				return fmt.Errorf("compile exception %s nameRegex: %w", ex.Metadata.Name, err)
			}
			ce.nameRe = re
		}
		if ex.Metadata.ExpiresAt != "" {
			ts, err := time.Parse(time.RFC3339, ex.Metadata.ExpiresAt)
			if err != nil {
				return fmt.Errorf("parse exception %s expiresAt: %w", ex.Metadata.Name, err)
			}
			ce.expiresAt = ts
			ce.hasExpiry = true
		}
		e.exceptions = append(e.exceptions, ce)
	}
	return nil
}

// EvaluateSnapshot runs all active rules against a Kubernetes IRSnapshot, applies exceptions,
// and computes compliance scores for all selected frameworks.
func (e *Engine) EvaluateSnapshot(snap *k8s.IRSnapshot, opts EvalOptions) *EvalOutput {
	out := &EvalOutput{}
	if snap == nil || snap.ClusterSnapshot == nil {
		return out
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	fwFilter := make(map[string]bool)
	for _, f := range opts.Frameworks {
		id := normalizeFrameworkID(f)
		if id != "" {
			fwFilter[id] = true
		}
	}

	// Collect active rules and group by target kind
	rulesByKind := make(map[string][]*SecurityRule)
	activeRules := make(map[string]*SecurityRule)
	for _, r := range e.bundle.Rules {
		if !r.IsEnabled() {
			continue
		}
		if len(fwFilter) > 0 && !ruleMatchesFrameworkFilter(r, fwFilter) {
			continue
		}
		activeRules[r.Metadata.ID] = r
		for _, tk := range r.Spec.TargetKinds {
			rulesByKind[tk] = append(rulesByKind[tk], r)
		}
	}

	// Check expired exceptions once
	expiredWarned := make(map[string]bool)
	activeExceptions := make([]compiledException, 0, len(e.exceptions))
	for _, ce := range e.exceptions {
		if ce.hasExpiry && now.After(ce.expiresAt) {
			if !expiredWarned[ce.policy.Metadata.Name] {
				expiredWarned[ce.policy.Metadata.Name] = true
				out.Warnings = append(out.Warnings, fmt.Sprintf("ExceptionPolicy %q expired at %s and is no longer applied", ce.policy.Metadata.Name, ce.policy.Metadata.ExpiresAt))
			}
			continue
		}
		activeExceptions = append(activeExceptions, ce)
	}

	// Build shared pre-indexed context
	evalCtx := buildEvalContext(snap)

	// Build evaluation targets
	targets := collectEvalInputs(snap, evalCtx)
	out.EvaluatedObjects = len(targets)

	// Track per-rule failed/excepted counts for compliance scoring
	failedByRule := make(map[string]int)
	exceptedByRule := make(map[string]int)

	for i := range targets {
		inp := &targets[i]
		kindRules := rulesByKind[inp.Kind]
		if len(kindRules) == 0 {
			continue
		}
		for _, r := range kindRules {
			if r.Spec.SkipSystemNamespaces && inp.IsSystemNS {
				continue
			}
			if r.Spec.SkipSystemPods && inp.IsKnownSystemPod {
				continue
			}
			ev := e.ruleEvaluator[r.Metadata.ID]
			if ev == nil {
				continue
			}
			// Lazily materialize normalized JSON object map when needed by CEL or generic declarative matchers
			if inp.Object == nil && needsNormalizedObject(r) {
				inp.Object = toObjectMap(inp.Raw)
			}
			matches, err := ev.Evaluate(r, inp)
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("rule %s evaluation warning: %v", r.Metadata.ID, err))
				continue
			}
			for _, m := range matches {
				if !m.Matched {
					continue
				}
				f := buildFindingFromMatch(r, inp, m)
				if excName := matchException(activeExceptions, r, &f); excName != "" {
					f.Suppressed = true
					f.ExceptionName = excName
					exceptedByRule[r.Metadata.ID]++
					out.Suppressed = append(out.Suppressed, f)
					if opts.IncludeSuppressed {
						out.Findings = append(out.Findings, f)
					}
					continue
				}
				failedByRule[r.Metadata.ID]++
				out.Findings = append(out.Findings, f)
			}
		}
	}

	// Track resource kinds skipped due to RBAC 403 / collection warnings so unevaluated controls are NOT falsely marked PASSED.
	skippedKinds := detectSkippedTargetKinds(snap.Warnings)
	skippedRules := make(map[string]bool)
	for _, r := range e.bundle.Rules {
		if !r.IsEnabled() || len(r.Spec.TargetKinds) == 0 {
			continue
		}
		allTargetsSkipped := true
		for _, tk := range r.Spec.TargetKinds {
			if !skippedKinds[tk] {
				allTargetsSkipped = false
				break
			}
		}
		if allTargetsSkipped {
			skippedRules[r.Metadata.ID] = true
			continue
		}
		if r.Spec.Match.Declarative != nil && r.Spec.Match.Declarative.BuiltinCheck == "namespace_no_netpol" && skippedKinds["NetworkPolicy"] {
			skippedRules[r.Metadata.ID] = true
		}
	}

	// Compute compliance framework scores
	for _, fw := range e.bundle.Frameworks {
		id := normalizeFrameworkID(fw.Metadata.ID)
		if len(fwFilter) > 0 && !fwFilter[id] {
			continue
		}
		out.Compliance = append(out.Compliance, computeFrameworkScore(fw, failedByRule, exceptedByRule, skippedRules))
	}

	return out
}

func detectSkippedTargetKinds(warnings []string) map[string]bool {
	skipped := make(map[string]bool)
	resToKind := map[string]string{
		"pods":                           "Pod",
		"nodes":                          "Node",
		"namespaces":                     "Namespace",
		"cronjobs":                       "CronJob",
		"jobs":                           "Job",
		"daemonsets":                     "DaemonSet",
		"deployments":                    "Deployment",
		"statefulsets":                   "StatefulSet",
		"services":                       "Service",
		"ingresses":                      "Ingress",
		"networkpolicies":                "NetworkPolicy",
		"roles":                          "Role",
		"rolebindings":                   "RoleBinding",
		"clusterroles":                   "ClusterRole",
		"clusterrolebindings":            "ClusterRoleBinding",
		"mutatingwebhookconfigurations":  "MutatingWebhookConfiguration",
		"validatingwebhookconfigurations": "ValidatingWebhookConfiguration",
		"validatingadmissionpolicies":    "ValidatingAdmissionPolicy",
	}
	for _, w := range warnings {
		lw := strings.ToLower(strings.TrimSpace(w))
		if lw == "" {
			continue
		}
		if idx := strings.Index(lw, ":"); idx > 0 {
			prefix := strings.TrimSpace(lw[:idx])
			// Strip optional "[cluster] " prefix if present.
			if b := strings.LastIndex(prefix, "]"); b >= 0 {
				prefix = strings.TrimSpace(prefix[b+1:])
			}
			if kind, ok := resToKind[prefix]; ok {
				skipped[kind] = true
			}
		}
	}
	return skipped
}

func computeFrameworkScore(fw *FrameworkSpec, failedByRule, exceptedByRule map[string]int, skippedRules map[string]bool) FrameworkScore {
	score := FrameworkScore{
		FrameworkID:   strings.ToLower(fw.Metadata.ID),
		FrameworkName: fw.Metadata.Name,
		Version:       fw.Metadata.Version,
		TotalControls: len(fw.Spec.Controls),
	}
	var totalWeight, passedWeight float64
	for _, ctrl := range fw.Spec.Controls {
		w := ctrl.Weight
		if w <= 0 {
			w = 1.0
		}

		failCnt := 0
		excCnt := 0
		skipCnt := 0
		for _, rid := range ctrl.RuleIDs {
			failCnt += failedByRule[rid]
			excCnt += exceptedByRule[rid]
			if skippedRules[rid] {
				skipCnt++
			}
		}
		status := "PASSED"
		if failCnt > 0 {
			status = "FAILED"
			score.Failed++
			totalWeight += w
		} else if skipCnt > 0 && excCnt == 0 {
			// Do not falsely mark controls PASSED when underlying resources were unreadable (e.g. RBAC 403).
			status = "SKIPPED"
			score.Skipped++
		} else if excCnt > 0 {
			status = "EXCEPTED"
			score.Excepted++
			totalWeight += w
			passedWeight += w
		} else {
			score.Passed++
			totalWeight += w
			passedWeight += w
		}
		score.Controls = append(score.Controls, ControlScore{
			ControlID: ctrl.ID,
			Name:      ctrl.Name,
			Status:    status,
			Failed:    failCnt,
			Excepted:  excCnt,
			RuleIDs:   ctrl.RuleIDs,
		})
	}
	if totalWeight > 0 {
		score.ScorePercent = math.Round((passedWeight/totalWeight)*1000) / 10
	} else if score.Skipped > 0 {
		score.ScorePercent = 0.0
	} else {
		score.ScorePercent = 100.0
	}
	return score
}

func buildFindingFromMatch(r *SecurityRule, inp *EvalInput, m RuleMatchResult) Finding {
	sev := r.Metadata.Severity
	if m.Severity != "" {
		sev = m.Severity
	}
	mitre := r.Metadata.MITRELabel
	if m.MITRE != "" {
		mitre = m.MITRE
	}
	if mitre == "" && len(r.Metadata.Frameworks["mitre"]) > 0 {
		mitre = r.Metadata.Frameworks["mitre"][0]
	}
	title := r.Metadata.Title
	if m.Title != "" {
		title = m.Title
	}
	rem := r.Spec.Remediation
	if m.Remediation != "" {
		rem = m.Remediation
	}
	conf := r.Metadata.Confidence
	if m.Confidence != "" {
		conf = m.Confidence
	}
	if conf == "" {
		conf = "HIGH"
	}
	fwCopy := make(map[string][]string, len(r.Metadata.Frameworks))
	for k, v := range r.Metadata.Frameworks {
		cp := make([]string, len(v))
		copy(cp, v)
		fwCopy[k] = cp
	}
	return Finding{
		RuleID:        r.Metadata.ID,
		Cluster:       inp.Cluster,
		Severity:      strings.ToUpper(sev),
		Confidence:    strings.ToUpper(conf),
		Category:      r.Metadata.Category,
		MITRE:         mitre,
		Frameworks:    fwCopy,
		Kind:          inp.ResourceKind,
		Namespace:     inp.Namespace,
		Name:          inp.Name,
		NodeName:      inp.NodeName,
		ContainerName: m.ContainerName,
		Title:         title,
		Evidence:      m.Evidence,
		Remediation:   rem,
		Timestamp:     inp.Timestamp,
		Labels:        inp.Labels,
	}
}

func matchException(exceptions []compiledException, r *SecurityRule, f *Finding) string {
	// Hard security redline: nonSuppressible rules can NEVER be silenced by any ExceptionPolicy.
	if r.Metadata.NonSuppressible {
		return ""
	}
	for _, ce := range exceptions {
		spec := ce.policy.Spec
		if len(spec.RuleIDs) > 0 && !matchesListOrWildcard(spec.RuleIDs, r.Metadata.ID) {
			continue
		}
		if len(spec.Clusters) > 0 && !matchesListOrWildcard(spec.Clusters, f.Cluster) {
			continue
		}
		if len(spec.Namespaces) > 0 && !matchesListOrWildcard(spec.Namespaces, f.Namespace) {
			continue
		}
		if len(spec.Kinds) > 0 && !matchesKindList(spec.Kinds, f.Kind) {
			continue
		}
		if len(spec.Names) > 0 && !matchesListOrWildcard(spec.Names, f.Name) {
			continue
		}
		if ce.nameRe != nil && !ce.nameRe.MatchString(f.Name) {
			continue
		}
		if len(spec.MatchLabels) > 0 && !labelsMatchAll(f.Labels, spec.MatchLabels) {
			continue
		}
		return ce.policy.Metadata.Name
	}
	return ""
}

func matchesListOrWildcard(list []string, val string) bool {
	for _, item := range list {
		if item == "*" || strings.EqualFold(item, val) {
			return true
		}
	}
	return false
}

func matchesKindList(kinds []string, rk k8s.ResourceKind) bool {
	for _, k := range kinds {
		if k == "*" {
			return true
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == string(rk) || kl+"s" == string(rk) {
			return true
		}
	}
	return false
}

func labelsMatchAll(actual, required map[string]string) bool {
	if len(required) == 0 {
		return true
	}
	if len(actual) == 0 {
		return false
	}
	for k, v := range required {
		av, ok := actual[k]
		if !ok || (v != "*" && av != v) {
			return false
		}
	}
	return true
}

func needsNormalizedObject(r *SecurityRule) bool {
	if r.EffectiveEngine() == "cel" {
		return true
	}
	if r.Spec.Match.Declarative != nil && r.Spec.Match.Declarative.BuiltinCheck == "" {
		return true
	}
	return false
}

func toObjectMap(raw any) map[string]any {
	if raw == nil {
		return map[string]any{}
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return map[string]any{}
	}
	if m == nil {
		return map[string]any{}
	}
	return m
}

func buildEvalContext(snap *k8s.IRSnapshot) *EvalContext {
	rbacIdx := rbac.BuildIndex(rbac.InputFromIRSnapshot(snap))
	rbacWL := rbac.DefaultWhitelist()
	ctx := &EvalContext{
		Cluster:            snap.ClusterName,
		RBACIndex:          rbacIdx,
		RBACWhitelist:      rbacWL,
		HighPrivSAs:        make(map[string]string),
		GroupHighPriv:      make(map[string]string),
		SAAutoMount:        make(map[string]bool, len(snap.ServiceAccounts)),
		RoleMap:            make(map[string]rbacv1.Role, len(snap.Roles)),
		ClusterRoleMap:     make(map[string]rbacv1.ClusterRole, len(snap.ClusterRoles)),
		NamespacesWithNP:   make(map[string]bool),
		ExposedNamespaces:  make(map[string]bool),
		HasValidAdmissionP: len(snap.ValidatingAdmissionPolicies) > 0,
	}

	for _, sa := range snap.ServiceAccounts {
		if sa.AutomountServiceAccountToken != nil {
			ctx.SAAutoMount[sa.Namespace+"/"+sa.Name] = *sa.AutomountServiceAccountToken
		}
	}
	for _, r := range snap.Roles {
		ctx.RoleMap[r.Namespace+"/"+r.Name] = r
	}
	for _, cr := range snap.ClusterRoles {
		ctx.ClusterRoleMap[cr.Name] = cr
	}

	isImplicitSAGroup := func(g string) bool {
		return g == "system:serviceaccounts" || g == "system:authenticated" || strings.HasPrefix(g, "system:serviceaccounts:")
	}

	// Precompute high-privilege ServiceAccounts and implicit SA groups via authoritative internal/rbac engine.
	for _, crb := range snap.ClusterRoleBindings {
		if rbacWL.IsBindingExempt("ClusterRoleBinding", "", crb.Name) || isSystemRBACBinding("", crb.Name) {
			continue
		}
		sev, reasons, _, aggFrom := inspectUnifiedRBACRole(rbacIdx, "ClusterRole", "", crb.RoleRef.Name)
		if crb.RoleRef.Name == "cluster-admin" {
			sev = "CRITICAL"
			reasons = appendUniqueStr(reasons, "cluster-admin superuser")
		}
		if len(reasons) == 0 || sevRank(sev) > sevRank("HIGH") {
			continue
		}
		aggTag := ""
		if len(aggFrom) > 0 {
			aggTag = fmt.Sprintf(" [Aggregated<-%s]", strings.Join(aggFrom, ","))
		}
		desc := fmt.Sprintf("CRB/%s -> %s%s (%s)", crb.Name, crb.RoleRef.Name, aggTag, strings.Join(reasons, "; "))
		for _, sub := range crb.Subjects {
			if sub.Kind == rbacv1.ServiceAccountKind && sub.Namespace != "" && !k8s.IsSystemNamespace(sub.Namespace) {
				ctx.HighPrivSAs[sub.Namespace+"/"+sub.Name] = desc
			} else if sub.Kind == rbacv1.GroupKind && isImplicitSAGroup(sub.Name) {
				if _, exists := ctx.GroupHighPriv[sub.Name]; !exists {
					ctx.GroupHighPriv[sub.Name] = desc
				}
			}
		}
	}
	for _, rb := range snap.RoleBindings {
		if rbacWL.IsBindingExempt("RoleBinding", rb.Namespace, rb.Name) || isSystemRBACBinding(rb.Namespace, rb.Name) {
			continue
		}
		sev, reasons, _, aggFrom := inspectUnifiedRBACRole(rbacIdx, rb.RoleRef.Kind, rb.Namespace, rb.RoleRef.Name)
		if rb.RoleRef.Name == "cluster-admin" || rb.RoleRef.Name == "admin" {
			if sevRank("HIGH") < sevRank(sev) {
				sev = "HIGH"
			}
			reasons = appendUniqueStr(reasons, rb.RoleRef.Name+" namespace privilege")
		}
		if len(reasons) == 0 || sevRank(sev) > sevRank("HIGH") {
			continue
		}
		aggTag := ""
		if len(aggFrom) > 0 {
			aggTag = fmt.Sprintf(" [Aggregated<-%s]", strings.Join(aggFrom, ","))
		}
		desc := fmt.Sprintf("RB/%s/%s -> %s%s (%s)", rb.Namespace, rb.Name, rb.RoleRef.Name, aggTag, strings.Join(reasons, "; "))
		for _, sub := range rb.Subjects {
			if sub.Kind == rbacv1.ServiceAccountKind {
				sns := sub.Namespace
				if sns == "" {
					sns = rb.Namespace
				}
				if k8s.IsSystemNamespace(sns) {
					continue
				}
				if _, exists := ctx.HighPrivSAs[sns+"/"+sub.Name]; !exists {
					ctx.HighPrivSAs[sns+"/"+sub.Name] = desc
				}
			} else if sub.Kind == rbacv1.GroupKind && isImplicitSAGroup(sub.Name) {
				if _, exists := ctx.GroupHighPriv[sub.Name]; !exists {
					ctx.GroupHighPriv[sub.Name] = desc
				}
			}
		}
	}

	for _, np := range snap.NetworkPolicies {
		ctx.NamespacesWithNP[np.Namespace] = true
	}
	for _, svc := range snap.Services {
		if !k8s.IsSystemNamespace(svc.Namespace) && (svc.Spec.Type == corev1.ServiceTypeNodePort || svc.Spec.Type == corev1.ServiceTypeLoadBalancer) {
			ctx.ExposedNamespaces[svc.Namespace] = true
		}
	}
	for _, ing := range snap.Ingresses {
		if !k8s.IsSystemNamespace(ing.Namespace) {
			ctx.ExposedNamespaces[ing.Namespace] = true
		}
	}

	return ctx
}

func collectEvalInputs(snap *k8s.IRSnapshot, evalCtx *EvalContext) []EvalInput {
	cluster := snap.ClusterName
	var targets []EvalInput

	for i := range snap.Pods {
		p := &snap.Pods[i]
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		targets = append(targets, EvalInput{
			Cluster:          cluster,
			Kind:             "Pod",
			ResourceKind:     k8s.KindPods,
			Namespace:        p.Namespace,
			Name:             p.Name,
			NodeName:         p.Spec.NodeName,
			Labels:           p.Labels,
			Annotations:      p.Annotations,
			Timestamp:        p.CreationTimestamp.Time,
			IsSystemNS:       k8s.IsSystemNamespace(p.Namespace),
			IsKnownSystemPod: IsExpectedSystemPod(p),
			Raw:              p,
			Snapshot:         snap,
			Context:          evalCtx,
		})
	}

	for i := range snap.ClusterRoleBindings {
		crb := &snap.ClusterRoleBindings[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "ClusterRoleBinding",
			ResourceKind: k8s.KindClusterRoleBindings,
			Name:         crb.Name,
			Labels:       crb.Labels,
			Annotations:  crb.Annotations,
			Timestamp:    crb.CreationTimestamp.Time,
			Raw:          crb,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.RoleBindings {
		rb := &snap.RoleBindings[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "RoleBinding",
			ResourceKind: k8s.KindRoleBindings,
			Namespace:    rb.Namespace,
			Name:         rb.Name,
			Labels:       rb.Labels,
			Annotations:  rb.Annotations,
			Timestamp:    rb.CreationTimestamp.Time,
			IsSystemNS:   k8s.IsSystemNamespace(rb.Namespace),
			Raw:          rb,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.ClusterRoles {
		cr := &snap.ClusterRoles[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "ClusterRole",
			ResourceKind: k8s.KindClusterRoles,
			Name:         cr.Name,
			Labels:       cr.Labels,
			Annotations:  cr.Annotations,
			Timestamp:    cr.CreationTimestamp.Time,
			Raw:          cr,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.MutatingWebhooks {
		mwc := &snap.MutatingWebhooks[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "MutatingWebhook",
			ResourceKind: k8s.KindMutatingWebhooks,
			Name:         mwc.Name,
			Labels:       mwc.Labels,
			Annotations:  mwc.Annotations,
			Timestamp:    mwc.CreationTimestamp.Time,
			Raw:          mwc,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.ValidatingWebhooks {
		vwc := &snap.ValidatingWebhooks[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "ValidatingWebhook",
			ResourceKind: k8s.KindValidatingWebhooks,
			Name:         vwc.Name,
			Labels:       vwc.Labels,
			Annotations:  vwc.Annotations,
			Timestamp:    vwc.CreationTimestamp.Time,
			Raw:          vwc,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.CronJobs {
		cj := &snap.CronJobs[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "CronJob",
			ResourceKind: k8s.KindCronJobs,
			Namespace:    cj.Namespace,
			Name:         cj.Name,
			Labels:       cj.Labels,
			Annotations:  cj.Annotations,
			Timestamp:    cj.CreationTimestamp.Time,
			IsSystemNS:   k8s.IsSystemNamespace(cj.Namespace),
			Raw:          cj,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.DaemonSets {
		ds := &snap.DaemonSets[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "DaemonSet",
			ResourceKind: k8s.KindDaemonSets,
			Namespace:    ds.Namespace,
			Name:         ds.Name,
			Labels:       ds.Labels,
			Annotations:  ds.Annotations,
			Timestamp:    ds.CreationTimestamp.Time,
			IsSystemNS:   k8s.IsSystemNamespace(ds.Namespace),
			Raw:          ds,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.Services {
		svc := &snap.Services[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "Service",
			ResourceKind: k8s.KindServices,
			Namespace:    svc.Namespace,
			Name:         svc.Name,
			Labels:       svc.Labels,
			Annotations:  svc.Annotations,
			Timestamp:    svc.CreationTimestamp.Time,
			IsSystemNS:   k8s.IsSystemNamespace(svc.Namespace),
			Raw:          svc,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	for i := range snap.Ingresses {
		ing := &snap.Ingresses[i]
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "Ingress",
			ResourceKind: k8s.KindIngresses,
			Namespace:    ing.Namespace,
			Name:         ing.Name,
			Labels:       ing.Labels,
			Annotations:  ing.Annotations,
			Timestamp:    ing.CreationTimestamp.Time,
			IsSystemNS:   k8s.IsSystemNamespace(ing.Namespace),
			Raw:          ing,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	// Real Namespace objects (used for PSA checks + NetworkPolicy checks)
	seenNS := make(map[string]bool, len(snap.Namespaces))
	for i := range snap.Namespaces {
		nsObj := &snap.Namespaces[i]
		seenNS[nsObj.Name] = true
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "Namespace",
			ResourceKind: k8s.KindNamespaces,
			Namespace:    nsObj.Name,
			Name:         nsObj.Name,
			Labels:       nsObj.Labels,
			Annotations:  nsObj.Annotations,
			Timestamp:    nsObj.CreationTimestamp.Time,
			IsSystemNS:   k8s.IsSystemNamespace(nsObj.Name),
			Raw:          nsObj,
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	// Synthesize NamespaceExposure targets for exposed namespaces even if snap.Namespaces wasn't populated
	exposedNames := make([]string, 0, len(evalCtx.ExposedNamespaces))
	for ns := range evalCtx.ExposedNamespaces {
		exposedNames = append(exposedNames, ns)
	}
	sort.Strings(exposedNames)
	for _, ns := range exposedNames {
		targets = append(targets, EvalInput{
			Cluster:      cluster,
			Kind:         "NamespaceExposure",
			ResourceKind: k8s.KindNamespaces,
			Namespace:    ns,
			Name:         ns,
			IsSystemNS:   k8s.IsSystemNamespace(ns),
			Snapshot:     snap,
			Context:      evalCtx,
		})
	}

	return targets
}

func normalizeFrameworkID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "mitre", "mitre-attack", "attack":
		return "mitre"
	case "nsa", "nsa-cisa", "cisa":
		return "nsa"
	case "cis", "cis-k8s", "cis-k8s-1.8":
		return "cis"
	default:
		return s
	}
}

func ruleMatchesFrameworkFilter(r *SecurityRule, filter map[string]bool) bool {
	if len(filter) == 0 {
		return true
	}
	for fwKey, ctrls := range r.Metadata.Frameworks {
		if len(ctrls) > 0 && filter[normalizeFrameworkID(fwKey)] {
			return true
		}
	}
	return false
}
