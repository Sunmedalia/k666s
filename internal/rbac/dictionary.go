package rbac

import (
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// SubjectRiskSummary aggregates all deduplicated risk dictionary hits across a subject's effective rules.
type SubjectRiskSummary struct {
	Subject         CanonicalSubject `json:"subject"`
	Matches         []RiskMatch      `json:"matches"`
	HighestSeverity Severity         `json:"highestSeverity"`
	MaxBaseScore    int              `json:"maxBaseScore"`
	ClusterScoped   bool             `json:"clusterScoped"`
	TouchesKubeSys  bool             `json:"touchesKubeSystem"`
	Namespaces      []string         `json:"namespaces,omitempty"`
	OnlyNamedRes    bool             `json:"onlyNamedResources"`
	HasAnyRules     bool             `json:"hasAnyRules"`
	RuleCount       int              `json:"ruleCount"`
	ImplicitGroups  []string         `json:"implicitGroups,omitempty"`
	AggregatedRoles []string         `json:"aggregatedRoles,omitempty"`
}

// EvaluateSubjectRisks inspects all effective rules for a principal (including implicit groups for SAs)
// and computes a unified risk summary using the 16-category RBAC dictionary.
func EvaluateSubjectRisks(idx *IndexedRBAC, sub CanonicalSubject, includeImplicit bool) SubjectRiskSummary {
	sum := SubjectRiskSummary{
		Subject:         sub,
		HighestSeverity: SeverityInfo,
	}
	if idx == nil {
		return sum
	}
	eff := idx.EffectiveRulesForSubject(sub, includeImplicit)
	sum.RuleCount = len(eff)
	sum.HasAnyRules = len(eff) > 0

	nsSet := make(map[string]bool)
	impSet := make(map[string]bool)
	aggSet := make(map[string]bool)

	// Group PolicyRules by scope so composite rules like CSR (create + approve + signers) are evaluated together.
	var clusterRules []rbacv1.PolicyRule
	nsRules := make(map[string][]rbacv1.PolicyRule)

	allRiskyAreNamed := true
	hasAnyRiskyRule := false

	for _, er := range eff {
		if er.ImplicitViaGroup != "" {
			impSet[er.ImplicitViaGroup] = true
		}
		if er.AggregatedFrom != "" {
			aggSet[er.AggregatedFrom] = true
		}
		if er.ScopeNS == "*" {
			sum.ClusterScoped = true
			clusterRules = append(clusterRules, er.Rule)
		} else {
			nsSet[er.ScopeNS] = true
			if er.ScopeNS == "kube-system" {
				sum.TouchesKubeSys = true
			}
			nsRules[er.ScopeNS] = append(nsRules[er.ScopeNS], er.Rule)
		}
		if len(er.RiskMatches) > 0 {
			hasAnyRiskyRule = true
			if len(er.Rule.ResourceNames) == 0 {
				allRiskyAreNamed = false
			}
		}
	}

	byID := make(map[string]RiskMatch)
	mergeMatches := func(ms []RiskMatch) {
		for _, m := range ms {
			if prev, ok := byID[m.RuleID]; !ok || m.Severity < prev.Severity || m.BaseScore > prev.BaseScore {
				byID[m.RuleID] = m
			}
		}
	}
	if len(clusterRules) > 0 {
		mergeMatches(ClassifyRuleSet(clusterRules, true))
	}
	for _, rlist := range nsRules {
		mergeMatches(ClassifyRuleSet(rlist, false))
	}

	// Cloud IAM spillover check (RBAC-016) for ServiceAccounts
	if sub.Kind == rbacv1.ServiceAccountKind {
		if sa, ok := idx.ServiceAccount[sub.Namespace+"/"+sub.Name]; ok {
			if clouds := DetectCloudIAMAnnotations(sa.Annotations); len(clouds) > 0 {
				def, _ := LookupRiskRule("RBAC-016")
				parts := make([]string, 0, len(clouds))
				for _, c := range clouds {
					parts = append(parts, c.Provider+":"+c.Identity)
				}
				mergeMatches([]RiskMatch{{
					RuleID:    def.ID,
					Category:  def.Category,
					Title:     def.Title,
					Severity:  def.Severity,
					BaseScore: def.BaseScore,
					Weight:    def.DefaultWeight,
					MITRE:     def.MITRE,
					Evidence:  strings.Join(parts, "; "),
				}})
			}
		}
	}

	for _, def := range RiskDictionary {
		if m, ok := byID[def.ID]; ok {
			sum.Matches = append(sum.Matches, m)
		}
	}
	sum.HighestSeverity = HighestSeverity(sum.Matches)
	sum.MaxBaseScore = MaxBaseScore(sum.Matches, sum.HasAnyRules)
	sum.OnlyNamedRes = hasAnyRiskyRule && allRiskyAreNamed

	for ns := range nsSet {
		sum.Namespaces = append(sum.Namespaces, ns)
	}
	sort.Strings(sum.Namespaces)
	for g := range impSet {
		sum.ImplicitGroups = append(sum.ImplicitGroups, g)
	}
	sort.Strings(sum.ImplicitGroups)
	for a := range aggSet {
		sum.AggregatedRoles = append(sum.AggregatedRoles, a)
	}
	sort.Strings(sum.AggregatedRoles)
	return sum
}

// RoleRiskSummary summarizes dictionary hits for a Role or ClusterRole.
type RoleRiskSummary struct {
	Kind              string      `json:"kind"`
	Namespace         string      `json:"namespace,omitempty"`
	Name              string      `json:"name"`
	Matches           []RiskMatch `json:"matches"`
	HighestSeverity   Severity    `json:"highestSeverity"`
	MaxBaseScore      int         `json:"maxBaseScore"`
	ContributingRoles []string    `json:"contributingRoles,omitempty"`
}

// EvaluateClusterRoleRisks evaluates a ClusterRole (including expanded aggregated rules).
func EvaluateClusterRoleRisks(idx *IndexedRBAC, name string) RoleRiskSummary {
	out := RoleRiskSummary{
		Kind:            "ClusterRole",
		Name:            name,
		HighestSeverity: SeverityInfo,
	}
	if idx == nil {
		return out
	}
	exp, ok := idx.ExpandedCRs[name]
	if !ok {
		if name == "cluster-admin" {
			def, _ := LookupRiskRule("RBAC-001")
			out.Matches = []RiskMatch{{
				RuleID:    def.ID,
				Category:  def.Category,
				Title:     def.Title,
				Severity:  SeverityCritical,
				BaseScore: 55,
				Weight:    1,
				MITRE:     def.MITRE,
				Evidence:  "built-in cluster-admin superuser",
			}}
			out.HighestSeverity = SeverityCritical
			out.MaxBaseScore = 55
		}
		return out
	}
	raw := make([]rbacv1.PolicyRule, 0, len(exp.Rules))
	for _, ar := range exp.Rules {
		raw = append(raw, ar.Rule)
	}
	out.ContributingRoles = append([]string(nil), exp.ContributingRoles...)
	out.Matches = ClassifyRuleSet(raw, true)
	out.HighestSeverity = HighestSeverity(out.Matches)
	out.MaxBaseScore = MaxBaseScore(out.Matches, len(raw) > 0)
	return out
}

// EvaluateRoleRisks evaluates a namespaced Role.
func EvaluateRoleRisks(idx *IndexedRBAC, ns, name string) RoleRiskSummary {
	out := RoleRiskSummary{
		Kind:            "Role",
		Namespace:       ns,
		Name:            name,
		HighestSeverity: SeverityInfo,
	}
	if idx == nil {
		return out
	}
	r, ok := idx.Roles[ns+"/"+name]
	if !ok {
		return out
	}
	out.Matches = ClassifyRuleSet(r.Rules, false)
	out.HighestSeverity = HighestSeverity(out.Matches)
	out.MaxBaseScore = MaxBaseScore(out.Matches, len(r.Rules) > 0)
	return out
}
