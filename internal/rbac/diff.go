package rbac

import (
	"fmt"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// PolicyChange records an added, removed, or modified Binding or Role between two RBAC snapshots.
type PolicyChange struct {
	Kind       string `json:"kind"` // RoleBinding, ClusterRoleBinding, Role, ClusterRole
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	ChangeType string `json:"changeType"` // ADDED, REMOVED, MODIFIED
	Detail     string `json:"detail"`
}

// SubjectScoreDelta records a change in a principal's 0-100 joint risk score.
type SubjectScoreDelta struct {
	Subject  SubjectKey `json:"subject"`
	Before   int        `json:"before"`
	After    int        `json:"after"`
	Delta    int        `json:"delta"`
}

// RBACDiff captures both Layer-1 (RBAC Binding/Role drift) and Layer-2 (Attack Path Graph delta).
type RBACDiff struct {
	BaselineLabel    string              `json:"baselineLabel"`
	TargetLabel      string              `json:"targetLabel"`
	AppliedManifests []string            `json:"appliedManifests,omitempty"`
	PolicyChanges    []PolicyChange      `json:"policyChanges"`
	AddedPaths       []*AttackPath       `json:"addedPaths"`
	RemovedPaths     []*AttackPath       `json:"removedPaths"`
	ScoreDeltas      []SubjectScoreDelta `json:"scoreDeltas,omitempty"`
	BeforeTotalPaths int                 `json:"beforeTotalPaths"`
	AfterTotalPaths  int                 `json:"afterTotalPaths"`
	CriticalDelta    int                 `json:"criticalDelta"`
	HighDelta        int                 `json:"highDelta"`
}

// HasNewAttackPaths reports whether the target state introduces any new attack path not present in baseline.
func (d *RBACDiff) HasNewAttackPaths() bool {
	return d != nil && len(d.AddedPaths) > 0
}

// Summary returns a concise one-line status string for CLI and CI outputs.
func (d *RBACDiff) Summary() string {
	if d == nil {
		return "No diff computed"
	}
	return fmt.Sprintf("Policy changes: %d | Attack paths: %d -> %d (+%d added, -%d eliminated) | Critical delta: %+d",
		len(d.PolicyChanges), d.BeforeTotalPaths, d.AfterTotalPaths, len(d.AddedPaths), len(d.RemovedPaths), d.CriticalDelta)
}

// DiffInputs compares baseline vs target across both RBAC object definitions and recomputed AttackGraphs.
func DiffInputs(baseline, target *RBACInput, baselineLabel, targetLabel string, opts AnalyzeOptions) *RBACDiff {
	baseRep := Analyze(baseline, opts)
	targRep := Analyze(target, opts)

	diff := &RBACDiff{
		BaselineLabel:    baselineLabel,
		TargetLabel:      targetLabel,
		BeforeTotalPaths: len(baseRep.Paths),
		AfterTotalPaths:  len(targRep.Paths),
		CriticalDelta:    targRep.CriticalPaths - baseRep.CriticalPaths,
		HighDelta:        targRep.HighPaths - baseRep.HighPaths,
	}

	// Layer 1: Policy-level Binding & Role Drift
	diff.PolicyChanges = append(diff.PolicyChanges, diffBindingsAndRoles(baseline, target)...)

	// Layer 2: Graph Attack Path Delta (compare by canonical node signature)
	baseSig := make(map[string]*AttackPath, len(baseRep.Paths))
	for _, p := range baseRep.Paths {
		baseSig[p.Signature()] = p
	}
	targSig := make(map[string]*AttackPath, len(targRep.Paths))
	for _, p := range targRep.Paths {
		targSig[p.Signature()] = p
	}

	for sig, p := range targSig {
		if _, existed := baseSig[sig]; !existed {
			diff.AddedPaths = append(diff.AddedPaths, p)
		}
	}
	for sig, p := range baseSig {
		if _, stillThere := targSig[sig]; !stillThere {
			diff.RemovedPaths = append(diff.RemovedPaths, p)
		}
	}
	sort.SliceStable(diff.AddedPaths, func(i, j int) bool {
		if diff.AddedPaths[i].Severity != diff.AddedPaths[j].Severity {
			return diff.AddedPaths[i].Severity < diff.AddedPaths[j].Severity
		}
		return diff.AddedPaths[i].Score > diff.AddedPaths[j].Score
	})
	sort.SliceStable(diff.RemovedPaths, func(i, j int) bool {
		if diff.RemovedPaths[i].Severity != diff.RemovedPaths[j].Severity {
			return diff.RemovedPaths[i].Severity < diff.RemovedPaths[j].Severity
		}
		return diff.RemovedPaths[i].Score > diff.RemovedPaths[j].Score
	})

	// Subject joint risk score deltas
	beforeScore := make(map[SubjectKey]int, len(baseRep.SubjectScores))
	for _, sc := range baseRep.SubjectScores {
		beforeScore[sc.Subject.Key] = sc.Score
	}
	afterScore := make(map[SubjectKey]int, len(targRep.SubjectScores))
	for _, sc := range targRep.SubjectScores {
		afterScore[sc.Subject.Key] = sc.Score
	}
	allKeys := make(map[SubjectKey]bool)
	for k := range beforeScore {
		allKeys[k] = true
	}
	for k := range afterScore {
		allKeys[k] = true
	}
	for k := range allKeys {
		b, a := beforeScore[k], afterScore[k]
		if a != b {
			diff.ScoreDeltas = append(diff.ScoreDeltas, SubjectScoreDelta{
				Subject: k,
				Before:  b,
				After:   a,
				Delta:   a - b,
			})
		}
	}
	sort.SliceStable(diff.ScoreDeltas, func(i, j int) bool {
		if diff.ScoreDeltas[i].Delta != diff.ScoreDeltas[j].Delta {
			return diff.ScoreDeltas[i].Delta > diff.ScoreDeltas[j].Delta
		}
		return diff.ScoreDeltas[i].Subject < diff.ScoreDeltas[j].Subject
	})

	return diff
}

func diffBindingsAndRoles(base, targ *RBACInput) []PolicyChange {
	var out []PolicyChange
	if base == nil {
		base = &RBACInput{}
	}
	if targ == nil {
		targ = &RBACInput{}
	}

	// ClusterRoleBindings
	bCRB := make(map[string]rbacv1.ClusterRoleBinding, len(base.ClusterRoleBindings))
	for _, crb := range base.ClusterRoleBindings {
		bCRB[crb.Name] = crb
	}
	tCRB := make(map[string]rbacv1.ClusterRoleBinding, len(targ.ClusterRoleBindings))
	for _, crb := range targ.ClusterRoleBindings {
		tCRB[crb.Name] = crb
	}
	for name, tc := range tCRB {
		bc, ok := bCRB[name]
		if !ok {
			out = append(out, PolicyChange{
				Kind: "ClusterRoleBinding", Name: name, ChangeType: "ADDED",
				Detail: fmt.Sprintf("RoleRef=%s/%s Subjects=[%s]", tc.RoleRef.Kind, tc.RoleRef.Name, formatSubjectKeys(tc.Subjects, "")),
			})
			continue
		}
		bSubs, tSubs := formatSubjectKeys(bc.Subjects, ""), formatSubjectKeys(tc.Subjects, "")
		if bc.RoleRef != tc.RoleRef || bSubs != tSubs {
			out = append(out, PolicyChange{
				Kind: "ClusterRoleBinding", Name: name, ChangeType: "MODIFIED",
				Detail: fmt.Sprintf("RoleRef: %s->%s | Subjects: [%s] -> [%s]", bc.RoleRef.Name, tc.RoleRef.Name, bSubs, tSubs),
			})
		}
	}
	for name, bc := range bCRB {
		if _, ok := tCRB[name]; !ok {
			out = append(out, PolicyChange{
				Kind: "ClusterRoleBinding", Name: name, ChangeType: "REMOVED",
				Detail: fmt.Sprintf("RoleRef=%s/%s Subjects=[%s]", bc.RoleRef.Kind, bc.RoleRef.Name, formatSubjectKeys(bc.Subjects, "")),
			})
		}
	}

	// RoleBindings
	bRB := make(map[string]rbacv1.RoleBinding, len(base.RoleBindings))
	for _, rb := range base.RoleBindings {
		bRB[rb.Namespace+"/"+rb.Name] = rb
	}
	tRB := make(map[string]rbacv1.RoleBinding, len(targ.RoleBindings))
	for _, rb := range targ.RoleBindings {
		tRB[rb.Namespace+"/"+rb.Name] = rb
	}
	for key, tr := range tRB {
		br, ok := bRB[key]
		if !ok {
			out = append(out, PolicyChange{
				Kind: "RoleBinding", Namespace: tr.Namespace, Name: tr.Name, ChangeType: "ADDED",
				Detail: fmt.Sprintf("RoleRef=%s/%s Subjects=[%s]", tr.RoleRef.Kind, tr.RoleRef.Name, formatSubjectKeys(tr.Subjects, tr.Namespace)),
			})
			continue
		}
		bSubs, tSubs := formatSubjectKeys(br.Subjects, br.Namespace), formatSubjectKeys(tr.Subjects, tr.Namespace)
		if br.RoleRef != tr.RoleRef || bSubs != tSubs {
			out = append(out, PolicyChange{
				Kind: "RoleBinding", Namespace: tr.Namespace, Name: tr.Name, ChangeType: "MODIFIED",
				Detail: fmt.Sprintf("RoleRef: %s->%s | Subjects: [%s] -> [%s]", br.RoleRef.Name, tr.RoleRef.Name, bSubs, tSubs),
			})
		}
	}
	for key, br := range bRB {
		if _, ok := tRB[key]; !ok {
			out = append(out, PolicyChange{
				Kind: "RoleBinding", Namespace: br.Namespace, Name: br.Name, ChangeType: "REMOVED",
				Detail: fmt.Sprintf("RoleRef=%s/%s Subjects=[%s]", br.RoleRef.Kind, br.RoleRef.Name, formatSubjectKeys(br.Subjects, br.Namespace)),
			})
		}
	}

	// ClusterRoles
	bCR := make(map[string]rbacv1.ClusterRole, len(base.ClusterRoles))
	for _, cr := range base.ClusterRoles {
		bCR[cr.Name] = cr
	}
	tCR := make(map[string]rbacv1.ClusterRole, len(targ.ClusterRoles))
	for _, cr := range targ.ClusterRoles {
		tCR[cr.Name] = cr
	}
	for name, tc := range tCR {
		bc, ok := bCR[name]
		if !ok {
			out = append(out, PolicyChange{
				Kind: "ClusterRole", Name: name, ChangeType: "ADDED",
				Detail: fmt.Sprintf("%d rule(s), risks=[%s]", len(tc.Rules), summarizeRiskIDs(ClassifyRuleSet(tc.Rules, true), len(tc.Rules) > 0)),
			})
			continue
		}
		if rulesFingerprint(bc.Rules) != rulesFingerprint(tc.Rules) ||
			clusterRoleAggregationFingerprint(bc) != clusterRoleAggregationFingerprint(tc) {
			out = append(out, PolicyChange{
				Kind: "ClusterRole", Name: name, ChangeType: "MODIFIED",
				Detail: fmt.Sprintf("rules %d -> %d | risks: [%s] -> [%s]",
					len(bc.Rules), len(tc.Rules),
					summarizeRiskIDs(ClassifyRuleSet(bc.Rules, true), len(bc.Rules) > 0),
					summarizeRiskIDs(ClassifyRuleSet(tc.Rules, true), len(tc.Rules) > 0)),
			})
		}
	}
	for name := range bCR {
		if _, ok := tCR[name]; !ok {
			out = append(out, PolicyChange{Kind: "ClusterRole", Name: name, ChangeType: "REMOVED", Detail: "ClusterRole removed"})
		}
	}

	// Roles
	bR := make(map[string]rbacv1.Role, len(base.Roles))
	for _, r := range base.Roles {
		bR[r.Namespace+"/"+r.Name] = r
	}
	tR := make(map[string]rbacv1.Role, len(targ.Roles))
	for _, r := range targ.Roles {
		tR[r.Namespace+"/"+r.Name] = r
	}
	for key, tr := range tR {
		br, ok := bR[key]
		if !ok {
			out = append(out, PolicyChange{
				Kind: "Role", Namespace: tr.Namespace, Name: tr.Name, ChangeType: "ADDED",
				Detail: fmt.Sprintf("%d rule(s), risks=[%s]", len(tr.Rules), summarizeRiskIDs(ClassifyRuleSet(tr.Rules, false), len(tr.Rules) > 0)),
			})
			continue
		}
		if rulesFingerprint(br.Rules) != rulesFingerprint(tr.Rules) {
			out = append(out, PolicyChange{
				Kind: "Role", Namespace: tr.Namespace, Name: tr.Name, ChangeType: "MODIFIED",
				Detail: fmt.Sprintf("rules %d -> %d", len(br.Rules), len(tr.Rules)),
			})
		}
	}
	for key, br := range bR {
		if _, ok := tR[key]; !ok {
			out = append(out, PolicyChange{Kind: "Role", Namespace: br.Namespace, Name: br.Name, ChangeType: "REMOVED", Detail: "Role removed"})
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// RenderDiffMarkdown renders an RBACDiff as a GitHub PR-ready Markdown report.
func RenderDiffMarkdown(d *RBACDiff) string {
	if d == nil {
		return "# k666s RBAC Diff\n\nNo diff data.\n"
	}
	var b strings.Builder
	b.WriteString("# k666s RBAC Drift & Attack Path Diff\n\n")
	fmt.Fprintf(&b, "- **Baseline**: `%s`\n", d.BaselineLabel)
	fmt.Fprintf(&b, "- **Target**: `%s`\n", d.TargetLabel)
	if len(d.AppliedManifests) > 0 {
		fmt.Fprintf(&b, "- **What-If Overlaid Manifests**: %d (%s)\n", len(d.AppliedManifests), strings.Join(d.AppliedManifests, ", "))
	}
	fmt.Fprintf(&b, "- **Summary**: %s\n\n", d.Summary())

	if len(d.AddedPaths) > 0 {
		b.WriteString("## NEW Attack Paths Introduced\n\n")
		for _, p := range d.AddedPaths {
			fmt.Fprintf(&b, "- **[+%s | Score %d]** `%s` -> `%s` (%d hops, w=%d)\n", p.Severity.String(), p.Score, p.Entry.DisplayName(), p.Sink.ID, p.AttackHops, p.TotalWeight)
			b.WriteString("```text\n" + RenderPathASCII(p) + "```\n")
		}
		b.WriteString("\n")
	}

	if len(d.RemovedPaths) > 0 {
		b.WriteString("## Eliminated Attack Paths\n\n")
		for _, p := range d.RemovedPaths {
			fmt.Fprintf(&b, "- **[-%s | Score %d]** `%s` -> `%s` (%d hops)\n", p.Severity.String(), p.Score, p.Entry.DisplayName(), p.Sink.ID, p.AttackHops)
		}
		b.WriteString("\n")
	}

	if len(d.PolicyChanges) > 0 {
		b.WriteString("## RBAC Policy Changes\n\n")
		b.WriteString("| Change | Kind | Target | Detail |\n| :--- | :--- | :--- | :--- |\n")
		for _, ch := range d.PolicyChanges {
			tgt := ch.Name
			if ch.Namespace != "" {
				tgt = ch.Namespace + "/" + ch.Name
			}
			fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s |\n", ch.ChangeType, ch.Kind, tgt, ch.Detail)
		}
		b.WriteString("\n")
	}

	if len(d.ScoreDeltas) > 0 {
		b.WriteString("## Subject Risk Score Changes\n\n")
		b.WriteString("| Subject | Before | After | Delta |\n| :--- | ---: | ---: | ---: |\n")
		for _, sd := range d.ScoreDeltas {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %+d |\n", sd.Subject, sd.Before, sd.After, sd.Delta)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func formatSubjectKeys(subs []rbacv1.Subject, bindingNS string) string {
	keys := make([]string, 0, len(subs))
	for _, s := range subs {
		keys = append(keys, string(SubjectKeyFromRBAC(s, bindingNS)))
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

func rulesFingerprint(ruleList []rbacv1.PolicyRule) string {
	parts := make([]string, 0, len(ruleList))
	for _, r := range ruleList {
		g := append([]string(nil), r.APIGroups...)
		res := append([]string(nil), r.Resources...)
		rn := append([]string(nil), r.ResourceNames...)
		v := append([]string(nil), r.Verbs...)
		u := append([]string(nil), r.NonResourceURLs...)
		sort.Strings(g)
		sort.Strings(res)
		sort.Strings(rn)
		sort.Strings(v)
		sort.Strings(u)
		parts = append(parts, strings.Join(g, ",")+"|"+strings.Join(res, ",")+"|"+strings.Join(rn, ",")+"|"+strings.Join(v, ",")+"|"+strings.Join(u, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func clusterRoleAggregationFingerprint(cr rbacv1.ClusterRole) string {
	var parts []string
	if len(cr.Labels) > 0 {
		lkeys := make([]string, 0, len(cr.Labels))
		for k := range cr.Labels {
			lkeys = append(lkeys, k)
		}
		sort.Strings(lkeys)
		for _, k := range lkeys {
			parts = append(parts, "L:"+k+"="+cr.Labels[k])
		}
	}
	if cr.AggregationRule != nil {
		for _, sel := range cr.AggregationRule.ClusterRoleSelectors {
			parts = append(parts, "A:"+sel.String())
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}
