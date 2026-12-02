package rbac

import (
	"context"
	"fmt"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
)

// WhoCanQuery specifies a reverse-authorization lookup ("which subjects can perform verb on resource?").
type WhoCanQuery struct {
	Verb           string
	Resource       string // supports "pods/exec", "secrets", short aliases like "po/exec"
	APIGroup       string // optional; auto-inferred when empty
	Namespace      string // "" / "all" / "*" for cluster-wide & all namespaces; or specific namespace
	ResourceName   string // optional target object name
	NonResourceURL string // optional non-resource URL e.g. "/metrics"
	ExpandGroups   bool   // when true, also lists ServiceAccounts inheriting access via implicit groups
	IncludeSystem  bool   // include system:* / kube-system principals
	Whitelist      *Whitelist
}

// WhoCanMatch represents one subject + binding provenance granting the queried permission.
type WhoCanMatch struct {
	Subject          CanonicalSubject `json:"subject"`
	ScopeNS          string           `json:"scopeNS"`
	BindingKind      string           `json:"bindingKind"`
	BindingNS        string           `json:"bindingNS,omitempty"`
	BindingName      string           `json:"bindingName"`
	RoleKind         string           `json:"roleKind"`
	RoleName         string           `json:"roleName"`
	AggregatedFrom   string           `json:"aggregatedFrom,omitempty"`
	ImplicitViaGroup string           `json:"implicitViaGroup,omitempty"`
	RestrictedNames  []string         `json:"restrictedNames,omitempty"`
	IsSystem         bool             `json:"isSystem"`
	SARVerified      *bool            `json:"sarVerified,omitempty"`
	SARReason        string           `json:"sarReason,omitempty"`
}

// BindingRef returns a concise binding identifier.
func (m WhoCanMatch) BindingRef() string {
	if m.BindingKind == "RoleBinding" {
		return fmt.Sprintf("RB/%s/%s", m.BindingNS, m.BindingName)
	}
	return "CRB/" + m.BindingName
}

// RoleRef returns a concise role identifier including aggregation source when present.
func (m WhoCanMatch) RoleRef() string {
	s := m.RoleKind + "/" + m.RoleName
	if m.AggregatedFrom != "" {
		s += " [Agg<-" + m.AggregatedFrom + "]"
	}
	return s
}

// WhoCan executes a fast pure-memory reverse authorization query across all Roles, ClusterRoles
// (including Aggregated ClusterRoles), RoleBindings, ClusterRoleBindings, and optional implicit group expansion.
func WhoCan(idx *IndexedRBAC, q WhoCanQuery) []WhoCanMatch {
	if idx == nil {
		return nil
	}
	wl := q.Whitelist
	if wl == nil {
		wl = DefaultWhitelist()
	}

	verb := strings.ToLower(strings.TrimSpace(q.Verb))
	res, sub := ParseResourceSubresource(q.Resource)
	apiGroup := strings.TrimSpace(q.APIGroup)
	if apiGroup == "" && q.NonResourceURL == "" {
		apiGroup = InferAPIGroup(res)
	}
	targetNS := strings.TrimSpace(q.Namespace)
	if targetNS == "all" || targetNS == "*" {
		targetNS = ""
	}

	rq := RuleQuery{
		Verb:           verb,
		APIGroup:       apiGroup,
		Resource:       res,
		Subresource:    sub,
		ResourceName:   strings.TrimSpace(q.ResourceName),
		NonResourceURL: strings.TrimSpace(q.NonResourceURL),
	}

	scopeMatches := func(ruleScope string) bool {
		if targetNS == "" {
			return true
		}
		return ruleScope == "*" || ruleScope == targetNS
	}

	type dedupKey struct {
		subKey  SubjectKey
		scope   string
		bKind   string
		bNS     string
		bName   string
		rName   string
		viaGrp  string
	}
	seen := make(map[dedupKey]int)
	var out []WhoCanMatch

	addMatch := func(er EffectiveRule, resMatch RuleMatchResult) {
		isSys := wl.IsSubjectExempt(er.Subject) || (er.BindingKind != "" && wl.IsBindingExempt(er.BindingKind, er.BindingNS, er.BindingName) && !IsAnonymousKey(er.Subject.Key))
		if !q.IncludeSystem && isSys && !IsAnonymousKey(er.Subject.Key) {
			return
		}
		dk := dedupKey{
			subKey: er.Subject.Key,
			scope:  er.ScopeNS,
			bKind:  er.BindingKind,
			bNS:    er.BindingNS,
			bName:  er.BindingName,
			rName:  er.RoleName,
			viaGrp: er.ImplicitViaGroup,
		}
		if prevIdx, exists := seen[dk]; exists {
			// If we previously matched only with restrictedNames and now found an unrestricted rule, upgrade it.
			if len(out[prevIdx].RestrictedNames) > 0 && len(resMatch.RestrictedNames) == 0 {
				out[prevIdx].RestrictedNames = nil
			}
			return
		}
		seen[dk] = len(out)
		out = append(out, WhoCanMatch{
			Subject:          er.Subject,
			ScopeNS:          er.ScopeNS,
			BindingKind:      er.BindingKind,
			BindingNS:        er.BindingNS,
			BindingName:      er.BindingName,
			RoleKind:         er.RoleKind,
			RoleName:         er.RoleName,
			AggregatedFrom:   er.AggregatedFrom,
			ImplicitViaGroup: er.ImplicitViaGroup,
			RestrictedNames:  resMatch.RestrictedNames,
			IsSystem:         isSys,
		})
	}

	// 1. Check all directly bound subjects (Users, Groups, ServiceAccounts).
	for _, subKey := range idx.SortedSubjectKeys() {
		effList := idx.DirectRules[subKey]
		for _, er := range effList {
			if !scopeMatches(er.ScopeNS) {
				continue
			}
			m := RuleMatches(er.Rule, rq)
			if m.Matched {
				addMatch(er, m)
			}
		}
	}

	// 2. If ExpandGroups is enabled, also surface concrete ServiceAccounts inheriting matching rules
	// via system:serviceaccounts:<ns>, system:serviceaccounts, or system:authenticated.
	if q.ExpandGroups {
		for _, subKey := range idx.SortedSubjectKeys() {
			cs := idx.AllSubjects[subKey]
			if cs.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			implicitKeys := ExpandImplicitSubjects(cs.Namespace, cs.Name)[1:]
			for _, gKey := range implicitKeys {
				for _, er := range idx.DirectRules[gKey] {
					if !scopeMatches(er.ScopeNS) {
						continue
					}
					m := RuleMatches(er.Rule, rq)
					if m.Matched {
						cp := er
						cp.Subject = cs
						cp.ImplicitViaGroup = string(gKey)
						addMatch(cp, m)
					}
				}
			}
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsSystem != out[j].IsSystem {
			return !out[i].IsSystem
		}
		if (out[i].ScopeNS == "*") != (out[j].ScopeNS == "*") {
			return out[i].ScopeNS == "*"
		}
		if (out[i].ImplicitViaGroup == "") != (out[j].ImplicitViaGroup == "") {
			return out[i].ImplicitViaGroup == ""
		}
		if out[i].Subject.Key != out[j].Subject.Key {
			return out[i].Subject.Key < out[j].Subject.Key
		}
		return out[i].BindingRef() < out[j].BindingRef()
	})
	return out
}

// VerifyWhoCanWithSAR cross-checks ServiceAccount matches against the live Kubernetes API server
// using SubjectAccessReview (authoritative confirmation for --verify-sar).
func VerifyWhoCanWithSAR(ctx context.Context, client *k8s.Client, q WhoCanQuery, matches []WhoCanMatch, maxChecks int) {
	if client == nil || len(matches) == 0 {
		return
	}
	if maxChecks <= 0 {
		maxChecks = 25
	}
	checked := make(map[string]*k8s.PermissionCheckResult)
	count := 0
	for i := range matches {
		m := &matches[i]
		if m.Subject.Kind != rbacv1.ServiceAccountKind {
			continue
		}
		targetNS := strings.TrimSpace(q.Namespace)
		if targetNS == "" || targetNS == "all" || targetNS == "*" {
			if m.ScopeNS != "*" {
				targetNS = m.ScopeNS
			} else {
				targetNS = ""
			}
		}
		cacheKey := string(m.Subject.Key) + "|" + targetNS
		if cached, ok := checked[cacheKey]; ok {
			allowed := cached.Allowed
			m.SARVerified = &allowed
			m.SARReason = cached.Reason
			continue
		}
		if count >= maxChecks {
			break
		}
		count++
		res, err := client.CheckPermissionWithName(ctx, m.Subject.Namespace, m.Subject.Name, targetNS, q.Verb, q.Resource, q.APIGroup, q.ResourceName)
		if err != nil {
			m.SARReason = "SAR error: " + err.Error()
			continue
		}
		checked[cacheKey] = res
		allowed := res.Allowed
		m.SARVerified = &allowed
		m.SARReason = res.Reason
	}
}

// MatrixOptions configures the Subject × Resource Access Matrix builder.
type MatrixOptions struct {
	Namespace     string
	SubjectFilter string // optional substring or exact subject key filter (e.g. "sa:default/ops-sa")
	OnlyRisky     bool
	IncludeSystem bool
	ExpandGroups  bool
	Whitelist     *Whitelist
}

// MatrixCell summarizes granted verbs for one (Subject, Resource) pair in the Access Matrix.
type MatrixCell struct {
	Verbs         []string `json:"verbs"`
	Compact       string   `json:"compact"` // e.g. "*" or "G,L,C,P"
	HighRisk      bool     `json:"highRisk"`
	Severity      Severity `json:"severity"`
	ScopeNS       string   `json:"scopeNS"`
	ImplicitGroup bool     `json:"implicitGroup,omitempty"`
}

// MatrixRow represents one principal row in the Access Matrix.
type MatrixRow struct {
	Subject      CanonicalSubject      `json:"subject"`
	MaxSeverity  Severity              `json:"maxSeverity"`
	RiskRuleIDs  []string              `json:"riskRuleIds,omitempty"`
	Cells        map[string]MatrixCell `json:"cells"` // resource column -> cell
	IsSystem     bool                  `json:"isSystem"`
}

// AccessMatrix models a Subject × Resource × Verbs grid inspired by alcideio/rbac-tool.
type AccessMatrix struct {
	Namespace string      `json:"namespace"`
	Columns   []string    `json:"columns"`
	Rows      []MatrixRow `json:"rows"`
}

var matrixTrackResources = []struct {
	col   string
	group string
	res   string
	sub   string
}{
	{"secrets", "", "secrets", ""},
	{"pods", "", "pods", ""},
	{"pods/exec", "", "pods", "exec"},
	{"sa/token", "", "serviceaccounts", "token"},
	{"deployments", "apps", "deployments", ""},
	{"daemonsets", "apps", "daemonsets", ""},
	{"roles", "rbac.authorization.k8s.io", "roles", ""},
	{"clusterroles", "rbac.authorization.k8s.io", "clusterroles", ""},
	{"bindings", "rbac.authorization.k8s.io", "clusterrolebindings", ""},
	{"nodes/proxy", "", "nodes", "proxy"},
	{"webhooks", "admissionregistration.k8s.io", "mutatingwebhookconfigurations", ""},
	{"csr/approve", "certificates.k8s.io", "certificatesigningrequests", "approval"},
	{"impersonate", "", "users", ""},
}

// BuildAccessMatrix builds a compact Subject × Resource × Verbs permission matrix.
func BuildAccessMatrix(idx *IndexedRBAC, opts MatrixOptions) *AccessMatrix {
	mat := &AccessMatrix{
		Namespace: opts.Namespace,
	}
	if idx == nil {
		return mat
	}
	wl := opts.Whitelist
	if wl == nil {
		wl = DefaultWhitelist()
	}
	targetNS := strings.TrimSpace(opts.Namespace)
	if targetNS == "all" || targetNS == "*" {
		targetNS = ""
	}
	subFilter := strings.ToLower(strings.TrimSpace(opts.SubjectFilter))

	for _, c := range matrixTrackResources {
		mat.Columns = append(mat.Columns, c.col)
	}

	probeVerbs := []string{"get", "list", "watch", "create", "update", "patch", "delete", "impersonate", "bind", "escalate"}

	for _, subKey := range idx.SortedSubjectKeys() {
		sub := idx.AllSubjects[subKey]
		isSys := wl.IsSubjectExempt(sub)
		if !opts.IncludeSystem && isSys && !IsAnonymousKey(sub.Key) {
			continue
		}
		if subFilter != "" && !strings.Contains(strings.ToLower(string(sub.Key)), subFilter) && !strings.Contains(strings.ToLower(sub.Name), subFilter) {
			continue
		}
		if targetNS != "" && sub.Kind == rbacv1.ServiceAccountKind && sub.Namespace != targetNS {
			// Still keep if the SA has a binding targeting targetNS
			hasInNS := false
			for _, er := range idx.EffectiveRulesForSubject(sub, opts.ExpandGroups) {
				if er.ScopeNS == "*" || er.ScopeNS == targetNS {
					hasInNS = true
					break
				}
			}
			if !hasInNS {
				continue
			}
		}

		eff := idx.EffectiveRulesForSubject(sub, opts.ExpandGroups)
		if len(eff) == 0 {
			continue
		}

		row := MatrixRow{
			Subject:     sub,
			MaxSeverity: SeverityInfo,
			Cells:       make(map[string]MatrixCell),
			IsSystem:    isSys,
		}
		ruleIDSet := make(map[string]bool)

		for _, col := range matrixTrackResources {
			verbSet := make(map[string]bool)
			hasStar := false
			cellSev := SeverityInfo
			cellScope := ""
			implicit := false

			for _, er := range eff {
				if targetNS != "" && er.ScopeNS != "*" && er.ScopeNS != targetNS {
					continue
				}
				if sliceHasStr(er.Rule.Verbs, "*") && sliceHasStr(er.Rule.Resources, "*") && sliceHasStr(er.Rule.APIGroups, "*") {
					hasStar = true
					cellSev = SeverityCritical
					if cellScope == "" || er.ScopeNS == "*" {
						cellScope = er.ScopeNS
					}
					if er.ImplicitViaGroup != "" {
						implicit = true
					}
					for _, rm := range er.RiskMatches {
						ruleIDSet[rm.RuleID] = true
					}
					continue
				}
				checkVerbs := probeVerbs
				if col.col == "impersonate" {
					checkVerbs = []string{"impersonate"}
				}
				for _, v := range checkVerbs {
					if RuleMatches(er.Rule, RuleQuery{
						Verb:        v,
						APIGroup:    col.group,
						Resource:    col.res,
						Subresource: col.sub,
					}).Matched {
						verbSet[v] = true
						if cellScope == "" || er.ScopeNS == "*" {
							cellScope = er.ScopeNS
						}
						if er.ImplicitViaGroup != "" {
							implicit = true
						}
						for _, rm := range er.RiskMatches {
							ruleIDSet[rm.RuleID] = true
							if rm.Severity < cellSev {
								cellSev = rm.Severity
							}
						}
					}
				}
			}

			if !hasStar && len(verbSet) == 0 {
				continue
			}
			var verbs []string
			compact := ""
			if hasStar {
				verbs = []string{"*"}
				compact = "*"
			} else {
				for _, v := range probeVerbs {
					if verbSet[v] {
						verbs = append(verbs, v)
					}
				}
				compact = compactVerbs(verbs)
			}
			highRisk := cellSev <= SeverityHigh
			if cellSev < row.MaxSeverity {
				row.MaxSeverity = cellSev
			}
			row.Cells[col.col] = MatrixCell{
				Verbs:         verbs,
				Compact:       compact,
				HighRisk:      highRisk,
				Severity:      cellSev,
				ScopeNS:       cellScope,
				ImplicitGroup: implicit,
			}
		}

		if len(row.Cells) == 0 {
			continue
		}
		if opts.OnlyRisky && row.MaxSeverity > SeverityHigh {
			continue
		}
		for id := range ruleIDSet {
			row.RiskRuleIDs = append(row.RiskRuleIDs, id)
		}
		sort.Strings(row.RiskRuleIDs)
		mat.Rows = append(mat.Rows, row)
	}

	sort.SliceStable(mat.Rows, func(i, j int) bool {
		if mat.Rows[i].MaxSeverity != mat.Rows[j].MaxSeverity {
			return mat.Rows[i].MaxSeverity < mat.Rows[j].MaxSeverity
		}
		if len(mat.Rows[i].Cells) != len(mat.Rows[j].Cells) {
			return len(mat.Rows[i].Cells) > len(mat.Rows[j].Cells)
		}
		return mat.Rows[i].Subject.Key < mat.Rows[j].Subject.Key
	})

	return mat
}

func compactVerbs(verbs []string) string {
	var codes []string
	for _, v := range verbs {
		switch v {
		case "*":
			return "*"
		case "get":
			codes = append(codes, "G")
		case "list":
			codes = append(codes, "L")
		case "watch":
			codes = append(codes, "W")
		case "create":
			codes = append(codes, "C")
		case "update":
			codes = append(codes, "U")
		case "patch":
			codes = append(codes, "P")
		case "delete":
			codes = append(codes, "D")
		case "impersonate":
			codes = append(codes, "IMP")
		case "bind":
			codes = append(codes, "BND")
		case "escalate":
			codes = append(codes, "ESC")
		default:
			codes = append(codes, strings.ToUpper(v[:1]))
		}
	}
	return strings.Join(codes, ",")
}

func sliceHasStr(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}
