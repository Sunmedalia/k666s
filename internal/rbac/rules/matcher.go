package rules

import (
	"fmt"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// SubjectKey uniquely identifies a Kubernetes RBAC principal.
// Examples: "SA:default/ci-bot", "User:alice", "Group:system:authenticated".
type SubjectKey string

// CanonicalSubjectKey formats a SubjectKey from kind, namespace, and name.
func CanonicalSubjectKey(kind, namespace, name string) SubjectKey {
	switch kind {
	case rbacv1.ServiceAccountKind, "SA", "sa":
		return SubjectKey(fmt.Sprintf("SA:%s/%s", namespace, name))
	case rbacv1.UserKind, "user":
		return SubjectKey("User:" + name)
	case rbacv1.GroupKind, "group":
		return SubjectKey("Group:" + name)
	default:
		if namespace != "" {
			return SubjectKey(fmt.Sprintf("%s:%s/%s", kind, namespace, name))
		}
		return SubjectKey(fmt.Sprintf("%s:%s", kind, name))
	}
}

// SubjectKeyFromRBAC resolves an rbacv1.Subject (defaulting missing SA namespace to bindingNS).
func SubjectKeyFromRBAC(sub rbacv1.Subject, bindingNS string) SubjectKey {
	if sub.Kind == rbacv1.ServiceAccountKind {
		ns := sub.Namespace
		if ns == "" {
			ns = bindingNS
		}
		return CanonicalSubjectKey(rbacv1.ServiceAccountKind, ns, sub.Name)
	}
	return CanonicalSubjectKey(sub.Kind, sub.Namespace, sub.Name)
}

// ExpandImplicitSubjects returns all 4 canonical identities held by a Kubernetes ServiceAccount:
// itself, its namespace SA group, all serviceaccounts group, and system:authenticated.
func ExpandImplicitSubjects(saNS, saName string) []SubjectKey {
	return []SubjectKey{
		CanonicalSubjectKey(rbacv1.ServiceAccountKind, saNS, saName),
		SubjectKey("Group:system:serviceaccounts:" + saNS),
		SubjectKey("Group:system:serviceaccounts"),
		SubjectKey("Group:system:authenticated"),
	}
}

// SubjectMatchesSA checks whether a binding's Subject applies to the given ServiceAccount,
// either explicitly or through Kubernetes implicit groups.
// If matched implicitly, viaGroup contains the group identity (e.g. "Group:system:authenticated").
func SubjectMatchesSA(sub rbacv1.Subject, bindingNS, saNS, saName string) (matched bool, viaGroup string) {
	switch sub.Kind {
	case rbacv1.ServiceAccountKind:
		ns := sub.Namespace
		if ns == "" {
			ns = bindingNS
		}
		if ns == saNS && sub.Name == saName {
			return true, ""
		}
	case rbacv1.GroupKind:
		switch sub.Name {
		case "system:serviceaccounts:" + saNS:
			return true, "Group:system:serviceaccounts:" + saNS
		case "system:serviceaccounts":
			return true, "Group:system:serviceaccounts"
		case "system:authenticated":
			return true, "Group:system:authenticated"
		}
	case rbacv1.UserKind:
		if sub.Name == fmt.Sprintf("system:serviceaccount:%s:%s", saNS, saName) {
			return true, ""
		}
	}
	return false, ""
}

// SubjectsMatchSA checks all subjects in a binding against a ServiceAccount.
// Explicit match takes precedence over implicit group match.
func SubjectsMatchSA(subs []rbacv1.Subject, bindingNS, saNS, saName string) (matched bool, viaGroup string) {
	implicitVia := ""
	for _, sub := range subs {
		ok, via := SubjectMatchesSA(sub, bindingNS, saNS, saName)
		if !ok {
			continue
		}
		if via == "" {
			return true, ""
		}
		if implicitVia == "" {
			implicitVia = via
		}
	}
	if implicitVia != "" {
		return true, implicitVia
	}
	return false, ""
}

// IsAnonymousSubject reports whether a subject represents unauthenticated/anonymous access.
func IsAnonymousSubject(sub rbacv1.Subject) bool {
	lower := strings.ToLower(strings.TrimSpace(sub.Name))
	return lower == "system:anonymous" || lower == "system:unauthenticated"
}

// IsAnonymousKey reports whether a SubjectKey represents unauthenticated/anonymous access.
func IsAnonymousKey(key SubjectKey) bool {
	lower := strings.ToLower(string(key))
	return lower == "user:system:anonymous" || lower == "group:system:unauthenticated"
}

// shortResourceAliases maps common kubectl/k666s resource short names to canonical plural names.
var shortResourceAliases = map[string]string{
	"po":      "pods",
	"pod":     "pods",
	"svc":     "services",
	"service": "services",
	"ep":      "endpoints",
	"cm":      "configmaps",
	"sec":     "secrets",
	"secret":  "secrets",
	"sa":      "serviceaccounts",
	"no":      "nodes",
	"node":    "nodes",
	"ns":      "namespaces",
	"ev":      "events",
	"pv":      "persistentvolumes",
	"pvc":     "persistentvolumeclaims",
	"rc":      "replicationcontrollers",
	"deploy":  "deployments",
	"sts":     "statefulsets",
	"ds":      "daemonsets",
	"rs":      "replicasets",
	"cj":      "cronjobs",
	"job":     "jobs",
	"ing":     "ingresses",
	"netpol":  "networkpolicies",
	"sc":      "storageclasses",
	"cr":      "clusterroles",
	"crb":     "clusterrolebindings",
	"rb":      "rolebindings",
	"csr":     "certificatesigningrequests",
	"crd":     "customresourcedefinitions",
	"hpa":     "horizontalpodautoscalers",
	"pdb":     "poddisruptionbudgets",
	"psp":     "podsecuritypolicies",
}

// NormalizeResource canonicalizes short resource aliases (e.g. "po" -> "pods").
func NormalizeResource(res string) string {
	r := strings.TrimSpace(strings.ToLower(res))
	if r == "" || r == "*" {
		return r
	}
	if canonical, ok := shortResourceAliases[r]; ok {
		return canonical
	}
	return r
}

// ParseResourceSubresource splits "pods/exec" into ("pods", "exec") and normalizes short aliases.
func ParseResourceSubresource(raw string) (resource, subresource string) {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	if trimmed == "" {
		return "", ""
	}
	parts := strings.SplitN(trimmed, "/", 2)
	res := NormalizeResource(parts[0])
	if len(parts) == 2 {
		return res, strings.TrimSpace(parts[1])
	}
	return res, ""
}

// FormatResourceSubresource combines resource and optional subresource.
func FormatResourceSubresource(resource, subresource string) string {
	if subresource == "" {
		return resource
	}
	return resource + "/" + subresource
}

// InferAPIGroup returns the canonical Kubernetes API group for a resource (or resource/subresource).
// Returns "" for core/v1 resources.
func InferAPIGroup(rawResource string) string {
	res, _ := ParseResourceSubresource(rawResource)
	switch res {
	case "deployments", "statefulsets", "daemonsets", "replicasets", "controllerrevisions":
		return "apps"
	case "jobs", "cronjobs":
		return "batch"
	case "ingresses", "networkpolicies", "ingressclasses":
		return "networking.k8s.io"
	case "roles", "clusterroles", "rolebindings", "clusterrolebindings":
		return "rbac.authorization.k8s.io"
	case "storageclasses", "csidrivers", "csinodes", "csistoragecapacities", "volumeattachments":
		return "storage.k8s.io"
	case "certificatesigningrequests", "signers":
		return "certificates.k8s.io"
	case "mutatingwebhookconfigurations", "validatingwebhookconfigurations",
		"validatingadmissionpolicies", "validatingadmissionpolicybindings":
		return "admissionregistration.k8s.io"
	case "leases":
		return "coordination.k8s.io"
	case "poddisruptionbudgets", "podsecuritypolicies":
		return "policy"
	case "horizontalpodautoscalers":
		return "autoscaling"
	case "customresourcedefinitions":
		return "apiextensions.k8s.io"
	case "tokenreviews", "selfsubjectreviews":
		return "authentication.k8s.io"
	case "subjectaccessreviews", "selfsubjectaccessreviews",
		"localsubjectaccessreviews", "selfsubjectrulesreviews":
		return "authorization.k8s.io"
	case "endpointslices":
		return "discovery.k8s.io"
	case "priorityclasses":
		return "scheduling.k8s.io"
	case "runtimeclasses":
		return "node.k8s.io"
	default:
		return ""
	}
}

// RuleQuery specifies a Kubernetes RBAC authorization query to evaluate against PolicyRules.
type RuleQuery struct {
	Verb           string
	APIGroup       string
	Resource       string
	Subresource    string
	ResourceName   string
	NonResourceURL string
}

// RuleMatchResult reports whether a PolicyRule grants a RuleQuery and any resourceName constraint.
type RuleMatchResult struct {
	Matched         bool
	RestrictedNames []string // non-empty when query didn't specify a name but rule is scoped to specific resourceNames
}

// RuleMatches evaluates a Kubernetes PolicyRule strictly following kube-apiserver RBAC authorizer semantics.
// Notably:
//   - resources: ["*"] matches both resources and subresources (e.g., "pods" and "pods/exec").
//   - resources: ["pods"] matches ONLY "pods" and does NOT match "pods/exec".
//   - resources: ["pods/*"] matches "pods/exec" (any subresource of pods) but NOT bare "pods".
//   - resources: ["*/exec"] matches "pods/exec" (subresource exec on any resource).
//   - resources: ["*/*"] matches any resource/subresource pair.
func RuleMatches(rule rbacv1.PolicyRule, q RuleQuery) RuleMatchResult {
	verb := strings.ToLower(strings.TrimSpace(q.Verb))
	if verb == "" {
		return RuleMatchResult{}
	}
	if !verbMatches(rule.Verbs, verb) {
		return RuleMatchResult{}
	}

	// Non-resource URL path check
	if q.NonResourceURL != "" {
		if nonResourceURLMatches(rule.NonResourceURLs, q.NonResourceURL) {
			return RuleMatchResult{Matched: true}
		}
		return RuleMatchResult{}
	}

	res, sub := q.Resource, q.Subresource
	if sub == "" && strings.Contains(res, "/") {
		res, sub = ParseResourceSubresource(res)
	} else {
		res = NormalizeResource(res)
		sub = strings.ToLower(strings.TrimSpace(sub))
	}
	if res == "" {
		return RuleMatchResult{}
	}

	if !apiGroupMatches(rule.APIGroups, strings.ToLower(strings.TrimSpace(q.APIGroup))) {
		return RuleMatchResult{}
	}
	if !resourceMatches(rule.Resources, res, sub) {
		return RuleMatchResult{}
	}

	if len(rule.ResourceNames) == 0 {
		return RuleMatchResult{Matched: true}
	}

	// Rule is restricted to specific resourceNames.
	if q.ResourceName != "" {
		for _, rn := range rule.ResourceNames {
			if rn == q.ResourceName {
				return RuleMatchResult{Matched: true}
			}
		}
		return RuleMatchResult{}
	}

	// Query had no specific resourceName. In K8s RBAC, "list", "watch", "create", and "deletecollection"
	// cannot match a rule that has non-empty resourceNames when querying cluster/namespace collection actions,
	// EXCEPT "signers" approve or named-object verbs like get/update/patch/delete/impersonate/bind/escalate
	// still apply to those specific named resources.
	switch verb {
	case "list", "watch", "create", "deletecollection":
		// Special case: pods/exec create or serviceaccounts/token create ARE named subresource calls!
		if sub == "" {
			return RuleMatchResult{}
		}
	}
	cp := make([]string, len(rule.ResourceNames))
	copy(cp, rule.ResourceNames)
	return RuleMatchResult{
		Matched:         true,
		RestrictedNames: cp,
	}
}

func verbMatches(ruleVerbs []string, target string) bool {
	for _, v := range ruleVerbs {
		lv := strings.ToLower(v)
		if lv == "*" || lv == target {
			return true
		}
	}
	return false
}

func apiGroupMatches(ruleGroups []string, target string) bool {
	if len(ruleGroups) == 0 {
		return false
	}
	for _, g := range ruleGroups {
		lg := strings.ToLower(g)
		if lg == "*" || lg == target {
			return true
		}
	}
	return false
}

func resourceMatches(ruleResources []string, targetRes, targetSub string) bool {
	combined := targetRes
	if targetSub != "" {
		combined = targetRes + "/" + targetSub
	}
	for _, rr := range ruleResources {
		lrr := strings.ToLower(rr)
		if lrr == "*" {
			return true
		}
		if lrr == combined {
			return true
		}
		if targetSub != "" {
			if lrr == "*/*" || lrr == targetRes+"/*" || lrr == "*/"+targetSub {
				return true
			}
		}
	}
	return false
}

func nonResourceURLMatches(ruleURLs []string, target string) bool {
	for _, u := range ruleURLs {
		if u == "*" || u == target {
			return true
		}
		if strings.HasSuffix(u, "*") {
			prefix := strings.TrimSuffix(u, "*")
			if strings.HasPrefix(target, prefix) {
				return true
			}
		}
	}
	return false
}

// AttributedRule binds a PolicyRule to its optional contributing child ClusterRole
// when resolved through a Kubernetes Aggregated ClusterRole.
type AttributedRule struct {
	Rule           rbacv1.PolicyRule
	AggregatedFrom string // empty if defined directly on the Role/ClusterRole
}

// ExpandedClusterRole contains the fully expanded rules and aggregation provenance for a ClusterRole.
type ExpandedClusterRole struct {
	ClusterRole       rbacv1.ClusterRole
	Rules             []AttributedRule
	ContributingRoles []string // sorted child ClusterRole names aggregated into this ClusterRole
	IsAggregated      bool
}

// ExpandAggregatedClusterRoles resolves all ClusterRoles, expanding AggregationRule selectors
// both for offline manifests (where cr.Rules may be empty) and live clusters (preserving exact
// child ClusterRole provenance without duplicating rules).
func ExpandAggregatedClusterRoles(crs []rbacv1.ClusterRole) map[string]*ExpandedClusterRole {
	byName := make(map[string]rbacv1.ClusterRole, len(crs))
	for _, cr := range crs {
		byName[cr.Name] = cr
	}

	out := make(map[string]*ExpandedClusterRole, len(crs))
	visiting := make(map[string]bool)

	var resolve func(name string) *ExpandedClusterRole
	resolve = func(name string) *ExpandedClusterRole {
		if existing, ok := out[name]; ok {
			return existing
		}
		cr, ok := byName[name]
		if !ok {
			return nil
		}
		if visiting[name] {
			// Guard against circular aggregation selectors.
			return &ExpandedClusterRole{ClusterRole: cr, IsAggregated: cr.AggregationRule != nil}
		}
		visiting[name] = true
		defer delete(visiting, name)

		exp := &ExpandedClusterRole{
			ClusterRole:  cr,
			IsAggregated: cr.AggregationRule != nil && len(cr.AggregationRule.ClusterRoleSelectors) > 0,
		}

		if !exp.IsAggregated {
			for _, r := range cr.Rules {
				exp.Rules = append(exp.Rules, AttributedRule{Rule: r})
			}
			out[name] = exp
			return exp
		}

		// Compile selectors once
		var selectors []labels.Selector
		for i := range cr.AggregationRule.ClusterRoleSelectors {
			sel, err := metav1.LabelSelectorAsSelector(&cr.AggregationRule.ClusterRoleSelectors[i])
			if err != nil {
				continue
			}
			selectors = append(selectors, sel)
		}

		// Collect matching child ClusterRoles deterministically
		var childNames []string
		for _, cand := range crs {
			if cand.Name == cr.Name || len(cand.Labels) == 0 {
				continue
			}
			ls := labels.Set(cand.Labels)
			for _, sel := range selectors {
				if sel.Matches(ls) {
					childNames = append(childNames, cand.Name)
					break
				}
			}
		}
		sort.Strings(childNames)
		exp.ContributingRoles = childNames

		seenRuleKeys := make(map[string]bool)
		for _, childName := range childNames {
			childExp := resolve(childName)
			if childExp == nil {
				continue
			}
			for _, ar := range childExp.Rules {
				from := childName
				if ar.AggregatedFrom != "" {
					from = ar.AggregatedFrom + "->" + childName
				}
				sig := policyRuleSignature(ar.Rule)
				seenRuleKeys[sig] = true
				exp.Rules = append(exp.Rules, AttributedRule{
					Rule:           ar.Rule,
					AggregatedFrom: from,
				})
			}
		}

		// Preserve any rules already materialized on cr.Rules that were not matched from child CRs
		// (e.g., partial snapshot or unattributed controller-injected rules).
		for _, r := range cr.Rules {
			sig := policyRuleSignature(r)
			if !seenRuleKeys[sig] {
				seenRuleKeys[sig] = true
				exp.Rules = append(exp.Rules, AttributedRule{Rule: r})
			}
		}

		out[name] = exp
		return exp
	}

	for _, cr := range crs {
		resolve(cr.Name)
	}
	return out
}

func policyRuleSignature(r rbacv1.PolicyRule) string {
	g := sortedCopy(r.APIGroups)
	res := sortedCopy(r.Resources)
	rn := sortedCopy(r.ResourceNames)
	v := sortedCopy(r.Verbs)
	u := sortedCopy(r.NonResourceURLs)
	return strings.Join(g, ",") + "|" + strings.Join(res, ",") + "|" +
		strings.Join(rn, ",") + "|" + strings.Join(v, ",") + "|" + strings.Join(u, ",")
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := make([]string, len(in))
	copy(cp, in)
	sort.Strings(cp)
	return cp
}
