package rbac

import (
	"fmt"
	"sort"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac/rules"
)

// Re-export core rule matching & dictionary types so callers can import internal/rbac as a single facade.
type (
	SubjectKey          = rules.SubjectKey
	RuleQuery           = rules.RuleQuery
	RuleMatchResult     = rules.RuleMatchResult
	AttributedRule      = rules.AttributedRule
	ExpandedClusterRole = rules.ExpandedClusterRole
	Severity            = rules.Severity
	RiskRuleDefinition  = rules.RiskRuleDefinition
	RiskMatch           = rules.RiskMatch
	PodEscapeProfile    = rules.PodEscapeProfile
	CloudIAMAnnotation  = rules.CloudIAMAnnotation
)

const (
	SeverityUnset    = rules.SeverityUnset
	SeverityCritical = rules.SeverityCritical
	SeverityHigh     = rules.SeverityHigh
	SeverityMedium   = rules.SeverityMedium
	SeverityLow      = rules.SeverityLow
	SeverityInfo     = rules.SeverityInfo
)

var (
	CanonicalSubjectKey          = rules.CanonicalSubjectKey
	SubjectKeyFromRBAC           = rules.SubjectKeyFromRBAC
	ExpandImplicitSubjects       = rules.ExpandImplicitSubjects
	SubjectMatchesSA             = rules.SubjectMatchesSA
	SubjectsMatchSA              = rules.SubjectsMatchSA
	IsAnonymousSubject           = rules.IsAnonymousSubject
	IsAnonymousKey               = rules.IsAnonymousKey
	NormalizeResource            = rules.NormalizeResource
	ParseResourceSubresource     = rules.ParseResourceSubresource
	FormatResourceSubresource    = rules.FormatResourceSubresource
	InferAPIGroup                = rules.InferAPIGroup
	RuleMatches                  = rules.RuleMatches
	ExpandAggregatedClusterRoles = rules.ExpandAggregatedClusterRoles
	ParseSeverity                = rules.ParseSeverity
	LookupRiskRule               = rules.LookupRiskRule
	ClassifyPolicyRule           = rules.ClassifyPolicyRule
	ClassifyRuleSet              = rules.ClassifyRuleSet
	HasFullCSRPrivilegeEscalation = rules.HasFullCSRPrivilegeEscalation
	IsHighRiskRule               = rules.IsHighRiskRule
	HighestSeverity              = rules.HighestSeverity
	MaxBaseScore                 = rules.MaxBaseScore
	ClassifyHostPath             = rules.ClassifyHostPath
	ClassifyCapability           = rules.ClassifyCapability
	AnalyzePodEscape             = rules.AnalyzePodEscape
	DetectCloudIAMAnnotations    = rules.DetectCloudIAMAnnotations
	RiskDictionary               = rules.RiskDictionary
)

// RBACInput normalizes cluster RBAC and workload data from a live ClusterSnapshot, IRSnapshot,
// saved sanitized RBACSnapshot JSON, or offline YAML manifests.
type RBACInput struct {
	ClusterName         string
	Namespace           string // "all" or "" for cluster-wide, or specific namespace
	Namespaces          []corev1.Namespace
	Nodes               []corev1.Node
	Pods                []corev1.Pod
	Deployments         []appsv1.Deployment
	StatefulSets        []appsv1.StatefulSet
	DaemonSets          []appsv1.DaemonSet
	CronJobs            []batchv1.CronJob
	Jobs                []batchv1.Job
	Services            []corev1.Service
	Endpoints           []corev1.Endpoints
	Ingresses           []networkingv1.Ingress
	NetworkPolicies     []networkingv1.NetworkPolicy
	ServiceAccounts     []corev1.ServiceAccount
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
	MutatingWebhooks    []admissionv1.MutatingWebhookConfiguration
	ValidatingWebhooks  []admissionv1.ValidatingWebhookConfiguration
	SecretMeta          []k8s.SecretMetadata // strictly metadata only; populated only when --inspect-secret-meta is enabled
	Warnings            []string
}

// InputFromClusterSnapshot builds an RBACInput from a base k8s.ClusterSnapshot.
func InputFromClusterSnapshot(clusterName string, snap *k8s.ClusterSnapshot) *RBACInput {
	if snap == nil {
		return &RBACInput{ClusterName: clusterName}
	}
	return &RBACInput{
		ClusterName:         clusterName,
		Namespace:           snap.Namespace,
		Nodes:               snap.Nodes,
		Pods:                snap.Pods,
		Deployments:         snap.Deployments,
		StatefulSets:        snap.StatefulSets,
		DaemonSets:          snap.DaemonSets,
		Services:            snap.Services,
		Endpoints:           snap.Endpoints,
		ServiceAccounts:     snap.ServiceAccounts,
		Roles:               snap.Roles,
		ClusterRoles:        snap.ClusterRoles,
		RoleBindings:        snap.RoleBindings,
		ClusterRoleBindings: snap.ClusterRoleBindings,
		Warnings:            append([]string(nil), snap.Warnings...),
	}
}

// InputFromIRSnapshot builds an RBACInput from a full k8s.IRSnapshot (including Ingresses, NetworkPolicies,
// CronJobs/Jobs, Namespaces PSA labels, Admission Webhooks, and optional opt-in SecretMetadata).
func InputFromIRSnapshot(snap *k8s.IRSnapshot) *RBACInput {
	if snap == nil {
		return &RBACInput{}
	}
	in := InputFromClusterSnapshot(snap.ClusterName, snap.ClusterSnapshot)
	in.Namespaces = snap.Namespaces
	in.CronJobs = snap.CronJobs
	in.Jobs = snap.Jobs
	in.Ingresses = snap.Ingresses
	in.NetworkPolicies = snap.NetworkPolicies
	in.MutatingWebhooks = snap.MutatingWebhooks
	in.ValidatingWebhooks = snap.ValidatingWebhooks
	in.SecretMeta = snap.SecretMeta
	if len(snap.Warnings) > 0 {
		in.Warnings = append([]string(nil), snap.Warnings...)
	}
	return in
}

// CanonicalSubject represents a normalized RBAC principal referenced by bindings or ServiceAccounts.
type CanonicalSubject struct {
	Key       SubjectKey `json:"key"`
	Kind      string     `json:"kind"` // ServiceAccount, User, Group
	Namespace string     `json:"namespace,omitempty"`
	Name      string     `json:"name"`
}

// EffectiveRule captures a single resolved PolicyRule granted to a principal with full provenance.
type EffectiveRule struct {
	Subject          CanonicalSubject  `json:"subject"`
	ScopeNS          string            `json:"scopeNS"` // "*" for ClusterRoleBinding, else RoleBinding namespace
	BindingKind      string            `json:"bindingKind"` // RoleBinding or ClusterRoleBinding
	BindingNS        string            `json:"bindingNS,omitempty"`
	BindingName      string            `json:"bindingName"`
	RoleKind         string            `json:"roleKind"` // Role or ClusterRole
	RoleName         string            `json:"roleName"`
	AggregatedFrom   string            `json:"aggregatedFrom,omitempty"`
	ImplicitViaGroup string            `json:"implicitViaGroup,omitempty"`
	Rule             rbacv1.PolicyRule `json:"rule"`
	RiskMatches      []RiskMatch       `json:"riskMatches,omitempty"`
}

// SourceLabel formats a concise provenance string for CLI/TUI display.
func (er EffectiveRule) SourceLabel() string {
	bindRef := "CRB/" + er.BindingName
	if er.BindingKind == "RoleBinding" {
		bindRef = fmt.Sprintf("RB/%s/%s", er.BindingNS, er.BindingName)
	}
	s := fmt.Sprintf("%s/%s (via %s)", er.RoleKind, er.RoleName, bindRef)
	if er.ImplicitViaGroup != "" {
		s += " [via " + er.ImplicitViaGroup + "]"
	}
	if er.AggregatedFrom != "" {
		s += " [Aggregated<-" + er.AggregatedFrom + "]"
	}
	return s
}

// IndexedRBAC pre-indexes Roles, expanded Aggregated ClusterRoles, and per-subject effective rules
// for O(1) lookups across graph construction, Who-Can, Access Matrix, and Scoring.
type IndexedRBAC struct {
	Input          *RBACInput
	Roles          map[string]rbacv1.Role
	ExpandedCRs    map[string]*ExpandedClusterRole
	NamespaceMap   map[string]corev1.Namespace
	ServiceAccount map[string]corev1.ServiceAccount
	// DirectRules maps each explicitly bound SubjectKey to its resolved rules.
	DirectRules map[SubjectKey][]EffectiveRule
	// AllSubjects lists every known subject (ServiceAccounts + explicitly bound Users/Groups).
	AllSubjects map[SubjectKey]CanonicalSubject
}

// BuildIndex constructs a reusable IndexedRBAC from RBACInput.
func BuildIndex(input *RBACInput) *IndexedRBAC {
	if input == nil {
		input = &RBACInput{}
	}
	idx := &IndexedRBAC{
		Input:          input,
		Roles:          make(map[string]rbacv1.Role, len(input.Roles)),
		ExpandedCRs:    ExpandAggregatedClusterRoles(input.ClusterRoles),
		NamespaceMap:   make(map[string]corev1.Namespace, len(input.Namespaces)),
		ServiceAccount: make(map[string]corev1.ServiceAccount, len(input.ServiceAccounts)),
		DirectRules:    make(map[SubjectKey][]EffectiveRule),
		AllSubjects:    make(map[SubjectKey]CanonicalSubject),
	}

	for _, ns := range input.Namespaces {
		idx.NamespaceMap[ns.Name] = ns
	}
	for _, r := range input.Roles {
		idx.Roles[r.Namespace+"/"+r.Name] = r
	}
	for _, sa := range input.ServiceAccounts {
		idx.ServiceAccount[sa.Namespace+"/"+sa.Name] = sa
		k := CanonicalSubjectKey(rbacv1.ServiceAccountKind, sa.Namespace, sa.Name)
		idx.AllSubjects[k] = CanonicalSubject{
			Key:       k,
			Kind:      rbacv1.ServiceAccountKind,
			Namespace: sa.Namespace,
			Name:      sa.Name,
		}
	}
	// Also register any SA referenced by running Pods even if ServiceAccounts list was incomplete/forbidden.
	for _, p := range input.Pods {
		saName := p.Spec.ServiceAccountName
		if saName == "" {
			saName = "default"
		}
		k := CanonicalSubjectKey(rbacv1.ServiceAccountKind, p.Namespace, saName)
		if _, exists := idx.AllSubjects[k]; !exists {
			idx.AllSubjects[k] = CanonicalSubject{
				Key:       k,
				Kind:      rbacv1.ServiceAccountKind,
				Namespace: p.Namespace,
				Name:      saName,
			}
		}
	}

	resolveRules := func(roleKind, roleNS, roleName string) []AttributedRule {
		if roleKind == "ClusterRole" {
			if exp, ok := idx.ExpandedCRs[roleName]; ok {
				return exp.Rules
			}
			// Synthetic wildcard rule for cluster-admin if ClusterRoles list was forbidden/omitted.
			if roleName == "cluster-admin" {
				return []AttributedRule{{
					Rule: rbacv1.PolicyRule{
						APIGroups:       []string{"*"},
						Resources:       []string{"*"},
						Verbs:           []string{"*"},
						NonResourceURLs: []string{"*"},
					},
				}}
			}
			return nil
		}
		if r, ok := idx.Roles[roleNS+"/"+roleName]; ok {
			out := make([]AttributedRule, 0, len(r.Rules))
			for _, pr := range r.Rules {
				out = append(out, AttributedRule{Rule: pr})
			}
			return out
		}
		return nil
	}

	// Process RoleBindings
	for _, rb := range input.RoleBindings {
		arules := resolveRules(rb.RoleRef.Kind, rb.Namespace, rb.RoleRef.Name)
		for _, sub := range rb.Subjects {
			cs := subjectToCanonical(sub, rb.Namespace)
			idx.AllSubjects[cs.Key] = cs
			for _, ar := range arules {
				matches := ClassifyPolicyRule(ar.Rule, false)
				idx.DirectRules[cs.Key] = append(idx.DirectRules[cs.Key], EffectiveRule{
					Subject:        cs,
					ScopeNS:        rb.Namespace,
					BindingKind:    "RoleBinding",
					BindingNS:      rb.Namespace,
					BindingName:    rb.Name,
					RoleKind:       rb.RoleRef.Kind,
					RoleName:       rb.RoleRef.Name,
					AggregatedFrom: ar.AggregatedFrom,
					Rule:           ar.Rule,
					RiskMatches:    matches,
				})
			}
		}
	}

	// Process ClusterRoleBindings
	for _, crb := range input.ClusterRoleBindings {
		arules := resolveRules("ClusterRole", "", crb.RoleRef.Name)
		for _, sub := range crb.Subjects {
			cs := subjectToCanonical(sub, "")
			idx.AllSubjects[cs.Key] = cs
			for _, ar := range arules {
				matches := ClassifyPolicyRule(ar.Rule, true)
				idx.DirectRules[cs.Key] = append(idx.DirectRules[cs.Key], EffectiveRule{
					Subject:        cs,
					ScopeNS:        "*",
					BindingKind:    "ClusterRoleBinding",
					BindingName:    crb.Name,
					RoleKind:       "ClusterRole",
					RoleName:       crb.RoleRef.Name,
					AggregatedFrom: ar.AggregatedFrom,
					Rule:           ar.Rule,
					RiskMatches:    matches,
				})
			}
		}
	}

	return idx
}

// EffectiveRulesForSubject returns all effective rules for a subject.
// For ServiceAccounts, when includeImplicit is true, rules inherited via
// system:serviceaccounts:<ns>, system:serviceaccounts, and system:authenticated are included.
func (idx *IndexedRBAC) EffectiveRulesForSubject(sub CanonicalSubject, includeImplicit bool) []EffectiveRule {
	if idx == nil {
		return nil
	}
	var out []EffectiveRule
	out = append(out, idx.DirectRules[sub.Key]...)

	if includeImplicit && sub.Kind == rbacv1.ServiceAccountKind {
		implicitKeys := ExpandImplicitSubjects(sub.Namespace, sub.Name)[1:]
		for _, gKey := range implicitKeys {
			for _, er := range idx.DirectRules[gKey] {
				cp := er
				cp.Subject = sub
				cp.ImplicitViaGroup = string(gKey)
				out = append(out, cp)
			}
		}
	}
	return out
}

// SortedSubjectKeys returns all known subject keys in deterministic sorted order.
func (idx *IndexedRBAC) SortedSubjectKeys() []SubjectKey {
	keys := make([]SubjectKey, 0, len(idx.AllSubjects))
	for k := range idx.AllSubjects {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func subjectToCanonical(sub rbacv1.Subject, bindingNS string) CanonicalSubject {
	ns := sub.Namespace
	if sub.Kind == rbacv1.ServiceAccountKind && ns == "" {
		ns = bindingNS
	}
	return CanonicalSubject{
		Key:       CanonicalSubjectKey(sub.Kind, ns, sub.Name),
		Kind:      sub.Kind,
		Namespace: ns,
		Name:      sub.Name,
	}
}
