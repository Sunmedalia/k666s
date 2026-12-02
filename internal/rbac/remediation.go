package rbac

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"
	"k666s/internal/k8s"
)

// shellSingleQuote safely wraps s in POSIX sh single quotes, escaping embedded single quotes
// so generated kubectl commands and exported shell scripts are immune to command injection.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// RemediationPlan describes a minimal-change remediation action for a Choke Point,
// supporting both GitOps export (kubectl command + tightened YAML) and TUI Server-Side Dry-Run + Patch.
type RemediationPlan struct {
	TargetKind    k8s.ResourceKind `json:"targetKind"`
	Namespace     string           `json:"namespace,omitempty"`
	Name          string           `json:"name"`
	ActionType    string           `json:"actionType"` // REMOVE_SUBJECT, DELETE_BINDING, PATCH_AUTOMOUNT_FALSE, SPLIT_ROLE_LEAST_PRIV, REMOVE_AGGREGATION_LABEL, HARDEN_POD_SECURITY
	Impact        string           `json:"impact"`
	KubectlCmd    string           `json:"kubectlCmd"`
	SuggestedYAML string           `json:"suggestedYaml,omitempty"`
	PatchType     types.PatchType  `json:"patchType,omitempty"`
	NativePatch   []byte           `json:"nativePatch,omitempty"`
	DeleteTarget  bool             `json:"deleteTarget,omitempty"`
	SafetyNotes   string           `json:"safetyNotes"`
}

// SynthesizeRemediation builds a minimal-change RemediationPlan for a ChokePoint.
func SynthesizeRemediation(g *AttackGraph, cp *ChokePoint, paths []*AttackPath) *RemediationPlan {
	if g == nil || cp == nil || cp.Node == nil {
		return nil
	}
	n := cp.Node
	impact := fmt.Sprintf("Severs %d/%d attack path(s) (%.1f%%); completely protects %d entrypoint(s)",
		cp.CoveredPaths, cp.TotalPaths, cp.CoveragePct, cp.SeveredEntries)

	switch n.Kind {
	case NodeBinding:
		return synthesizeBindingRemediation(g, n, cp, paths, impact)
	case NodeRole:
		return synthesizeRoleRemediation(g, n, impact)
	case NodeServiceAccount:
		return synthesizeSARemediation(n, impact)
	case NodeWorkload, NodePod:
		return synthesizeWorkloadRemediation(n, impact)
	default:
		return nil
	}
}

func synthesizeBindingRemediation(g *AttackGraph, n *GraphNode, cp *ChokePoint, paths []*AttackPath, impact string) *RemediationPlan {
	// Identify offending subjects entering this binding along covered attack paths.
	offendingSubjects := make(map[string]bool)
	for _, p := range paths {
		if !p.ContainsNode(n.ID) {
			continue
		}
		for _, e := range p.Edges {
			if e.To == n.ID && e.Kind == EdgeBoundVia {
				offendingSubjects[e.From] = true
			}
		}
	}

	if n.ResourceKind == k8s.KindRoleBindings && g.Index != nil && g.Index.Input != nil {
		for _, rb := range g.Index.Input.RoleBindings {
			if rb.Namespace != n.Namespace || rb.Name != n.Name {
				continue
			}
			var kept []rbacv1.Subject
			var removed []string
			for _, sub := range rb.Subjects {
				cs := subjectToCanonical(sub, rb.Namespace)
				if offendingSubjects[SubjectNodeID(cs)] {
					removed = append(removed, string(cs.Key))
					continue
				}
				kept = append(kept, sub)
			}
			if len(kept) > 0 && len(removed) > 0 {
				patchBytes, _ := json.Marshal(map[string]any{"subjects": kept})
				rbCopy := rb.DeepCopy()
				rbCopy.ManagedFields = nil
				rbCopy.ResourceVersion = ""
				rbCopy.UID = ""
				rbCopy.Subjects = kept
				rbCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"}
				yBytes, _ := yaml.Marshal(rbCopy)
				return &RemediationPlan{
					TargetKind:    k8s.KindRoleBindings,
					Namespace:     rb.Namespace,
					Name:          rb.Name,
					ActionType:    "REMOVE_SUBJECT",
					Impact:        impact,
					KubectlCmd:    fmt.Sprintf("kubectl -n %s patch rolebinding %s --type=merge -p %s", shellSingleQuote(rb.Namespace), shellSingleQuote(rb.Name), shellSingleQuote(string(patchBytes))),
					SuggestedYAML: string(yBytes),
					PatchType:     types.MergePatchType,
					NativePatch:   patchBytes,
					SafetyNotes:   fmt.Sprintf("Removes subject(s) [%s] from RoleBinding %s/%s while preserving remaining %d subject(s).", strings.Join(removed, ", "), rb.Namespace, rb.Name, len(kept)),
				}
			}
			if len(removed) == 0 {
				return &RemediationPlan{
					TargetKind:  k8s.KindRoleBindings,
					Namespace:   rb.Namespace,
					Name:        rb.Name,
					ActionType:  "REVIEW_BINDING",
					Impact:      impact,
					KubectlCmd:  fmt.Sprintf("kubectl -n %s get rolebinding %s -o yaml", shellSingleQuote(rb.Namespace), shellSingleQuote(rb.Name)),
					SafetyNotes: fmt.Sprintf("No individual offending subject matched automatically in RoleBinding %s/%s; review subjects manually before modifying.", rb.Namespace, rb.Name),
				}
			}
			return &RemediationPlan{
				TargetKind:   k8s.KindRoleBindings,
				Namespace:    rb.Namespace,
				Name:         rb.Name,
				ActionType:   "DELETE_BINDING",
				Impact:       impact,
				KubectlCmd:   fmt.Sprintf("kubectl -n %s delete rolebinding %s", shellSingleQuote(rb.Namespace), shellSingleQuote(rb.Name)),
				DeleteTarget: true,
				SafetyNotes:  fmt.Sprintf("Deletes RoleBinding %s/%s (RoleRef %s/%s). Ensure dependent workloads are migrated to a least-privilege Role first.", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name),
			}
		}
	}

	if n.ResourceKind == k8s.KindClusterRoleBindings && g.Index != nil && g.Index.Input != nil {
		for _, crb := range g.Index.Input.ClusterRoleBindings {
			if crb.Name != n.Name {
				continue
			}
			var kept []rbacv1.Subject
			var removed []string
			for _, sub := range crb.Subjects {
				cs := subjectToCanonical(sub, "")
				if offendingSubjects[SubjectNodeID(cs)] || (crb.Name == "cluster-admin" && IsClusterAdminTamperedSubject(sub)) {
					removed = append(removed, string(cs.Key))
					continue
				}
				kept = append(kept, sub)
			}
			if len(kept) > 0 && len(removed) > 0 {
				patchBytes, _ := json.Marshal(map[string]any{"subjects": kept})
				crbCopy := crb.DeepCopy()
				crbCopy.ManagedFields = nil
				crbCopy.ResourceVersion = ""
				crbCopy.UID = ""
				crbCopy.Subjects = kept
				crbCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"}
				yBytes, _ := yaml.Marshal(crbCopy)
				return &RemediationPlan{
					TargetKind:    k8s.KindClusterRoleBindings,
					Name:          crb.Name,
					ActionType:    "REMOVE_SUBJECT",
					Impact:        impact,
					KubectlCmd:    fmt.Sprintf("kubectl patch clusterrolebinding %s --type=merge -p %s", shellSingleQuote(crb.Name), shellSingleQuote(string(patchBytes))),
					SuggestedYAML: string(yBytes),
					PatchType:     types.MergePatchType,
					NativePatch:   patchBytes,
					SafetyNotes:   fmt.Sprintf("Removes subject(s) [%s] from ClusterRoleBinding/%s while preserving %d subject(s).", strings.Join(removed, ", "), crb.Name, len(kept)),
				}
			}
			if len(removed) == 0 {
				return &RemediationPlan{
					TargetKind:  k8s.KindClusterRoleBindings,
					Name:        crb.Name,
					ActionType:  "REVIEW_BINDING",
					Impact:      impact,
					KubectlCmd:  fmt.Sprintf("kubectl get clusterrolebinding %s -o yaml", shellSingleQuote(crb.Name)),
					SafetyNotes: fmt.Sprintf("No individual offending subject matched automatically in ClusterRoleBinding/%s; review subjects manually before modifying.", crb.Name),
				}
			}
			return &RemediationPlan{
				TargetKind:   k8s.KindClusterRoleBindings,
				Name:         crb.Name,
				ActionType:   "DELETE_BINDING",
				Impact:       impact,
				KubectlCmd:   fmt.Sprintf("kubectl delete clusterrolebinding %s", shellSingleQuote(crb.Name)),
				DeleteTarget: true,
				SafetyNotes:  fmt.Sprintf("Deletes ClusterRoleBinding/%s granting ClusterRole/%s cluster-wide. Verify no critical controller relies on it.", crb.Name, crb.RoleRef.Name),
			}
		}
	}

	// Fallback if raw object was not found
	cmd := fmt.Sprintf("kubectl get clusterrolebinding %s -o yaml", shellSingleQuote(n.Name))
	if n.ResourceKind == k8s.KindRoleBindings {
		cmd = fmt.Sprintf("kubectl -n %s get rolebinding %s -o yaml", shellSingleQuote(n.Namespace), shellSingleQuote(n.Name))
	}
	return &RemediationPlan{
		TargetKind:  n.ResourceKind,
		Namespace:   n.Namespace,
		Name:        n.Name,
		ActionType:  "REVIEW_BINDING",
		Impact:      impact,
		KubectlCmd:  cmd,
		SafetyNotes: "Raw binding object was not present in snapshot; inspect and modify binding manually.",
	}
}

func matchingAggregationLabels(g *AttackGraph, cr *rbacv1.ClusterRole) []string {
	if g == nil || g.Index == nil || cr == nil || len(cr.Labels) == 0 {
		return nil
	}
	ls := labels.Set(cr.Labels)
	matchedKeys := make(map[string]bool)
	for _, exp := range g.Index.ExpandedCRs {
		if exp == nil || exp.ClusterRole.Name == cr.Name || exp.ClusterRole.AggregationRule == nil {
			continue
		}
		for _, selSpec := range exp.ClusterRole.AggregationRule.ClusterRoleSelectors {
			sel, err := metav1.LabelSelectorAsSelector(&selSpec)
			if err != nil || !sel.Matches(ls) {
				continue
			}
			for k := range selSpec.MatchLabels {
				if _, exists := cr.Labels[k]; exists {
					matchedKeys[k] = true
				}
			}
			for _, expr := range selSpec.MatchExpressions {
				if _, exists := cr.Labels[expr.Key]; exists {
					matchedKeys[expr.Key] = true
				}
			}
		}
	}
	out := make([]string, 0, len(matchedKeys))
	for k := range matchedKeys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func countRoleBindingConsumers(g *AttackGraph, kind k8s.ResourceKind, ns, name string) int {
	if g == nil || g.Index == nil || g.Index.Input == nil {
		return 0
	}
	count := 0
	if kind == k8s.KindRoles {
		for _, rb := range g.Index.Input.RoleBindings {
			if rb.Namespace == ns && rb.RoleRef.Kind == "Role" && rb.RoleRef.Name == name {
				count++
			}
		}
	} else if kind == k8s.KindClusterRoles {
		for _, rb := range g.Index.Input.RoleBindings {
			if rb.RoleRef.Kind == "ClusterRole" && rb.RoleRef.Name == name {
				count++
			}
		}
		for _, crb := range g.Index.Input.ClusterRoleBindings {
			if crb.RoleRef.Kind == "ClusterRole" && crb.RoleRef.Name == name {
				count++
			}
		}
	}
	return count
}

func synthesizeRoleRemediation(g *AttackGraph, n *GraphNode, impact string) *RemediationPlan {
	// Case 1: Aggregated child ClusterRole -> remove ONLY the exact labels matched by parent AggregationRule selectors!
	if n.Metadata != nil && n.Metadata["aggregatesInto"] != nil && g.Index != nil {
		if exp, ok := g.Index.ExpandedCRs[n.Name]; ok {
			cr := exp.ClusterRole
			removedLabels := matchingAggregationLabels(g, &cr)
			if len(removedLabels) > 0 {
				labelPatches := make(map[string]any, len(removedLabels))
				for _, k := range removedLabels {
					labelPatches[k] = nil
				}
				patchBytes, _ := json.Marshal(map[string]any{
					"metadata": map[string]any{"labels": labelPatches},
				})
				return &RemediationPlan{
					TargetKind:  k8s.KindClusterRoles,
					Name:        cr.Name,
					ActionType:  "REMOVE_AGGREGATION_LABEL",
					Impact:      impact,
					KubectlCmd:  fmt.Sprintf("kubectl patch clusterrole %s --type=merge -p %s", shellSingleQuote(cr.Name), shellSingleQuote(string(patchBytes))),
					PatchType:   types.MergePatchType,
					NativePatch: patchBytes,
					SafetyNotes: fmt.Sprintf("Removes aggregation selector label(s) [%s] from ClusterRole/%s so its risky rules stop injecting into parent aggregated ClusterRoles.", strings.Join(removedLabels, ", "), cr.Name),
				}
			}
		}
	}

	// Case 2: Tighten Role / ClusterRole by stripping dangerous rules (RBAC-001..RBAC-014)
	// Safety invariant: NEVER emit a live in-place NativePatch that wipes rules to empty []
	// or mutates a shared / controller-managed aggregated Role in-place. Emit a new split
	// Role YAML (<name>-least-priv) for GitOps migration when live in-place mutation is unsafe.
	if n.ResourceKind == k8s.KindRoles && g.Index != nil {
		if r, ok := g.Index.Roles[n.Namespace+"/"+n.Name]; ok {
			safeRules, stripped := StripHighRiskRules(r.Rules, false)
			consumers := countRoleBindingConsumers(g, k8s.KindRoles, r.Namespace, r.Name)
			rCopy := r.DeepCopy()
			rCopy.ManagedFields = nil
			rCopy.ResourceVersion = ""
			rCopy.UID = ""
			rCopy.Rules = safeRules
			rCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}
			if len(safeRules) == 0 || consumers > 1 {
				rCopy.Name = r.Name + "-least-priv"
				yBytes, _ := yaml.Marshal(rCopy)
				return &RemediationPlan{
					TargetKind:    k8s.KindRoles,
					Namespace:     r.Namespace,
					Name:          r.Name,
					ActionType:    "SPLIT_ROLE_LEAST_PRIV",
					Impact:        impact,
					KubectlCmd:    fmt.Sprintf("k666s rbac gen --tighten %s", shellSingleQuote("Role/"+r.Namespace+"/"+r.Name)),
					SuggestedYAML: string(yBytes),
					SafetyNotes:   fmt.Sprintf("In-place patch skipped for safety (%d safe rule(s) remaining, %d binding consumer(s)). Apply the generated %s YAML and rebind workloads incrementally.", len(safeRules), consumers, rCopy.Name),
				}
			}
			yBytes, _ := yaml.Marshal(rCopy)
			patchBytes, _ := json.Marshal(map[string]any{"rules": safeRules})
			return &RemediationPlan{
				TargetKind:    k8s.KindRoles,
				Namespace:     r.Namespace,
				Name:          r.Name,
				ActionType:    "SPLIT_ROLE_LEAST_PRIV",
				Impact:        impact,
				KubectlCmd:    fmt.Sprintf("kubectl -n %s patch role %s --type=merge -p %s", shellSingleQuote(r.Namespace), shellSingleQuote(r.Name), shellSingleQuote(string(patchBytes))),
				SuggestedYAML: string(yBytes),
				PatchType:     types.MergePatchType,
				NativePatch:   patchBytes,
				SafetyNotes:   fmt.Sprintf("Stripped %d high-risk rule(s) from dedicated Role %s/%s (kept %d safe rule(s)). Validate with Dry-Run before applying.", stripped, r.Namespace, r.Name, len(safeRules)),
			}
		}
	}

	if n.ResourceKind == k8s.KindClusterRoles && g.Index != nil {
		if exp, ok := g.Index.ExpandedCRs[n.Name]; ok {
			cr := exp.ClusterRole
			safeRules, stripped := StripHighRiskRules(cr.Rules, true)
			consumers := countRoleBindingConsumers(g, k8s.KindClusterRoles, "", cr.Name)
			crCopy := cr.DeepCopy()
			crCopy.ManagedFields = nil
			crCopy.ResourceVersion = ""
			crCopy.UID = ""
			crCopy.AggregationRule = nil
			crCopy.Rules = safeRules
			crCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}
			if cr.AggregationRule != nil || len(safeRules) == 0 || consumers > 1 {
				crCopy.Name = cr.Name + "-least-priv"
				yBytes, _ := yaml.Marshal(crCopy)
				reason := fmt.Sprintf("%d safe rule(s) remaining, %d binding consumer(s)", len(safeRules), consumers)
				if cr.AggregationRule != nil {
					reason = "controller-managed aggregated ClusterRole (direct rules patches are overwritten by kube-controller-manager)"
				}
				return &RemediationPlan{
					TargetKind:    k8s.KindClusterRoles,
					Name:          cr.Name,
					ActionType:    "SPLIT_ROLE_LEAST_PRIV",
					Impact:        impact,
					KubectlCmd:    fmt.Sprintf("k666s rbac gen --tighten %s", shellSingleQuote("ClusterRole/"+cr.Name)),
					SuggestedYAML: string(yBytes),
					SafetyNotes:   fmt.Sprintf("In-place patch skipped for safety (%s). Apply generated %s YAML or remove contributing aggregation labels.", reason, crCopy.Name),
				}
			}
			yBytes, _ := yaml.Marshal(crCopy)
			patchBytes, _ := json.Marshal(map[string]any{"rules": safeRules})
			return &RemediationPlan{
				TargetKind:    k8s.KindClusterRoles,
				Name:          cr.Name,
				ActionType:    "SPLIT_ROLE_LEAST_PRIV",
				Impact:        impact,
				KubectlCmd:    fmt.Sprintf("kubectl patch clusterrole %s --type=merge -p %s", shellSingleQuote(cr.Name), shellSingleQuote(string(patchBytes))),
				SuggestedYAML: string(yBytes),
				PatchType:     types.MergePatchType,
				NativePatch:   patchBytes,
				SafetyNotes:   fmt.Sprintf("Stripped %d high-risk rule(s) from dedicated ClusterRole/%s (kept %d safe rule(s)). Validate with Dry-Run before applying.", stripped, cr.Name, len(safeRules)),
			}
		}
	}

	return &RemediationPlan{
		TargetKind:  n.ResourceKind,
		Namespace:   n.Namespace,
		Name:        n.Name,
		ActionType:  "SPLIT_ROLE_LEAST_PRIV",
		Impact:      impact,
		KubectlCmd:  fmt.Sprintf("k666s rbac gen --tighten %s", shellSingleQuote(string(n.ResourceKind)+"/"+n.Name)),
		SafetyNotes: "Review and scope down dangerous verbs/resources.",
	}
}

func synthesizeSARemediation(n *GraphNode, impact string) *RemediationPlan {
	patchBytes := []byte(`{"automountServiceAccountToken":false}`)
	return &RemediationPlan{
		TargetKind:    k8s.KindServiceAccounts,
		Namespace:     n.Namespace,
		Name:          n.Name,
		ActionType:    "PATCH_AUTOMOUNT_FALSE",
		Impact:        impact,
		KubectlCmd:    fmt.Sprintf("kubectl -n %s patch serviceaccount %s --type=merge -p %s", shellSingleQuote(n.Namespace), shellSingleQuote(n.Name), shellSingleQuote(string(patchBytes))),
		SuggestedYAML: fmt.Sprintf("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: %s\n  namespace: %s\nautomountServiceAccountToken: false\n", n.Name, n.Namespace),
		PatchType:     types.MergePatchType,
		NativePatch:   patchBytes,
		SafetyNotes:   fmt.Sprintf("Disables automatic token mounting on SA %s/%s. Confirm Pods using this SA do not call the Kubernetes API (existing Pods require rollout restart to drop mounted tokens).", n.Namespace, n.Name),
	}
}

func synthesizeWorkloadRemediation(n *GraphNode, impact string) *RemediationPlan {
	hasEscape := false
	if n.Metadata != nil {
		if vecs, ok := n.Metadata["escapeVectors"].([]string); ok && len(vecs) > 0 {
			hasEscape = true
		}
	}
	if hasEscape {
		return &RemediationPlan{
			TargetKind:  n.ResourceKind,
			Namespace:   n.Namespace,
			Name:        n.Name,
			ActionType:  "HARDEN_POD_SECURITY",
			Impact:      impact,
			KubectlCmd:  fmt.Sprintf("kubectl label namespace %s pod-security.kubernetes.io/enforce=restricted --overwrite", shellSingleQuote(n.Namespace)),
			SafetyNotes: fmt.Sprintf("Remove privileged, hostPID, dangerous capabilities, and sensitive hostPath mounts from %s %s/%s and enforce PodSecurity Admission Restricted on namespace %s.", n.ResourceKind.DisplayName(), n.Namespace, n.Name, n.Namespace),
		}
	}

	patchBytes := []byte(`{"spec":{"template":{"spec":{"automountServiceAccountToken":false}}}}`)
	resType := strings.ToLower(string(n.ResourceKind))
	if n.ResourceKind == k8s.KindPods {
		return &RemediationPlan{
			TargetKind:  k8s.KindPods,
			Namespace:   n.Namespace,
			Name:        n.Name,
			ActionType:  "PATCH_AUTOMOUNT_FALSE",
			Impact:      impact,
			KubectlCmd:  fmt.Sprintf("kubectl -n %s patch serviceaccount default --type=merge -p %s", shellSingleQuote(n.Namespace), shellSingleQuote(`{"automountServiceAccountToken":false}`)),
			SafetyNotes: fmt.Sprintf("Standalone Pod %s/%s spec.automountServiceAccountToken is immutable; recreate Pod with automountServiceAccountToken: false and a dedicated minimal SA.", n.Namespace, n.Name),
		}
	}
	return &RemediationPlan{
		TargetKind:  n.ResourceKind,
		Namespace:   n.Namespace,
		Name:        n.Name,
		ActionType:  "PATCH_AUTOMOUNT_FALSE",
		Impact:      impact,
		KubectlCmd:  fmt.Sprintf("kubectl -n %s patch %s %s --type=merge -p %s", shellSingleQuote(n.Namespace), shellSingleQuote(resType), shellSingleQuote(n.Name), shellSingleQuote(string(patchBytes))),
		PatchType:   types.MergePatchType,
		NativePatch: patchBytes,
		SafetyNotes: fmt.Sprintf("Sets spec.template.spec.automountServiceAccountToken=false on %s %s/%s (triggers rolling restart). Confirm application does not talk to kube-apiserver.", n.ResourceKind.DisplayName(), n.Namespace, n.Name),
	}
}

// StripHighRiskRules removes dangerous verbs/resources from a PolicyRule slice, keeping only benign
// least-privilege rules. Returns the tightened rules and count of stripped/modified rules.
func StripHighRiskRules(ruleList []rbacv1.PolicyRule, clusterScoped bool) ([]rbacv1.PolicyRule, int) {
	safe := make([]rbacv1.PolicyRule, 0, len(ruleList))
	stripped := 0
	for _, r := range ruleList {
		hits := ClassifyPolicyRule(r, clusterScoped)
		highRisk := false
		for _, h := range hits {
			if h.Severity <= SeverityHigh {
				highRisk = true
				break
			}
		}
		if !highRisk {
			safe = append(safe, r)
			continue
		}
		stripped++
		// Attempt surgical rule tightening when the rule mixes safe and unsafe resources/verbs:
		// Keep non-sensitive resources with read-only verbs if possible.
		cleanRes := filterSafeResources(r.Resources)
		cleanVerbs := filterSafeVerbs(r.Verbs)
		if len(cleanRes) > 0 && len(cleanVerbs) > 0 && !sliceHasStr(r.APIGroups, "*") {
			cp := *r.DeepCopy()
			cp.Resources = cleanRes
			cp.Verbs = cleanVerbs
			cp.NonResourceURLs = nil
			if !IsHighRiskRule(cp) {
				safe = append(safe, cp)
			}
		}
	}
	return safe, stripped
}

func filterSafeResources(resources []string) []string {
	unsafe := map[string]bool{
		"*": true, "*/*": true, "secrets": true,
		"pods/exec": true, "pods/attach": true, "pods/ephemeralcontainers": true, "pods/proxy": true,
		"serviceaccounts/token": true, "nodes/proxy": true,
		"roles": true, "clusterroles": true, "rolebindings": true, "clusterrolebindings": true,
		"mutatingwebhookconfigurations": true, "validatingwebhookconfigurations": true,
		"validatingadmissionpolicies": true, "validatingadmissionpolicybindings": true,
		"certificatesigningrequests": true, "certificatesigningrequests/approval": true, "signers": true,
		"persistentvolumes": true, "users": true, "groups": true, "userextras": true,
	}
	var out []string
	for _, r := range resources {
		lr := strings.ToLower(r)
		if unsafe[lr] || strings.Contains(lr, "*") {
			continue
		}
		out = append(out, r)
	}
	return out
}

func filterSafeVerbs(verbs []string) []string {
	allowed := map[string]bool{"get": true, "list": true, "watch": true}
	var out []string
	for _, v := range verbs {
		lv := strings.ToLower(v)
		if allowed[lv] {
			out = append(out, lv)
		}
	}
	return out
}
