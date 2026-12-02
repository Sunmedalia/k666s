package rbac

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sdisc "k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
	"k666s/internal/k8s"
)

// APIResourceSpec describes one Kubernetes API resource and its supported verbs for PolicyGen.
type APIResourceSpec struct {
	Group      string
	Name       string // plural resource name (e.g. "pods", "pods/exec", "deployments")
	Namespaced bool
	Verbs      []string
}

// DefaultK8sAPIResources provides an offline Kubernetes v1.31 standard resource catalog
// used when no cluster Discovery API is available (or --offline is set).
var DefaultK8sAPIResources = []APIResourceSpec{
	// core ("")
	{Group: "", Name: "pods", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "pods/log", Namespaced: true, Verbs: []string{"get"}},
	{Group: "", Name: "pods/status", Namespaced: true, Verbs: []string{"get", "update", "patch"}},
	{Group: "", Name: "pods/exec", Namespaced: true, Verbs: []string{"create", "get"}},
	{Group: "", Name: "pods/attach", Namespaced: true, Verbs: []string{"create", "get"}},
	{Group: "", Name: "pods/ephemeralcontainers", Namespaced: true, Verbs: []string{"get", "update", "patch"}},
	{Group: "", Name: "pods/portforward", Namespaced: true, Verbs: []string{"create", "get"}},
	{Group: "", Name: "pods/proxy", Namespaced: true, Verbs: []string{"get", "create", "update", "patch", "delete"}},
	{Group: "", Name: "services", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "endpoints", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "configmaps", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "secrets", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "serviceaccounts", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "serviceaccounts/token", Namespaced: true, Verbs: []string{"create"}},
	{Group: "", Name: "events", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "patch"}},
	{Group: "", Name: "persistentvolumeclaims", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "replicationcontrollers", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "limitranges", Namespaced: true, Verbs: []string{"get", "list", "watch"}},
	{Group: "", Name: "resourcequotas", Namespaced: true, Verbs: []string{"get", "list", "watch"}},
	{Group: "", Name: "nodes", Namespaced: false, Verbs: []string{"get", "list", "watch", "update", "patch"}},
	{Group: "", Name: "nodes/proxy", Namespaced: false, Verbs: []string{"get", "create", "update", "patch"}},
	{Group: "", Name: "nodes/status", Namespaced: false, Verbs: []string{"get", "update", "patch"}},
	{Group: "", Name: "namespaces", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "", Name: "persistentvolumes", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// apps
	{Group: "apps", Name: "deployments", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "apps", Name: "statefulsets", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "apps", Name: "daemonsets", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "apps", Name: "replicasets", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// batch
	{Group: "batch", Name: "jobs", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "batch", Name: "cronjobs", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// networking.k8s.io
	{Group: "networking.k8s.io", Name: "ingresses", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "networking.k8s.io", Name: "networkpolicies", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// discovery.k8s.io
	{Group: "discovery.k8s.io", Name: "endpointslices", Namespaced: true, Verbs: []string{"get", "list", "watch"}},
	// autoscaling
	{Group: "autoscaling", Name: "horizontalpodautoscalers", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// policy
	{Group: "policy", Name: "poddisruptionbudgets", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// coordination.k8s.io
	{Group: "coordination.k8s.io", Name: "leases", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// storage.k8s.io
	{Group: "storage.k8s.io", Name: "storageclasses", Namespaced: false, Verbs: []string{"get", "list", "watch"}},
	// rbac.authorization.k8s.io
	{Group: "rbac.authorization.k8s.io", Name: "roles", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete", "bind", "escalate"}},
	{Group: "rbac.authorization.k8s.io", Name: "rolebindings", Namespaced: true, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "rbac.authorization.k8s.io", Name: "clusterroles", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete", "bind", "escalate"}},
	{Group: "rbac.authorization.k8s.io", Name: "clusterrolebindings", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// certificates.k8s.io
	{Group: "certificates.k8s.io", Name: "certificatesigningrequests", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "delete"}},
	{Group: "certificates.k8s.io", Name: "certificatesigningrequests/approval", Namespaced: false, Verbs: []string{"update"}},
	{Group: "certificates.k8s.io", Name: "signers", Namespaced: false, Verbs: []string{"approve"}},
	// admissionregistration.k8s.io
	{Group: "admissionregistration.k8s.io", Name: "mutatingwebhookconfigurations", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	{Group: "admissionregistration.k8s.io", Name: "validatingwebhookconfigurations", Namespaced: false, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	// apiextensions.k8s.io
	{Group: "apiextensions.k8s.io", Name: "customresourcedefinitions", Namespaced: false, Verbs: []string{"get", "list", "watch"}},
}

// DefaultSensitiveDenyResources lists high-risk escalation resources denied by default in exclusion mode
// when the caller does not explicitly allow them.
var DefaultSensitiveDenyResources = []string{
	"secrets",
	"pods/exec",
	"pods/attach",
	"pods/ephemeralcontainers",
	"pods/proxy",
	"serviceaccounts/token",
	"nodes/proxy",
	"roles",
	"rolebindings",
	"clusterroles",
	"clusterrolebindings",
	"certificatesigningrequests",
	"certificatesigningrequests/approval",
	"signers",
	"mutatingwebhookconfigurations",
	"validatingwebhookconfigurations",
	"persistentvolumes",
}

// DiscoverAPIResources queries the live Kubernetes Discovery API for cluster resources (including CRDs),
// falling back seamlessly to DefaultK8sAPIResources if offline or discovery fails.
func DiscoverAPIResources(ctx context.Context, client *k8s.Client) ([]APIResourceSpec, bool) {
	if client == nil || client.Clientset() == nil {
		return DefaultK8sAPIResources, false
	}
	dc := client.Clientset().Discovery()
	if rc := client.RestConfig(); rc != nil {
		discCfg := rest.CopyConfig(rc)
		timeout := 10 * time.Second
		if ctx != nil {
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem > 0 && rem < timeout {
					timeout = rem
				}
			}
		}
		discCfg.Timeout = timeout
		if boundedDC, derr := k8sdisc.NewDiscoveryClientForConfig(discCfg); derr == nil {
			dc = boundedDC
		}
	}
	_, resLists, err := dc.ServerGroupsAndResources()
	if len(resLists) == 0 && err != nil {
		return DefaultK8sAPIResources, false
	}
	seen := make(map[string]bool)
	var out []APIResourceSpec
	for _, rl := range resLists {
		if rl == nil {
			continue
		}
		group := parseGroupFromGV(rl.GroupVersion)
		for _, r := range rl.APIResources {
			key := group + "/" + r.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			verbs := make([]string, 0, len(r.Verbs))
			for _, v := range r.Verbs {
				verbs = append(verbs, strings.ToLower(v))
			}
			out = append(out, APIResourceSpec{
				Group:      group,
				Name:       r.Name,
				Namespaced: r.Namespaced,
				Verbs:      verbs,
			})
		}
	}
	if len(out) == 0 {
		return DefaultK8sAPIResources, false
	}
	return out, true
}

func parseGroupFromGV(gv string) string {
	parts := strings.SplitN(gv, "/", 2)
	if len(parts) == 1 {
		return "" // core/v1
	}
	return parts[0]
}

// PolicyGenOptions configures Mode A (negative-exclusion) least-privilege Role/ClusterRole generation.
type PolicyGenOptions struct {
	Kind                   string   // "Role" or "ClusterRole"
	Namespace              string   // required for Role (defaults to "default")
	Name                   string   // output Role/ClusterRole name
	AllowVerbs             []string // e.g. ["get", "list", "watch"]
	DenyResources          []string // e.g. ["secrets", "pods/exec", "configmaps"]
	DenyGroups             []string // optional denied API groups
	IncludeDefaultDenylist bool     // also exclude DefaultSensitiveDenyResources
}

// PolicyGenResult holds the generated least-privilege RBAC object and rendered YAML.
type PolicyGenResult struct {
	Kind          string              `json:"kind"`
	Namespace     string              `json:"namespace,omitempty"`
	Name          string              `json:"name"`
	Rules         []rbacv1.PolicyRule `json:"rules"`
	YAML          string              `json:"yaml"`
	Summary       string              `json:"summary"`
	StrippedCount int                 `json:"strippedCount,omitempty"`
	KeptCount     int                 `json:"keptCount,omitempty"`
	UsedDiscovery bool                `json:"usedDiscovery,omitempty"`
}

// GenerateLeastPrivilegePolicy implements Mode A (alcideio/rbac-tool style negative exclusion):
// expands concrete non-wildcard PolicyRules across allowed resources minus denied resources/groups.
func GenerateLeastPrivilegePolicy(opts PolicyGenOptions, catalog []APIResourceSpec) (*PolicyGenResult, error) {
	kind := "Role"
	if strings.EqualFold(strings.TrimSpace(opts.Kind), "ClusterRole") {
		kind = "ClusterRole"
	}
	ns := strings.TrimSpace(opts.Namespace)
	if kind == "Role" && (ns == "" || ns == "all") {
		ns = "default"
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "least-privilege-role"
	}
	if len(catalog) == 0 {
		catalog = DefaultK8sAPIResources
	}

	allowVerbs := make(map[string]bool)
	for _, v := range opts.AllowVerbs {
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv != "" && lv != "*" {
			allowVerbs[lv] = true
		}
	}
	if len(allowVerbs) == 0 {
		allowVerbs["get"] = true
		allowVerbs["list"] = true
		allowVerbs["watch"] = true
	}

	denyRes := make(map[string]bool)
	if opts.IncludeDefaultDenylist {
		for _, r := range DefaultSensitiveDenyResources {
			denyRes[strings.ToLower(r)] = true
		}
	}
	for _, r := range opts.DenyResources {
		res, sub := ParseResourceSubresource(r)
		if res != "" {
			denyRes[FormatResourceSubresource(res, sub)] = true
		}
	}

	denyGrp := make(map[string]bool)
	for _, g := range opts.DenyGroups {
		lg := strings.ToLower(strings.TrimSpace(g))
		if lg == "core" {
			lg = ""
		}
		denyGrp[lg] = true
	}

	// Group eligible resources by (apiGroup, sortedVerbSignature) to emit compact clean PolicyRules.
	type bucketKey struct {
		group   string
		verbSig string
	}
	buckets := make(map[bucketKey][]string)
	verbsBySig := make(map[string][]string)

	for _, spec := range catalog {
		if kind == "Role" && !spec.Namespaced {
			continue
		}
		if denyGrp[strings.ToLower(spec.Group)] {
			continue
		}
		rn := strings.ToLower(spec.Name)
		if denyRes[rn] {
			continue
		}
		// If parent resource is denied (e.g. "secrets" or "pods"), also deny its subresources unless explicitly safe.
		if slash := strings.Index(rn, "/"); slash > 0 && denyRes[rn[:slash]] {
			continue
		}

		// Intersect resource's supported verbs with allowVerbs (when spec.Verbs is empty, use all allowVerbs).
		var matchedVerbs []string
		if len(spec.Verbs) == 0 {
			for v := range allowVerbs {
				matchedVerbs = append(matchedVerbs, v)
			}
		} else {
			for _, sv := range spec.Verbs {
				if allowVerbs[strings.ToLower(sv)] {
					matchedVerbs = append(matchedVerbs, strings.ToLower(sv))
				}
			}
		}
		if len(matchedVerbs) == 0 {
			continue
		}
		sort.Strings(matchedVerbs)
		vSig := strings.Join(matchedVerbs, ",")
		verbsBySig[vSig] = matchedVerbs
		bk := bucketKey{group: spec.Group, verbSig: vSig}
		buckets[bk] = appendUniqueStr(buckets[bk], spec.Name)
	}

	keys := make([]bucketKey, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].group != keys[j].group {
			return keys[i].group < keys[j].group
		}
		return keys[i].verbSig < keys[j].verbSig
	})

	rulesOut := make([]rbacv1.PolicyRule, 0, len(keys))
	totalRes := 0
	for _, k := range keys {
		resList := buckets[k]
		sort.Strings(resList)
		totalRes += len(resList)
		rulesOut = append(rulesOut, rbacv1.PolicyRule{
			APIGroups: []string{k.group},
			Resources: resList,
			Verbs:     verbsBySig[k.verbSig],
		})
	}

	yamlText, err := marshalRoleYAML(kind, ns, name, rulesOut)
	if err != nil {
		return nil, err
	}

	return &PolicyGenResult{
		Kind:      kind,
		Namespace: ns,
		Name:      name,
		Rules:     rulesOut,
		YAML:      yamlText,
		KeptCount: len(rulesOut),
		Summary:   fmt.Sprintf("Generated non-wildcard %s/%s covering %d resource(s) in %d rule(s) (excluded %d denied resource(s)).", kind, name, totalRes, len(rulesOut), len(denyRes)),
	}, nil
}

// TightenRolePolicy implements Mode B: takes an existing Role or ClusterRole from IndexedRBAC,
// strips all rules triggering RBAC-001..RBAC-014, and emits a least-privilege replacement YAML.
// targetRef accepts "ClusterRole/<name>", "Role/<ns>/<name>", or "<name>".
func TightenRolePolicy(idx *IndexedRBAC, targetRef, defaultNS string) (*PolicyGenResult, error) {
	if idx == nil {
		return nil, fmt.Errorf("RBAC index is nil")
	}
	raw := strings.TrimSpace(targetRef)
	if raw == "" {
		return nil, fmt.Errorf("specify --tighten target, e.g. ClusterRole/legacy-dev or Role/prod/app-admin")
	}
	parts := strings.Split(raw, "/")
	var kind, ns, name string
	switch {
	case len(parts) == 3 && strings.EqualFold(parts[0], "Role"):
		kind, ns, name = "Role", parts[1], parts[2]
	case len(parts) == 2 && strings.EqualFold(parts[0], "ClusterRole"):
		kind, name = "ClusterRole", parts[1]
	case len(parts) == 2 && strings.EqualFold(parts[0], "Role"):
		kind, ns, name = "Role", defaultNS, parts[1]
	case len(parts) == 2:
		kind, ns, name = "Role", parts[0], parts[1]
	default:
		// Try ClusterRole first, then Role in defaultNS
		if _, ok := idx.ExpandedCRs[raw]; ok {
			kind, name = "ClusterRole", raw
		} else {
			kind, ns, name = "Role", defaultNS, raw
		}
	}

	if kind == "ClusterRole" {
		exp, ok := idx.ExpandedCRs[name]
		if !ok {
			return nil, fmt.Errorf("ClusterRole %q not found in snapshot", name)
		}
		origRules := make([]rbacv1.PolicyRule, 0, len(exp.Rules))
		for _, ar := range exp.Rules {
			origRules = append(origRules, ar.Rule)
		}
		safeRules, stripped := StripHighRiskRules(origRules, true)
		y, err := marshalRoleYAML("ClusterRole", "", name+"-tightened", safeRules)
		if err != nil {
			return nil, err
		}
		return &PolicyGenResult{
			Kind:          "ClusterRole",
			Name:          name + "-tightened",
			Rules:         safeRules,
			YAML:          y,
			StrippedCount: stripped,
			KeptCount:     len(safeRules),
			Summary:       fmt.Sprintf("Tightened ClusterRole/%s: stripped %d high-risk rule(s), retained %d safe rule(s).", name, stripped, len(safeRules)),
		}, nil
	}

	if ns == "" || ns == "all" {
		ns = "default"
	}
	r, ok := idx.Roles[ns+"/"+name]
	if !ok {
		return nil, fmt.Errorf("Role %s/%s not found in snapshot", ns, name)
	}
	safeRules, stripped := StripHighRiskRules(r.Rules, false)
	y, err := marshalRoleYAML("Role", ns, name+"-tightened", safeRules)
	if err != nil {
		return nil, err
	}
	return &PolicyGenResult{
		Kind:          "Role",
		Namespace:     ns,
		Name:          name + "-tightened",
		Rules:         safeRules,
		YAML:          y,
		StrippedCount: stripped,
		KeptCount:     len(safeRules),
		Summary:       fmt.Sprintf("Tightened Role/%s/%s: stripped %d high-risk rule(s), retained %d safe rule(s).", ns, name, stripped, len(safeRules)),
	}, nil
}

// AuditRecord models a single observed Kubernetes API server audit event (Mode C extension point).
type AuditRecord struct {
	User        string `json:"user"`
	Verb        string `json:"verb"`
	APIGroup    string `json:"apiGroup"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
}

// AuditEventSource is the pluggable interface for ingesting kube-apiserver JSON audit streams.
type AuditEventSource interface {
	ReadEvents(ctx context.Context) ([]AuditRecord, error)
}

// AuditLogAnalyzer synthesizes strict least-privilege RBAC policies from observed API server audit logs.
type AuditLogAnalyzer interface {
	SynthesizePolicy(kind, namespace, name string, records []AuditRecord) (*PolicyGenResult, error)
}

// DefaultAuditLogAnalyzer implements AuditLogAnalyzer by deduplicating observed (apiGroup, resource, verb) tuples.
type DefaultAuditLogAnalyzer struct{}

// SynthesizePolicy compiles observed API calls into minimal non-wildcard RBAC PolicyRules.
func (DefaultAuditLogAnalyzer) SynthesizePolicy(kind, namespace, name string, records []AuditRecord) (*PolicyGenResult, error) {
	if kind == "" {
		kind = "Role"
	}
	if name == "" {
		name = "audit-derived-role"
	}
	type grKey struct {
		group string
		res   string
	}
	verbsByGR := make(map[grKey]map[string]bool)
	for _, rec := range records {
		if rec.Verb == "" || rec.Resource == "" {
			continue
		}
		if kind == "Role" && namespace != "" && rec.Namespace != "" && rec.Namespace != namespace {
			continue
		}
		resName := FormatResourceSubresource(NormalizeResource(rec.Resource), strings.ToLower(rec.Subresource))
		k := grKey{group: strings.ToLower(rec.APIGroup), res: resName}
		if verbsByGR[k] == nil {
			verbsByGR[k] = make(map[string]bool)
		}
		verbsByGR[k][strings.ToLower(rec.Verb)] = true
	}

	keys := make([]grKey, 0, len(verbsByGR))
	for k := range verbsByGR {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].group != keys[j].group {
			return keys[i].group < keys[j].group
		}
		return keys[i].res < keys[j].res
	})

	rulesOut := make([]rbacv1.PolicyRule, 0, len(keys))
	for _, k := range keys {
		var vs []string
		for v := range verbsByGR[k] {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		rulesOut = append(rulesOut, rbacv1.PolicyRule{
			APIGroups: []string{k.group},
			Resources: []string{k.res},
			Verbs:     vs,
		})
	}
	y, err := marshalRoleYAML(kind, namespace, name, rulesOut)
	if err != nil {
		return nil, err
	}
	return &PolicyGenResult{
		Kind:      kind,
		Namespace: namespace,
		Name:      name,
		Rules:     rulesOut,
		YAML:      y,
		KeptCount: len(rulesOut),
		Summary:   fmt.Sprintf("Synthesized %s/%s from %d audit record(s) (%d exact rule(s)).", kind, name, len(records), len(rulesOut)),
	}, nil
}

func marshalRoleYAML(kind, ns, name string, ruleList []rbacv1.PolicyRule) (string, error) {
	if strings.EqualFold(kind, "ClusterRole") {
		cr := &rbacv1.ClusterRole{
			TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"},
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Rules:      ruleList,
		}
		b, err := yaml.Marshal(cr)
		return string(b), err
	}
	r := &rbacv1.Role{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Rules:      ruleList,
	}
	b, err := yaml.Marshal(r)
	return string(b), err
}
