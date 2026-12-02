package discovery

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sdisc "k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/rest"
	"k666s/internal/k8s"
)

var crdResourceGVR = schema.GroupVersionResource{
	Group:    "apiextensions.k8s.io",
	Version:  "v1",
	Resource: "customresourcedefinitions",
}

// PrinterColumn mirrors CRD additionalPrinterColumns metadata.
type PrinterColumn struct {
	Name        string // e.g. "READY", "SYNC STATUS"
	Type        string // string, integer, number, boolean, date
	JSONPath    string // e.g. ".status.sync.status"
	Priority    int32  // 0 = standard view, >0 = wide view
	Description string
}

// ResourceMeta describes any built-in Kubernetes API resource or discovered CRD.
type ResourceMeta struct {
	GVR            schema.GroupVersionResource
	Kind           string           // e.g. "Pod", "Certificate"
	BuiltinKind    k8s.ResourceKind // non-empty for built-in k666s resource views
	Singular       string
	Plural         string
	ShortNames     []string // e.g. ["po"], ["deploy"], ["cert"]
	Namespaced     bool
	IsCRD          bool
	Verbs          map[string]bool // list, watch, get, delete, patch, update
	PrinterColumns []PrinterColumn
}

// DisplayName returns a concise human-readable label for tables and breadcrumbs.
func (m *ResourceMeta) DisplayName() string {
	if m == nil {
		return ""
	}
	if m.BuiltinKind != "" {
		return m.BuiltinKind.DisplayName()
	}
	if m.Kind != "" {
		return m.Kind
	}
	return m.Plural
}

// Registry discovers and resolves built-in resources and CRDs for the active cluster.
type Registry interface {
	Refresh(ctx context.Context) error
	Resolve(query string) (*ResourceMeta, bool)
	ByGVR(gvr schema.GroupVersionResource) (*ResourceMeta, bool)
	ByBuiltin(kind k8s.ResourceKind) (*ResourceMeta, bool)
	FuzzyMatch(prefix string) []*ResourceMeta
	CRDs() []*ResourceMeta
	All() []*ResourceMeta
	Invalidate()
}

// ClusterRegistry implements Registry using CachedDiscoveryClient + dynamicClient
// (reading apiextensions.k8s.io/v1 CRDs with zero extra dependencies).
type ClusterRegistry struct {
	client *k8s.Client

	mu        sync.RWMutex
	gen       uint64
	cached    k8sdisc.CachedDiscoveryInterface
	byGVR     map[schema.GroupVersionResource]*ResourceMeta
	byBuiltin map[k8s.ResourceKind]*ResourceMeta
	aliases   map[string]*ResourceMeta
	all       []*ResourceMeta
	crds      []*ResourceMeta
}

// NewRegistry creates a Registry pre-populated with all built-in k666s resources
// so command palette aliases work immediately even before cluster discovery finishes.
func NewRegistry(client *k8s.Client) *ClusterRegistry {
	r := &ClusterRegistry{
		client:    client,
		byGVR:     make(map[schema.GroupVersionResource]*ResourceMeta),
		byBuiltin: make(map[k8s.ResourceKind]*ResourceMeta),
		aliases:   make(map[string]*ResourceMeta),
	}
	r.seedBuiltinsLocked()
	return r
}

func (r *ClusterRegistry) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen++
	r.cached = nil
	r.byGVR = make(map[schema.GroupVersionResource]*ResourceMeta)
	r.byBuiltin = make(map[k8s.ResourceKind]*ResourceMeta)
	r.aliases = make(map[string]*ResourceMeta)
	r.all = nil
	r.crds = nil
	r.seedBuiltinsLocked()
}

// Refresh queries ServerPreferredResources() with a bounded HTTP timeout (avoiding hangs
// when restCfg.Timeout == 0) and reads apiextensions.k8s.io/v1 CRDs via dynamicClient.
func (r *ClusterRegistry) Refresh(ctx context.Context) error {
	if r.client == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dc := r.client.DiscoveryClient()
	if dc == nil {
		return nil
	}
	// Build a timeout-bounded discovery client from a copied rest.Config so ServerPreferredResources()
	// (which does not accept context.Context) can never hang indefinitely when restCfg.Timeout == 0.
	if rc := r.client.RestConfig(); rc != nil {
		discCfg := rest.CopyConfig(rc)
		timeout := 10 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 && rem < timeout {
				timeout = rem
			}
		}
		discCfg.Timeout = timeout
		if boundedDC, derr := k8sdisc.NewDiscoveryClientForConfig(discCfg); derr == nil {
			dc = boundedDC
		}
	}

	curCtx := r.client.CurrentContext()
	r.mu.Lock()
	gen := r.gen
	cachedDC := memory.NewMemCacheClient(dc)
	r.cached = cachedDC
	r.mu.Unlock()

	cachedDC.Invalidate()
	apiLists, err := cachedDC.ServerPreferredResources()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil && len(apiLists) == 0 && !k8sdisc.IsGroupDiscoveryFailedError(err) {
		return err
	}

	// Optional CRD enrichment using existing dynamicClient (403/404 gracefully skipped).
	crdDefs := r.fetchCRDMetadata(ctx)

	r.mu.Lock()
	defer r.mu.Unlock()
	// Guard against stale cross-cluster refresh overwriting a newer context's discovery cache.
	if ctx.Err() != nil || r.gen != gen || r.client.CurrentContext() != curCtx {
		return ctx.Err()
	}

	// Rebuild index starting from built-ins so canonical views always remain reachable.
	r.byGVR = make(map[schema.GroupVersionResource]*ResourceMeta)
	r.byBuiltin = make(map[k8s.ResourceKind]*ResourceMeta)
	r.aliases = make(map[string]*ResourceMeta)
	r.all = nil
	r.crds = nil
	r.seedBuiltinsLocked()

	for _, list := range apiLists {
		if list == nil {
			continue
		}
		gv, perr := schema.ParseGroupVersion(list.GroupVersion)
		if perr != nil {
			continue
		}
		for _, ar := range list.APIResources {
			// Skip subresources like pods/status, deployments/scale.
			if strings.Contains(ar.Name, "/") {
				continue
			}
			verbs := make(map[string]bool, len(ar.Verbs))
			for _, v := range ar.Verbs {
				verbs[v] = true
			}
			if !verbs["list"] {
				continue
			}

			gvr := schema.GroupVersionResource{
				Group:    gv.Group,
				Version:  gv.Version,
				Resource: ar.Name,
			}

			if existing, ok := r.byGVR[gvr]; ok {
				existing.Verbs = verbs
				if len(ar.ShortNames) > 0 {
					existing.ShortNames = mergeUniqueStrings(existing.ShortNames, ar.ShortNames)
				}
				if ar.SingularName != "" {
					existing.Singular = ar.SingularName
				}
				r.indexAliasesLocked(existing)
				continue
			}

			meta := &ResourceMeta{
				GVR:        gvr,
				Kind:       ar.Kind,
				Singular:   ar.SingularName,
				Plural:     ar.Name,
				ShortNames: append([]string(nil), ar.ShortNames...),
				Namespaced: ar.Namespaced,
				Verbs:      verbs,
			}
			if crd, ok := crdDefs[gvr]; ok {
				meta.IsCRD = true
				meta.PrinterColumns = crd.PrinterColumns
				if len(crd.ShortNames) > 0 {
					meta.ShortNames = mergeUniqueStrings(meta.ShortNames, crd.ShortNames)
				}
				if crd.Singular != "" && meta.Singular == "" {
					meta.Singular = crd.Singular
				}
			} else if isCustomGroup(gv.Group) {
				meta.IsCRD = true
			}
			r.registerMetaLocked(meta)
		}
	}

	// Also register any CRDs returned by CRD list that weren't in preferred discovery (e.g., partial group error).
	for gvr, crd := range crdDefs {
		if _, exists := r.byGVR[gvr]; !exists {
			meta := &ResourceMeta{
				GVR:            gvr,
				Kind:           crd.Kind,
				Singular:       crd.Singular,
				Plural:         crd.Plural,
				ShortNames:     crd.ShortNames,
				Namespaced:     crd.Namespaced,
				IsCRD:          true,
				Verbs:          map[string]bool{"list": true, "watch": true, "get": true, "delete": true, "update": true},
				PrinterColumns: crd.PrinterColumns,
			}
			r.registerMetaLocked(meta)
		}
	}

	r.rebuildSortedSlicesLocked()
	return nil
}

// RegisterManual allows tests or callers to register a synthetic ResourceMeta (e.g. mock CRD).
func (r *ClusterRegistry) RegisterManual(meta *ResourceMeta) {
	if meta == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registerMetaLocked(meta)
	r.rebuildSortedSlicesLocked()
}

func (r *ClusterRegistry) fetchCRDMetadata(ctx context.Context) map[schema.GroupVersionResource]*ResourceMeta {
	out := make(map[schema.GroupVersionResource]*ResourceMeta)
	if r.client == nil || r.client.DynamicClient() == nil {
		return out
	}
	list, err := r.client.DynamicClient().Resource(crdResourceGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		// 403 Forbidden or 404 NotFound -> silently degrade, built-ins remain 100% functional.
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
			return out
		}
		return out
	}
	for i := range list.Items {
		if meta, ok := parseCRDUnstructured(&list.Items[i]); ok {
			out[meta.GVR] = meta
		}
	}
	return out
}

// ParseCRDUnstructured extracts GVR, names, scope, and additionalPrinterColumns from
// an apiextensions.k8s.io/v1 CustomResourceDefinition Unstructured object.
func ParseCRDUnstructured(u *unstructured.Unstructured) (*ResourceMeta, bool) {
	return parseCRDUnstructured(u)
}

func parseCRDUnstructured(u *unstructured.Unstructured) (*ResourceMeta, bool) {
	if u == nil {
		return nil, false
	}
	spec, ok := u.Object["spec"].(map[string]any)
	if !ok {
		return nil, false
	}
	group, _ := spec["group"].(string)
	scope, _ := spec["scope"].(string)
	names, _ := spec["names"].(map[string]any)
	plural, _ := names["plural"].(string)
	singular, _ := names["singular"].(string)
	kind, _ := names["kind"].(string)
	if plural == "" {
		return nil, false
	}
	var shortNames []string
	if rawShort, ok := names["shortNames"].([]any); ok {
		for _, item := range rawShort {
			if s, ok := item.(string); ok && s != "" {
				shortNames = append(shortNames, s)
			}
		}
	}

	versions, _ := spec["versions"].([]any)
	var chosenVersion string
	var cols []PrinterColumn
	for _, rawV := range versions {
		vm, ok := rawV.(map[string]any)
		if !ok {
			continue
		}
		vName, _ := vm["name"].(string)
		served, _ := vm["served"].(bool)
		storage, _ := vm["storage"].(bool)
		if vName == "" || !served {
			continue
		}
		if chosenVersion == "" || storage {
			chosenVersion = vName
			cols = extractPrinterColumns(vm)
			if storage {
				break
			}
		}
	}
	if chosenVersion == "" {
		return nil, false
	}

	return &ResourceMeta{
		GVR: schema.GroupVersionResource{
			Group:    group,
			Version:  chosenVersion,
			Resource: plural,
		},
		Kind:           kind,
		Singular:       singular,
		Plural:         plural,
		ShortNames:     shortNames,
		Namespaced:     strings.EqualFold(scope, "Namespaced"),
		IsCRD:          true,
		PrinterColumns: cols,
	}, true
}

func extractPrinterColumns(versionMap map[string]any) []PrinterColumn {
	rawCols, ok := versionMap["additionalPrinterColumns"].([]any)
	if !ok {
		return nil
	}
	cols := make([]PrinterColumn, 0, len(rawCols))
	for _, rc := range rawCols {
		cm, ok := rc.(map[string]any)
		if !ok {
			continue
		}
		name, _ := cm["name"].(string)
		colType, _ := cm["type"].(string)
		jsonPath, _ := cm["jsonPath"].(string)
		desc, _ := cm["description"].(string)
		var prio int32
		switch pv := cm["priority"].(type) {
		case int64:
			prio = int32(pv)
		case float64:
			prio = int32(pv)
		}
		if name == "" || jsonPath == "" {
			continue
		}
		cols = append(cols, PrinterColumn{
			Name:        name,
			Type:        colType,
			JSONPath:    jsonPath,
			Priority:    prio,
			Description: desc,
		})
	}
	return cols
}

func (r *ClusterRegistry) Resolve(query string) (*ResourceMeta, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if m, ok := r.aliases[q]; ok {
		return m, true
	}
	// Try matching plural.group format (e.g. certificates.cert-manager.io)
	for _, m := range r.all {
		if m.GVR.Group != "" && strings.ToLower(m.Plural+"."+m.GVR.Group) == q {
			return m, true
		}
		if strings.ToLower(m.GVR.Resource) == q {
			return m, true
		}
	}
	return nil, false
}

func (r *ClusterRegistry) ByGVR(gvr schema.GroupVersionResource) (*ResourceMeta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.byGVR[gvr]
	return m, ok
}

func (r *ClusterRegistry) ByBuiltin(kind k8s.ResourceKind) (*ResourceMeta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.byBuiltin[kind]
	return m, ok
}

func (r *ClusterRegistry) CRDs() []*ResourceMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*ResourceMeta, len(r.crds))
	copy(out, r.crds)
	return out
}

func (r *ClusterRegistry) All() []*ResourceMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*ResourceMeta, len(r.all))
	copy(out, r.all)
	return out
}

// FuzzyMatch ranks built-in resources and CRDs matching prefix for the ':' Command Palette.
func (r *ClusterRegistry) FuzzyMatch(prefix string) []*ResourceMeta {
	q := strings.ToLower(strings.TrimSpace(prefix))
	r.mu.RLock()
	defer r.mu.RUnlock()

	type scored struct {
		meta  *ResourceMeta
		score int
	}
	var hits []scored
	for _, m := range r.all {
		sc := matchScore(m, q)
		if sc >= 0 {
			hits = append(hits, scored{meta: m, score: sc})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score < hits[j].score
		}
		if hits[i].meta.IsCRD != hits[j].meta.IsCRD {
			return !hits[i].meta.IsCRD
		}
		return hits[i].meta.Plural < hits[j].meta.Plural
	})
	out := make([]*ResourceMeta, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.meta)
	}
	return out
}

func matchScore(m *ResourceMeta, q string) int {
	if q == "" {
		if m.IsCRD {
			return 50
		}
		return 10
	}
	plural := strings.ToLower(m.Plural)
	kind := strings.ToLower(m.Kind)
	singular := strings.ToLower(m.Singular)
	full := plural
	if m.GVR.Group != "" {
		full = plural + "." + strings.ToLower(m.GVR.Group)
	}
	for _, sn := range m.ShortNames {
		lsn := strings.ToLower(sn)
		if lsn == q {
			return 0
		}
		if strings.HasPrefix(lsn, q) {
			return 2
		}
	}
	if plural == q || singular == q || kind == q || full == q {
		return 1
	}
	if strings.HasPrefix(plural, q) || strings.HasPrefix(kind, q) || strings.HasPrefix(singular, q) {
		return 3
	}
	if strings.Contains(plural, q) || strings.Contains(kind, q) || strings.Contains(full, q) {
		return 5
	}
	if subseqMatch(plural, q) || subseqMatch(kind, q) {
		return 8
	}
	return -1
}

func subseqMatch(text, pat string) bool {
	if pat == "" {
		return true
	}
	pi := 0
	for ti := 0; ti < len(text) && pi < len(pat); ti++ {
		if text[ti] == pat[pi] {
			pi++
		}
	}
	return pi == len(pat)
}

func (r *ClusterRegistry) registerMetaLocked(meta *ResourceMeta) {
	r.byGVR[meta.GVR] = meta
	if meta.BuiltinKind != "" {
		r.byBuiltin[meta.BuiltinKind] = meta
	}
	r.indexAliasesLocked(meta)
}

func (r *ClusterRegistry) indexAliasesLocked(meta *ResourceMeta) {
	add := func(alias string, force bool) {
		a := strings.ToLower(strings.TrimSpace(alias))
		if a == "" {
			return
		}
		if existing, exists := r.aliases[a]; !exists || force || (!meta.IsCRD && existing.IsCRD) {
			r.aliases[a] = meta
		}
	}
	add(meta.Plural, false)
	add(meta.Singular, false)
	add(meta.Kind, false)
	if meta.BuiltinKind != "" {
		add(string(meta.BuiltinKind), true)
	}
	if meta.GVR.Group != "" {
		add(meta.Plural+"."+meta.GVR.Group, true)
	}
	for _, sn := range meta.ShortNames {
		add(sn, false)
	}
}

func (r *ClusterRegistry) rebuildSortedSlicesLocked() {
	r.all = make([]*ResourceMeta, 0, len(r.byGVR))
	r.crds = nil
	for _, m := range r.byGVR {
		r.all = append(r.all, m)
		if m.IsCRD {
			r.crds = append(r.crds, m)
		}
	}
	sort.Slice(r.all, func(i, j int) bool {
		if r.all[i].IsCRD != r.all[j].IsCRD {
			return !r.all[i].IsCRD
		}
		if r.all[i].Plural != r.all[j].Plural {
			return r.all[i].Plural < r.all[j].Plural
		}
		return r.all[i].GVR.Group < r.all[j].GVR.Group
	})
	sort.Slice(r.crds, func(i, j int) bool {
		if r.crds[i].Kind != r.crds[j].Kind {
			return r.crds[i].Kind < r.crds[j].Kind
		}
		return r.crds[i].GVR.Group < r.crds[j].GVR.Group
	})
}

func (r *ClusterRegistry) seedBuiltinsLocked() {
	type seed struct {
		kind       k8s.ResourceKind
		apiKind    string
		singular   string
		shortNames []string
	}
	builtins := []seed{
		{k8s.KindPods, "Pod", "pod", []string{"po"}},
		{k8s.KindDeployments, "Deployment", "deployment", []string{"deploy", "dp"}},
		{k8s.KindStatefulSets, "StatefulSet", "statefulset", []string{"sts"}},
		{k8s.KindDaemonSets, "DaemonSet", "daemonset", []string{"ds"}},
		{k8s.KindJobs, "Job", "job", []string{"job"}},
		{k8s.KindCronJobs, "CronJob", "cronjob", []string{"cj"}},
		{k8s.KindServices, "Service", "service", []string{"svc"}},
		{k8s.KindIngresses, "Ingress", "ingress", []string{"ing"}},
		{k8s.KindEndpoints, "Endpoints", "endpoints", []string{"ep"}},
		{k8s.KindNetworkPolicies, "NetworkPolicy", "networkpolicy", []string{"netpol", "np"}},
		{k8s.KindConfigMaps, "ConfigMap", "configmap", []string{"cm"}},
		{k8s.KindSecrets, "Secret", "secret", []string{"sec"}},
		{k8s.KindPVCs, "PersistentVolumeClaim", "persistentvolumeclaim", []string{"pvc"}},
		{k8s.KindPVs, "PersistentVolume", "persistentvolume", []string{"pv"}},
		{k8s.KindStorageClasses, "StorageClass", "storageclass", []string{"sc"}},
		{k8s.KindNodes, "Node", "node", []string{"no"}},
		{k8s.KindNamespaces, "Namespace", "namespace", []string{"ns"}},
		{k8s.KindEvents, "Event", "event", []string{"ev"}},
		{k8s.KindServiceAccounts, "ServiceAccount", "serviceaccount", []string{"sa"}},
		{k8s.KindRoles, "Role", "role", []string{"role"}},
		{k8s.KindClusterRoles, "ClusterRole", "clusterrole", []string{"cr"}},
		{k8s.KindRoleBindings, "RoleBinding", "rolebinding", []string{"rb"}},
		{k8s.KindClusterRoleBindings, "ClusterRoleBinding", "clusterrolebinding", []string{"crb"}},
	}
	for _, b := range builtins {
		gvr, namespaced, ok := k8s.ResourceKindToGVR(b.kind)
		if !ok {
			continue
		}
		meta := &ResourceMeta{
			GVR:         gvr,
			Kind:        b.apiKind,
			BuiltinKind: b.kind,
			Singular:    b.singular,
			Plural:      gvr.Resource,
			ShortNames:  b.shortNames,
			Namespaced:  namespaced,
			Verbs:       map[string]bool{"list": true, "watch": true, "get": true, "delete": true, "update": true},
		}
		r.registerMetaLocked(meta)
	}
	// Register CRDs meta itself so `:crd` lets users browse CustomResourceDefinitions directly.
	r.registerMetaLocked(&ResourceMeta{
		GVR:        crdResourceGVR,
		Kind:       "CustomResourceDefinition",
		Singular:   "customresourcedefinition",
		Plural:     "customresourcedefinitions",
		ShortNames: []string{"crd", "crds"},
		Namespaced: false,
		IsCRD:      false,
		Verbs:      map[string]bool{"list": true, "watch": true, "get": true},
		PrinterColumns: []PrinterColumn{
			{Name: "GROUP", Type: "string", JSONPath: ".spec.group"},
			{Name: "KIND", Type: "string", JSONPath: ".spec.names.kind"},
			{Name: "SCOPE", Type: "string", JSONPath: ".spec.scope"},
		},
	})
	r.rebuildSortedSlicesLocked()
}

func isCustomGroup(group string) bool {
	if group == "" {
		return false
	}
	builtinGroups := map[string]bool{
		"apps":                         true,
		"batch":                        true,
		"autoscaling":                  true,
		"networking.k8s.io":            true,
		"storage.k8s.io":               true,
		"rbac.authorization.k8s.io":    true,
		"admissionregistration.k8s.io": true,
		"apiextensions.k8s.io":         true,
		"apiregistration.k8s.io":       true,
		"authentication.k8s.io":        true,
		"authorization.k8s.io":         true,
		"certificates.k8s.io":          true,
		"coordination.k8s.io":          true,
		"discovery.k8s.io":             true,
		"events.k8s.io":                true,
		"flowcontrol.apiserver.k8s.io": true,
		"node.k8s.io":                  true,
		"policy":                       true,
		"scheduling.k8s.io":            true,
		"metrics.k8s.io":               true,
	}
	return !builtinGroups[group]
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
