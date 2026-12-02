package store

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/cache"
	"k666s/internal/k8s"
)

// Core snapshot GVRs started eagerly for Overview, Health Diagnostics, and core tables.
var CoreSnapshotGVRs = []struct {
	GVR        schema.GroupVersionResource
	Namespaced bool
}{
	{schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}, true},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, true},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, true},
	{schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, true},
	{schema.GroupVersionResource{Group: "", Version: "v1", Resource: "services"}, true},
	{schema.GroupVersionResource{Group: "", Version: "v1", Resource: "endpoints"}, true},
	{schema.GroupVersionResource{Group: "", Version: "v1", Resource: "events"}, true},
	{schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}, false},
	{schema.GroupVersionResource{Group: "", Version: "v1", Resource: "serviceaccounts"}, true},
	{schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}, true},
	{schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}, false},
	{schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}, true},
	{schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}, false},
}

// EventSubscriber receives live unstructured Add/Update/Delete callbacks for a watched GVR.
type EventSubscriber func(eventType string, obj *unstructured.Unstructured)

// ClusterStore provides thread-safe cached reads and event-driven change notifications.
type ClusterStore interface {
	StartScope(ctx context.Context, generation uint64, namespace string) (<-chan WatchBatch, error)
	EnsureGVR(gvr schema.GroupVersionResource, namespaced bool) error
	ListUnstructured(gvr schema.GroupVersionResource, namespace string) ([]*unstructured.Unstructured, AccessState, error)
	GetUnstructured(ctx context.Context, gvr schema.GroupVersionResource, namespace, name string) (*unstructured.Unstructured, error)
	SnapshotFromCache(namespace string) *k8s.ClusterSnapshot
	Warnings() []string
	AccessState(gvr schema.GroupVersionResource) AccessState
	IsNamespaceScopedFallback() bool
	SubscribeGVR(gvr schema.GroupVersionResource, fn EventSubscriber) func()
	Shutdown()
}

type informerEntry struct {
	gvr          schema.GroupVersionResource
	namespaced   bool
	watchNS      string // "" means NamespaceAll
	informer     cache.SharedIndexInformer
	cancel       context.CancelFunc
	stopCh       chan struct{}
	stopOnce     sync.Once
	fallbackOnce sync.Once
}

func (e *informerEntry) stop() {
	e.stopOnce.Do(func() {
		if e.cancel != nil {
			e.cancel()
		}
		close(e.stopCh)
	})
}

type subscriberEntry struct {
	id uint64
	fn EventSubscriber
}

// InformerStore implements ClusterStore using per-GVR dynamic SharedIndexInformers
// with 403 circuit breaking, automatic cluster->namespace fallback, and debounced batching.
type InformerStore struct {
	client          *k8s.Client
	debounce        time.Duration
	maxWait         time.Duration
	metricsInterval time.Duration

	mu              sync.RWMutex
	scopeCtx        context.Context
	scopeCancel     context.CancelFunc
	started         bool
	activeContext   string
	targetNS        string // logical user-selected namespace ("all" or specific ns)
	nsScopedMode    bool   // true after cluster-wide 403 forced single-NS fallback
	nsScopedWatchNS string // active namespace when nsScopedMode is true
	generation      uint64

	informers map[schema.GroupVersionResource]*informerEntry
	guard     *RBACWatchGuard
	coalescer *WatchCoalescer
	metrics   *MetricsPoller
	wg        sync.WaitGroup

	subMu       sync.RWMutex
	nextSubID   uint64
	subscribers map[schema.GroupVersionResource][]subscriberEntry
}

// Options tunes timings for InformerStore (zero values use production defaults).
type Options struct {
	Debounce        time.Duration
	MaxWait         time.Duration
	MetricsInterval time.Duration
}

// NewClusterStore builds a ClusterStore backed by client.DynamicClient().
func NewClusterStore(client *k8s.Client, opts ...Options) *InformerStore {
	k8s.SilenceKlog()
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.Debounce <= 0 {
		o.Debounce = 100 * time.Millisecond
	}
	if o.MaxWait <= 0 {
		o.MaxWait = 300 * time.Millisecond
	}
	if o.MetricsInterval <= 0 {
		o.MetricsInterval = 15 * time.Second
	}
	s := &InformerStore{
		client:          client,
		debounce:        o.Debounce,
		maxWait:         o.MaxWait,
		metricsInterval: o.MetricsInterval,
		informers:       make(map[schema.GroupVersionResource]*informerEntry),
		guard:           NewRBACWatchGuard(),
		subscribers:     make(map[schema.GroupVersionResource][]subscriberEntry),
	}
	return s
}

// StartScope initializes or reuses informers for the target generation and namespace.
// When cluster-wide watch is active (not fallen back to single-NS mode) and the context is unchanged,
// switching namespaces performs O(1) in-memory filtering with 0ms latency and zero reconnects.
func (s *InformerStore) StartScope(ctx context.Context, generation uint64, namespace string) (<-chan WatchBatch, error) {
	if s.client == nil || s.client.DynamicClient() == nil {
		return nil, fmt.Errorf("dynamic kubernetes client is not initialized")
	}
	if namespace == "" {
		namespace = "all"
	}
	curCtxName := s.client.CurrentContext()

	s.mu.Lock()
	// Fast path: same cluster context, already running in cluster-wide mode with no denied GVRs -> 0ms local NS filter!
	// If any GVR was previously denied (e.g. startup on -n all in a namespace-scoped RBAC cluster) and the user
	// switches to a specific namespace, take the slow path so stopped informers restart scoped to that namespace.
	hasDenied := s.guard.HasDegradedOrDenied()
	if s.started && s.activeContext == curCtxName && !s.nsScopedMode && s.coalescer != nil && !(hasDenied && namespace != "all") {
		s.targetNS = namespace
		s.generation = generation
		s.coalescer.SetGeneration(generation)
		if s.metrics != nil {
			s.metrics.SetNamespace(namespace)
		}
		gvrs := make([]schema.GroupVersionResource, 0, len(s.informers))
		for g := range s.informers {
			gvrs = append(gvrs, g)
		}
		ch := s.coalescer.Channel()
		coalescer := s.coalescer
		s.mu.Unlock()
		coalescer.FlushNow(gvrs)
		return ch, nil
	}

	// Slow path: first start, context switched, or namespace-scoped fallback switching to a new namespace.
	sameCtx := s.activeContext == curCtxName
	wasNSScoped := s.nsScopedMode || (sameCtx && hasDenied && namespace != "all")
	if s.started {
		s.mu.Unlock()
		s.Shutdown()
		s.mu.Lock()
	}

	if ctx == nil {
		ctx = context.Background()
	}
	scopeCtx, scopeCancel := context.WithCancel(ctx)
	s.scopeCtx = scopeCtx
	s.scopeCancel = scopeCancel
	s.started = true
	s.activeContext = curCtxName
	s.targetNS = namespace
	s.generation = generation
	// Reset fallback state on context switch; preserve if only switching namespace in same restricted cluster.
	if sameCtx && wasNSScoped && namespace != "all" {
		s.nsScopedMode = true
		s.nsScopedWatchNS = namespace
	} else {
		s.nsScopedMode = false
		s.nsScopedWatchNS = ""
	}
	s.guard.Reset()

	s.coalescer = NewWatchCoalescer(
		generation,
		s.debounce,
		s.maxWait,
		s.guard.Warnings,
		func() string {
			if s.guard.HasDegradedOrDenied() {
				return "DEGRADED"
			}
			return "LIVE"
		},
	)
	s.metrics = NewMetricsPoller(s.client, s.metricsInterval, func() {
		s.mu.RLock()
		c := s.coalescer
		s.mu.RUnlock()
		if c != nil {
			c.MarkDirty(schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"})
			c.MarkDirty(schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"})
		}
	})
	s.metrics.Start(scopeCtx, namespace)
	ch := s.coalescer.Channel()
	s.mu.Unlock()

	// Start core snapshot GVRs lazily in background-synced SharedIndexInformers.
	for _, spec := range CoreSnapshotGVRs {
		_ = s.EnsureGVR(spec.GVR, spec.Namespaced)
	}
	return ch, nil
}

// EnsureGVR lazily starts a SharedIndexInformer for gvr if not already running.
func (s *InformerStore) EnsureGVR(gvr schema.GroupVersionResource, namespaced bool) error {
	s.mu.Lock()
	if !s.started || s.client == nil || s.client.DynamicClient() == nil {
		s.mu.Unlock()
		return fmt.Errorf("store not started")
	}
	if _, exists := s.informers[gvr]; exists {
		s.mu.Unlock()
		return nil
	}
	watchNS := metav1.NamespaceAll
	if namespaced && s.nsScopedMode && s.nsScopedWatchNS != "" && s.nsScopedWatchNS != "all" {
		watchNS = s.nsScopedWatchNS
	}
	entry := s.startInformerLocked(gvr, namespaced, watchNS)
	s.informers[gvr] = entry
	s.mu.Unlock()
	return nil
}

func (s *InformerStore) startInformerLocked(gvr schema.GroupVersionResource, namespaced bool, watchNS string) *informerEntry {
	dyn := s.client.DynamicClient()
	gvrCtx, gvrCancel := context.WithCancel(s.scopeCtx)
	stopCh := make(chan struct{})
	entry := &informerEntry{
		gvr:        gvr,
		namespaced: namespaced,
		watchNS:    watchNS,
		cancel:     gvrCancel,
		stopCh:     stopCh,
	}

	resourceClient := func() dynamic.ResourceInterface {
		if namespaced && watchNS != metav1.NamespaceAll {
			return dyn.Resource(gvr).Namespace(watchNS)
		}
		return dyn.Resource(gvr)
	}

	handleErr := func(err error) {
		if err == nil || gvrCtx.Err() != nil {
			return
		}
		if IsForbiddenError(err) {
			// If cluster-wide List/Watch on a namespaced resource returned 403 while a specific
			// namespace is active, auto-fallback to single-namespace Informer!
			if namespaced && watchNS == metav1.NamespaceAll {
				s.mu.RLock()
				targetNS := s.targetNS
				s.mu.RUnlock()
				if targetNS != "" && targetNS != "all" {
					entry.fallbackOnce.Do(func() {
						entry.stop()
						s.wg.Add(1)
						go func() {
							defer s.wg.Done()
							s.fallbackToSingleNS(gvr, targetNS)
						}()
					})
					return
				}
			}
			// Permanent 403 circuit breaker: stop informer immediately (zero retry storm!).
			scopeNote := ""
			if watchNS != "" {
				scopeNote = "ns=" + watchNS
			}
			s.guard.MarkDenied(gvr, scopeNote)
			entry.stop()
			s.markDirty(gvr)
			return
		}
		s.guard.MarkDegraded(gvr, err)
		s.markDirty(gvr)
	}

	lw := &cache.ListWatch{
		ListFunc: func(options metav1.ListOptions) (runtime.Object, error) {
			if gvrCtx.Err() != nil {
				return nil, gvrCtx.Err()
			}
			list, err := resourceClient().List(gvrCtx, options)
			if err != nil {
				handleErr(err)
				return nil, err
			}
			s.guard.MarkSynced(gvr)
			s.markDirty(gvr)
			return list, nil
		},
		WatchFunc: func(options metav1.ListOptions) (watch.Interface, error) {
			if gvrCtx.Err() != nil {
				return nil, gvrCtx.Err()
			}
			w, err := resourceClient().Watch(gvrCtx, options)
			if err != nil {
				handleErr(err)
				return nil, err
			}
			return w, nil
		},
	}

	inf := cache.NewSharedIndexInformer(
		lw,
		&unstructured.Unstructured{},
		0, // no periodic full relist; rely on Watch + 410 Gone automatic relist
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
	)
	_ = inf.SetWatchErrorHandler(func(_ *cache.Reflector, err error) {
		handleErr(err)
	})
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			s.guard.MarkSynced(gvr)
			s.markDirty(gvr)
			s.dispatchSubscribers(gvr, "ADDED", obj)
		},
		UpdateFunc: func(_, newObj any) {
			s.guard.MarkSynced(gvr)
			s.markDirty(gvr)
			s.dispatchSubscribers(gvr, "MODIFIED", newObj)
		},
		DeleteFunc: func(obj any) {
			s.markDirty(gvr)
			s.dispatchSubscribers(gvr, "DELETED", obj)
		},
	})

	entry.informer = inf
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		inf.Run(stopCh)
	}()
	return entry
}

func (s *InformerStore) fallbackToSingleNS(gvr schema.GroupVersionResource, targetNS string) {
	s.mu.Lock()
	if !s.started || s.scopeCtx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.nsScopedMode = true
	s.nsScopedWatchNS = targetNS
	if prev, ok := s.informers[gvr]; ok {
		prev.stop()
	}
	s.informers[gvr] = s.startInformerLocked(gvr, true, targetNS)
	s.mu.Unlock()
}

func (s *InformerStore) markDirty(gvr schema.GroupVersionResource) {
	s.mu.RLock()
	c := s.coalescer
	s.mu.RUnlock()
	if c != nil {
		c.MarkDirty(gvr)
	}
}

func (s *InformerStore) dispatchSubscribers(gvr schema.GroupVersionResource, eventType string, raw any) {
	u := extractUnstructured(raw)
	if u == nil {
		return
	}
	s.subMu.RLock()
	subs := append([]subscriberEntry(nil), s.subscribers[gvr]...)
	s.subMu.RUnlock()
	for _, sub := range subs {
		sub.fn(eventType, u.DeepCopy())
	}
}

func extractUnstructured(raw any) *unstructured.Unstructured {
	if u, ok := raw.(*unstructured.Unstructured); ok {
		return u
	}
	if tomb, ok := raw.(cache.DeletedFinalStateUnknown); ok {
		if u, ok := tomb.Obj.(*unstructured.Unstructured); ok {
			return u
		}
	}
	return nil
}

// SubscribeGVR registers a callback for live Add/Update/Delete events on gvr and returns an unsubscribe func.
func (s *InformerStore) SubscribeGVR(gvr schema.GroupVersionResource, fn EventSubscriber) func() {
	s.subMu.Lock()
	s.nextSubID++
	id := s.nextSubID
	s.subscribers[gvr] = append(s.subscribers[gvr], subscriberEntry{id: id, fn: fn})
	s.subMu.Unlock()

	return func() {
		s.subMu.Lock()
		defer s.subMu.Unlock()
		list := s.subscribers[gvr]
		out := list[:0]
		for _, sub := range list {
			if sub.id != id {
				out = append(out, sub)
			}
		}
		for i := len(out); i < len(list); i++ {
			list[i] = subscriberEntry{}
		}
		if len(out) == 0 {
			delete(s.subscribers, gvr)
		} else {
			s.subscribers[gvr] = out
		}
	}
}

// ListUnstructured returns objects from the local Informer Indexer with zero APIServer calls.
func (s *InformerStore) ListUnstructured(gvr schema.GroupVersionResource, namespace string) ([]*unstructured.Unstructured, AccessState, error) {
	s.mu.RLock()
	entry, ok := s.informers[gvr]
	s.mu.RUnlock()
	state := s.guard.State(gvr)
	if !ok || entry == nil || entry.informer == nil {
		return nil, state, nil
	}

	idx := entry.informer.GetIndexer()
	ns := k8s.NormalizeNamespace(namespace)
	var raw []any
	var err error
	if entry.namespaced && ns != metav1.NamespaceAll {
		raw, err = idx.ByIndex(cache.NamespaceIndex, ns)
	} else {
		raw = idx.List()
	}
	if err != nil {
		return nil, state, err
	}
	out := make([]*unstructured.Unstructured, 0, len(raw))
	for _, item := range raw {
		if u, ok := item.(*unstructured.Unstructured); ok {
			out = append(out, u.DeepCopy())
		}
	}
	return out, state, nil
}

// GetUnstructured looks up a single object in the local Indexer first, falling back to API Get if absent.
func (s *InformerStore) GetUnstructured(ctx context.Context, gvr schema.GroupVersionResource, namespace, name string) (*unstructured.Unstructured, error) {
	s.mu.RLock()
	entry := s.informers[gvr]
	s.mu.RUnlock()
	if entry != nil && entry.informer != nil {
		key := name
		if namespace != "" {
			key = namespace + "/" + name
		}
		if item, exists, err := entry.informer.GetIndexer().GetByKey(key); err == nil && exists {
			if u, ok := item.(*unstructured.Unstructured); ok {
				return u.DeepCopy(), nil
			}
		}
	}
	if s.client == nil || s.client.DynamicClient() == nil {
		return nil, fmt.Errorf("object %s/%s not in cache and dynamic client unavailable", namespace, name)
	}
	if namespace != "" {
		return s.client.DynamicClient().Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	}
	return s.client.DynamicClient().Resource(gvr).Get(ctx, name, metav1.GetOptions{})
}

// SnapshotFromCache synthesizes a *k8s.ClusterSnapshot strictly from local in-memory Informer
// caches and the latest MetricsPoller cache (zero APIServer round-trips).
func (s *InformerStore) SnapshotFromCache(namespace string) *k8s.ClusterSnapshot {
	snap := &k8s.ClusterSnapshot{
		FetchedAt:   time.Now(),
		Namespace:   namespace,
		NodeMetrics: make(map[string]k8s.NodeMetric),
		PodMetrics:  make(map[string]k8s.PodMetric),
		Warnings:    s.guard.Warnings(),
	}
	if s.client != nil {
		snap.ServerVersion = s.client.ServerVersion()
	}

	snap.Nodes = convertSlice[corev1.Node](s, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}, "")
	snap.Pods = convertSlice[corev1.Pod](s, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}, namespace)
	snap.Deployments = convertSlice[appsv1.Deployment](s, schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, namespace)
	snap.StatefulSets = convertSlice[appsv1.StatefulSet](s, schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, namespace)
	snap.DaemonSets = convertSlice[appsv1.DaemonSet](s, schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, namespace)
	snap.Services = convertSlice[corev1.Service](s, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "services"}, namespace)
	snap.Endpoints = convertSlice[corev1.Endpoints](s, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "endpoints"}, namespace)
	snap.Events = convertSlice[corev1.Event](s, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "events"}, namespace)
	sort.Slice(snap.Events, func(i, j int) bool {
		return k8s.EventTime(&snap.Events[i]).After(k8s.EventTime(&snap.Events[j]))
	})
	snap.ServiceAccounts = convertSlice[corev1.ServiceAccount](s, schema.GroupVersionResource{Group: "", Version: "v1", Resource: "serviceaccounts"}, namespace)
	snap.Roles = convertSlice[rbacv1.Role](s, schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}, namespace)
	snap.ClusterRoles = convertSlice[rbacv1.ClusterRole](s, schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}, "")
	snap.RoleBindings = convertSlice[rbacv1.RoleBinding](s, schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}, namespace)
	snap.ClusterRoleBindings = convertSlice[rbacv1.ClusterRoleBinding](s, schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}, "")

	s.mu.RLock()
	mp := s.metrics
	s.mu.RUnlock()
	if mp != nil {
		nm, pm, has := mp.Snapshot()
		snap.NodeMetrics = nm
		snap.PodMetrics = pm
		snap.HasMetrics = has
	}
	for _, n := range snap.Nodes {
		nm := snap.NodeMetrics[n.Name]
		nm.CPUCapMilli = n.Status.Capacity.Cpu().MilliValue()
		nm.MemCapBytes = n.Status.Capacity.Memory().Value()
		snap.NodeMetrics[n.Name] = nm
	}
	return snap
}

func convertSlice[T any](s *InformerStore, gvr schema.GroupVersionResource, namespace string) []T {
	items, _, err := s.ListUnstructured(gvr, namespace)
	if err != nil || len(items) == 0 {
		return nil
	}
	out := make([]T, 0, len(items))
	for _, u := range items {
		var typed T
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &typed); err == nil {
			out = append(out, typed)
		}
	}
	return out
}

func (s *InformerStore) Warnings() []string {
	return s.guard.Warnings()
}

func (s *InformerStore) AccessState(gvr schema.GroupVersionResource) AccessState {
	return s.guard.State(gvr)
}

func (s *InformerStore) IsNamespaceScopedFallback() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nsScopedMode
}

// Shutdown stops every active Informer, MetricsPoller, and WatchCoalescer, waiting for
// all background goroutines to exit cleanly (zero goroutine leaks).
func (s *InformerStore) Shutdown() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.started = false
	scopeCancel := s.scopeCancel
	s.scopeCancel = nil
	entries := make([]*informerEntry, 0, len(s.informers))
	for _, e := range s.informers {
		entries = append(entries, e)
	}
	s.informers = make(map[schema.GroupVersionResource]*informerEntry)
	coalescer := s.coalescer
	s.coalescer = nil
	metrics := s.metrics
	s.metrics = nil
	s.mu.Unlock()

	for _, e := range entries {
		e.stop()
	}
	if scopeCancel != nil {
		scopeCancel()
	}
	if metrics != nil {
		metrics.Stop()
	}
	s.wg.Wait()
	if coalescer != nil {
		coalescer.Close()
	}
}
