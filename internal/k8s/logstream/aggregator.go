package logstream

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k666s/internal/k8s"
	"k666s/internal/k8s/store"
)

const DefaultMaxStreams = 32

var podsGVR = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}

// TargetMode describes how the Aggregator discovers Pods to stream logs from.
type TargetMode int

const (
	TargetPod TargetMode = iota
	TargetWorkload // Deployment / StatefulSet / DaemonSet / Job / CronJob / Service
	TargetSelector // Arbitrary label selector, e.g. "app=api,env=prod"
	TargetPodRegex // Regex matching pod names across namespace/all
)

// Query configures a dynamic multi-Pod log aggregation session.
type Query struct {
	Mode             TargetMode
	Kind             k8s.ResourceKind
	Namespace        string
	Name             string
	LabelSelector    string
	PodRegex         *regexp.Regexp
	ContainerRegex   *regexp.Regexp
	ContainerName    string // exact container name if non-empty and != "all"
	IncludeInit      bool
	IncludeEphemeral bool
	Follow           bool
	Previous         bool
	TailLines        int64
	Since            time.Duration // 0=all, 5m, 15m, 1h
	Timestamps       bool
	MaxStreams        int // default 32 to protect FD & APIServer
}

// Aggregator watches matching pods and dynamically attaches/detaches container log streams.
type Aggregator interface {
	Start(ctx context.Context, q Query) (<-chan LogEntry, error)
	ActiveTargets() []string
	CappedCount() int
}

type streamHandle struct {
	key    string
	cancel context.CancelFunc
}

// PodLogAggregator implements Stern-grade dynamic multi-Pod log streaming with
// automatic attach on Pod creation/ContainerCreating->Running, clean detach on deletion,
// and hard MaxStreams concurrency protection.
type PodLogAggregator struct {
	client *k8s.Client
	store  store.ClusterStore

	mu          sync.Mutex
	active      map[string]*streamHandle
	cappedKeys  map[string]struct{}
	cappedCount int
	capWarned   bool
	retryDelay  time.Duration
}

// NewAggregator creates a PodLogAggregator backed by client and optional ClusterStore.
func NewAggregator(client *k8s.Client, st store.ClusterStore) *PodLogAggregator {
	return &PodLogAggregator{
		client:     client,
		store:      st,
		active:     make(map[string]*streamHandle),
		cappedKeys: make(map[string]struct{}),
		retryDelay: 800 * time.Millisecond,
	}
}

// ActiveTargets returns sorted "pod/container" identifiers currently attached.
func (a *PodLogAggregator) ActiveTargets() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.active))
	for k := range a.active {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CappedCount returns how many matching container streams were skipped due to MaxStreams.
func (a *PodLogAggregator) CappedCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cappedCount
}

// Start resolves target Pods, begins streaming, and dynamically watches for Pod additions/removals
// when Follow is enabled. The returned channel closes cleanly once ctx is canceled and all streams exit.
func (a *PodLogAggregator) Start(ctx context.Context, q Query) (<-chan LogEntry, error) {
	if a.client == nil || a.client.Clientset() == nil {
		return nil, fmt.Errorf("kubernetes client unavailable")
	}
	if q.MaxStreams <= 0 {
		q.MaxStreams = DefaultMaxStreams
	}

	// Reset per-session tracking cleanly in case an Aggregator instance is reused.
	a.cancelAllStreams()
	a.mu.Lock()
	a.active = make(map[string]*streamHandle)
	a.cappedKeys = make(map[string]struct{})
	a.cappedCount = 0
	a.capWarned = false
	a.mu.Unlock()

	resolvedSel, ownerJobPrefix, err := a.resolveQueryMatcher(ctx, &q)
	if err != nil {
		return nil, err
	}

	var parsedSel labels.Selector
	if resolvedSel != "" {
		parsedSel, err = labels.Parse(resolvedSel)
		if err != nil {
			return nil, fmt.Errorf("invalid label selector %q: %w", resolvedSel, err)
		}
	}

	out := make(chan LogEntry, 512)
	ns := k8s.NormalizeNamespace(q.Namespace)

	matchesPod := func(p *corev1.Pod) bool {
		if p == nil {
			return false
		}
		if ns != metav1.NamespaceAll && p.Namespace != ns {
			return false
		}
		switch q.Mode {
		case TargetPod:
			return p.Name == q.Name
		case TargetPodRegex:
			return q.PodRegex == nil || q.PodRegex.MatchString(p.Name)
		case TargetSelector:
			if parsedSel != nil && !parsedSel.Matches(labels.Set(p.Labels)) {
				return false
			}
			if q.PodRegex != nil && !q.PodRegex.MatchString(p.Name) {
				return false
			}
			return true
		default: // TargetWorkload
			if ownerJobPrefix != "" {
				return strings.HasPrefix(p.Name, ownerJobPrefix) || strings.HasPrefix(p.Labels["job-name"], ownerJobPrefix)
			}
			if parsedSel != nil && !parsedSel.Matches(labels.Set(p.Labels)) {
				return false
			}
			return true
		}
	}

	go a.run(ctx, q, ns, resolvedSel, matchesPod, out)
	return out, nil
}

func (a *PodLogAggregator) resolveQueryMatcher(ctx context.Context, q *Query) (labelSelector string, cronJobPrefix string, err error) {
	if q.Mode == TargetPod {
		return "", "", nil
	}
	if q.Mode == TargetSelector {
		return strings.TrimSpace(q.LabelSelector), "", nil
	}
	if q.Mode == TargetPodRegex {
		return "", "", nil
	}

	// TargetWorkload: enforce a bounded timeout because restCfg.Timeout == 0 for streaming.
	resolveCtx, resolveCancel := context.WithTimeout(ctx, 10*time.Second)
	defer resolveCancel()
	cs := a.client.Clientset()
	var sel *metav1.LabelSelector
	switch q.Kind {
	case k8s.KindDeployments:
		d, gerr := cs.AppsV1().Deployments(q.Namespace).Get(resolveCtx, q.Name, metav1.GetOptions{})
		if gerr != nil {
			return "", "", gerr
		}
		sel = d.Spec.Selector
	case k8s.KindStatefulSets:
		s, gerr := cs.AppsV1().StatefulSets(q.Namespace).Get(resolveCtx, q.Name, metav1.GetOptions{})
		if gerr != nil {
			return "", "", gerr
		}
		sel = s.Spec.Selector
	case k8s.KindDaemonSets:
		ds, gerr := cs.AppsV1().DaemonSets(q.Namespace).Get(resolveCtx, q.Name, metav1.GetOptions{})
		if gerr != nil {
			return "", "", gerr
		}
		sel = ds.Spec.Selector
	case k8s.KindJobs:
		j, gerr := cs.BatchV1().Jobs(q.Namespace).Get(resolveCtx, q.Name, metav1.GetOptions{})
		if gerr != nil {
			return "", "", gerr
		}
		sel = j.Spec.Selector
		if sel == nil {
			return "job-name=" + q.Name, "", nil
		}
	case k8s.KindCronJobs:
		if _, gerr := cs.BatchV1().CronJobs(q.Namespace).Get(resolveCtx, q.Name, metav1.GetOptions{}); gerr != nil {
			return "", "", gerr
		}
		return "", q.Name + "-", nil
	case k8s.KindServices:
		svc, gerr := cs.CoreV1().Services(q.Namespace).Get(resolveCtx, q.Name, metav1.GetOptions{})
		if gerr != nil {
			return "", "", gerr
		}
		if len(svc.Spec.Selector) == 0 {
			return "", "", fmt.Errorf("service %s/%s has no pod selector", q.Namespace, q.Name)
		}
		return labels.SelectorFromSet(svc.Spec.Selector).String(), "", nil
	default:
		return "", "", fmt.Errorf("logs not supported for resource kind %s", q.Kind)
	}

	if sel == nil {
		return "", "", fmt.Errorf("workload %s/%s has empty selector", q.Namespace, q.Name)
	}
	parsed, perr := metav1.LabelSelectorAsSelector(sel)
	if perr != nil {
		return "", "", perr
	}
	return parsed.String(), "", nil
}

func (a *PodLogAggregator) run(
	ctx context.Context,
	q Query,
	ns string,
	labelSel string,
	matchesPod func(*corev1.Pod) bool,
	out chan<- LogEntry,
) {
	defer close(out)
	var wg sync.WaitGroup
	defer wg.Wait()

	attachPod := func(p *corev1.Pod, announce bool) {
		if !matchesPod(p) {
			return
		}
		containers := selectContainers(p, q)
		for _, cName := range containers {
			a.attachStream(ctx, &wg, q, p, cName, announce, out)
		}
	}

	detachPod := func(p *corev1.Pod) {
		if p == nil {
			return
		}
		prefix := p.Namespace + "/" + p.Name + "/"
		a.mu.Lock()
		var removed []streamHandle
		for k, h := range a.active {
			if strings.HasPrefix(k, prefix) {
				removed = append(removed, *h)
				delete(a.active, k)
			}
		}
		a.mu.Unlock()
		for _, h := range removed {
			h.cancel()
			parts := strings.SplitN(h.key, "/", 3)
			cont := ""
			if len(parts) == 3 {
				cont = parts[2]
			}
			emitEntry(ctx, out, LogEntry{
				Namespace:     p.Namespace,
				PodName:       p.Name,
				ContainerName: cont,
				Source:        p.Name + "/" + cont,
				TimestampStr:  time.Now().Format("15:04:05.000"),
				RawText:       fmt.Sprintf("- [%s/%s/%s] pod removed", p.Namespace, p.Name, cont),
				IsSystem:      true,
				SystemEvent:   "-",
			})
		}
	}

	// 1. Initial Pod discovery (prioritize newest / unhealthy pods so MaxStreams attaches the most useful ones).
	initialPods, rv, err := a.listInitialPods(ctx, q, ns, labelSel, matchesPod)
	if err != nil {
		emitEntry(ctx, out, LogEntry{
			TimestampStr: time.Now().Format("15:04:05.000"),
			RawText:      fmt.Sprintf("[failed to list target pods: %v]", err),
			IsSystem:     true,
			SystemEvent:  "err",
		})
		return
	}
	prioritizePods(initialPods)
	if len(initialPods) == 0 {
		emitEntry(ctx, out, LogEntry{
			TimestampStr: time.Now().Format("15:04:05.000"),
			RawText:      "No matching pods yet; watching for new pods...",
			IsSystem:     true,
			SystemEvent:  "+",
		})
	}
	announceInitial := q.Mode != TargetPod || len(initialPods) > 1
	for i := range initialPods {
		attachPod(&initialPods[i], announceInitial)
	}

	if !q.Follow || q.Previous {
		// One-shot mode: wait for all attached streams to complete.
		return
	}

	// 2. Dynamic Watch for new/updated/deleted Pods (rolling deploys, CrashLoop restarts).
	// Route Informer callbacks through a buffered channel consumed solely by run() so
	// SubscribeGVR never blocks the SharedInformer goroutine and never races with wg.Wait()/close(out).
	if a.store != nil {
		type podSubEvent struct {
			eventType string
			pod       *corev1.Pod
		}
		evCh := make(chan podSubEvent, 256)
		unsub := a.store.SubscribeGVR(podsGVR, func(eventType string, u *unstructured.Unstructured) {
			if ctx.Err() != nil || u == nil {
				return
			}
			var pod corev1.Pod
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &pod); err != nil {
				return
			}
			select {
			case evCh <- podSubEvent{eventType: eventType, pod: &pod}:
			default:
				// Non-blocking drop under extreme burst to never stall SharedInformer cache updates.
			}
		})
		defer unsub()
		for {
			select {
			case <-ctx.Done():
				a.cancelAllStreams()
				return
			case ev := <-evCh:
				switch ev.eventType {
				case "ADDED", "MODIFIED":
					if ev.pod.DeletionTimestamp != nil {
						detachPod(ev.pod)
					} else {
						attachPod(ev.pod, true)
					}
				case "DELETED":
					detachPod(ev.pod)
				}
			}
		}
	}

	// Direct Pod Watch fallback when ClusterStore is not active.
	a.watchPodsDirect(ctx, ns, labelSel, rv, func(evType watch.EventType, pod *corev1.Pod) {
		switch evType {
		case watch.Added, watch.Modified:
			if pod.DeletionTimestamp != nil {
				detachPod(pod)
			} else {
				attachPod(pod, true)
			}
		case watch.Deleted:
			detachPod(pod)
		}
	})
	a.cancelAllStreams()
}

func (a *PodLogAggregator) listInitialPods(ctx context.Context, q Query, ns, labelSel string, matchesPod func(*corev1.Pod) bool) ([]corev1.Pod, string, error) {
	if q.Mode == TargetPod {
		p, err := a.client.Clientset().CoreV1().Pods(q.Namespace).Get(ctx, q.Name, metav1.GetOptions{})
		if err != nil {
			return nil, "", err
		}
		return []corev1.Pod{*p}, p.ResourceVersion, nil
	}
	if a.store != nil {
		raws, _, err := a.store.ListUnstructured(podsGVR, ns)
		if err == nil && len(raws) > 0 {
			var pods []corev1.Pod
			for _, u := range raws {
				var p corev1.Pod
				if cerr := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p); cerr == nil && matchesPod(&p) {
					pods = append(pods, p)
				}
			}
			return pods, "", nil
		}
	}
	listOpts := metav1.ListOptions{LabelSelector: labelSel}
	list, err := a.client.Clientset().CoreV1().Pods(ns).List(ctx, listOpts)
	if err != nil {
		return nil, "", err
	}
	var matched []corev1.Pod
	for _, p := range list.Items {
		if matchesPod(&p) {
			matched = append(matched, p)
		}
	}
	return matched, list.ResourceVersion, nil
}

func (a *PodLogAggregator) watchPodsDirect(ctx context.Context, ns, labelSel, rv string, onEvent func(watch.EventType, *corev1.Pod)) {
	cs := a.client.Clientset()
	backoff := 500 * time.Millisecond
	for ctx.Err() == nil {
		w, err := cs.CoreV1().Pods(ns).Watch(ctx, metav1.ListOptions{
			LabelSelector:   labelSel,
			ResourceVersion: rv,
		})
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
				}
				continue
			}
		}
		needResetRV := false
		receivedEvents := 0
		func() {
			defer w.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case ev, ok := <-w.ResultChan():
					if !ok {
						return
					}
					if ev.Type == watch.Error {
						// Clear stale ResourceVersion (e.g. 410 Gone) so next Watch starts fresh.
						needResetRV = true
						return
					}
					if pod, ok := ev.Object.(*corev1.Pod); ok && pod != nil {
						receivedEvents++
						rv = pod.ResourceVersion
						onEvent(ev.Type, pod)
					}
				}
			}
		}()
		if ctx.Err() != nil {
			return
		}
		if needResetRV {
			rv = ""
		}
		if receivedEvents > 0 && !needResetRV {
			backoff = 500 * time.Millisecond
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 5*time.Second {
				backoff *= 2
			}
		}
	}
}

func (a *PodLogAggregator) attachStream(
	parent context.Context,
	wg *sync.WaitGroup,
	q Query,
	pod *corev1.Pod,
	container string,
	announce bool,
	out chan<- LogEntry,
) {
	key := pod.Namespace + "/" + pod.Name + "/" + container
	a.mu.Lock()
	if _, exists := a.active[key]; exists {
		a.mu.Unlock()
		return
	}
	if len(a.active) >= q.MaxStreams {
		if _, alreadyCapped := a.cappedKeys[key]; !alreadyCapped {
			a.cappedKeys[key] = struct{}{}
			a.cappedCount++
		}
		shouldWarn := !a.capWarned
		a.capWarned = true
		a.mu.Unlock()
		if shouldWarn {
			emitEntry(parent, out, LogEntry{
				TimestampStr: time.Now().Format("15:04:05.000"),
				RawText:      fmt.Sprintf("[stream limit reached: max %d concurrent container streams; narrow with container/regex filter]", q.MaxStreams),
				IsSystem:     true,
				SystemEvent:  "cap",
			})
		}
		return
	}
	sCtx, sCancel := context.WithCancel(parent)
	a.active[key] = &streamHandle{key: key, cancel: sCancel}
	a.mu.Unlock()

	if announce {
		emitEntry(sCtx, out, LogEntry{
			Namespace:     pod.Namespace,
			PodName:       pod.Name,
			ContainerName: container,
			Source:        pod.Name + "/" + container,
			TimestampStr:  time.Now().Format("15:04:05.000"),
			RawText:       fmt.Sprintf("+ [%s/%s/%s] attached", pod.Namespace, pod.Name, container),
			IsSystem:      true,
			SystemEvent:   "+",
		})
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			sCancel()
			a.mu.Lock()
			delete(a.active, key)
			a.mu.Unlock()
		}()
		a.streamContainerLoop(sCtx, q, pod.Namespace, pod.Name, container, out)
	}()
}

func (a *PodLogAggregator) streamContainerLoop(ctx context.Context, q Query, ns, podName, container string, out chan<- LogEntry) {
	cs := a.client.Clientset()
	maxAttempts := 1
	if q.Follow && !q.Previous {
		maxAttempts = 8 // retry gracefully while container transitions ContainerCreating -> Running
	}

	reconnected := false
	for attempt := 0; attempt < maxAttempts && ctx.Err() == nil; attempt++ {
		podLogOpts := &corev1.PodLogOptions{
			Container:  container,
			Follow:     q.Follow && !q.Previous,
			Previous:   q.Previous,
			Timestamps: q.Timestamps,
		}
		if reconnected {
			sinceSec := int64(1)
			podLogOpts.SinceSeconds = &sinceSec
		} else {
			if q.TailLines > 0 {
				tl := q.TailLines
				podLogOpts.TailLines = &tl
			}
			if q.Since > 0 {
				secs := int64(q.Since.Seconds())
				if secs < 1 {
					secs = 1
				}
				podLogOpts.SinceSeconds = &secs
			}
		}

		req := cs.CoreV1().Pods(ns).GetLogs(podName, podLogOpts)
		stream, err := req.Stream(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Retry transient ContainerCreating / PodInitializing errors when following.
			msg := strings.ToLower(err.Error())
			if attempt+1 < maxAttempts && (reconnected || strings.Contains(msg, "waiting to start") || strings.Contains(msg, "containercreating") || strings.Contains(msg, "podinitializing")) {
				timer := time.NewTimer(a.retryDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					continue
				}
			}
			emitEntry(ctx, out, LogEntry{
				Namespace:     ns,
				PodName:       podName,
				ContainerName: container,
				Source:        podName + "/" + container,
				TimestampStr:  time.Now().Format("15:04:05.000"),
				RawText:       fmt.Sprintf("[log stream failed: %v]", err),
				IsSystem:      true,
				SystemEvent:   "err",
			})
			return
		}

		var streamErr error
		linesRead := 0
		func() {
			defer stream.Close()
			reader := bufio.NewReaderSize(stream, 64*1024)
			for {
				line, rerr := k8s.ReadBoundedLine(reader, 64*1024)
				if len(line) > 0 {
					linesRead++
					ts, body := k8s.SplitLogTimestamp(line, q.Timestamps)
					src := podName + "/" + container
					if q.Mode == TargetPod && q.ContainerName != "" && q.ContainerName != "all" {
						src = ""
					}
					if !emitEntry(ctx, out, LogEntry{
						Namespace:     ns,
						PodName:       podName,
						ContainerName: container,
						Source:        src,
						Timestamp:     time.Now(),
						TimestampStr:  ts,
						RawText:       body,
					}) {
						return
					}
				}
				if rerr != nil {
					streamErr = rerr
					if rerr != io.EOF && ctx.Err() == nil {
						emitEntry(ctx, out, LogEntry{
							Namespace:     ns,
							PodName:       podName,
							ContainerName: container,
							Source:        podName + "/" + container,
							TimestampStr:  time.Now().Format("15:04:05.000"),
							RawText:       fmt.Sprintf("[log stream interrupted: %v]", rerr),
							IsSystem:      true,
							SystemEvent:   "err",
						})
					}
					return
				}
			}
		}()
		if !q.Follow || q.Previous || ctx.Err() != nil {
			return
		}
		// In Follow mode, reconnect gracefully on transient interruption/EOF (e.g. idle timeout or restart).
		reconnected = true
		if linesRead > 0 && streamErr == io.EOF {
			attempt = 0
		}
		delay := a.retryDelay
		if delay <= 0 {
			delay = 800 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (a *PodLogAggregator) cancelAllStreams() {
	a.mu.Lock()
	handles := make([]*streamHandle, 0, len(a.active))
	for _, h := range a.active {
		handles = append(handles, h)
	}
	a.mu.Unlock()
	for _, h := range handles {
		h.cancel()
	}
}

func selectContainers(pod *corev1.Pod, q Query) []string {
	var names []string
	for _, c := range pod.Spec.Containers {
		names = append(names, c.Name)
	}
	if q.IncludeInit || len(names) == 0 {
		for _, c := range pod.Spec.InitContainers {
			names = append(names, c.Name)
		}
	}
	if q.IncludeEphemeral {
		for _, c := range pod.Spec.EphemeralContainers {
			names = append(names, c.Name)
		}
	}
	var out []string
	for _, name := range names {
		if q.ContainerName != "" && q.ContainerName != "all" && name != q.ContainerName {
			continue
		}
		if q.ContainerRegex != nil && !q.ContainerRegex.MatchString(name) {
			continue
		}
		out = append(out, name)
	}
	return out
}

func prioritizePods(pods []corev1.Pod) {
	sort.SliceStable(pods, func(i, j int) bool {
		_, _, _, _, hi := k8s.PodStatusSummary(&pods[i])
		_, _, _, _, hj := k8s.PodStatusSummary(&pods[j])
		badI := hi == k8s.HealthError || hi == k8s.HealthWarn
		badJ := hj == k8s.HealthError || hj == k8s.HealthWarn
		if badI != badJ {
			return badI
		}
		return pods[i].CreationTimestamp.After(pods[j].CreationTimestamp.Time)
	})
}

func emitEntry(ctx context.Context, out chan<- LogEntry, e LogEntry) bool {
	select {
	case out <- e:
		return true
	case <-ctx.Done():
		return false
	}
}
