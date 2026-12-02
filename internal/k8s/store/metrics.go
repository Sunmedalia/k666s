package store

import (
	"context"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

// MetricsPoller periodically fetches node/pod usage metrics on a low-frequency timer
// (default 15s) decoupled from the SharedInformer event loop, honoring cooldown backoff
// when metrics-server is not installed or returns 403.
type MetricsPoller struct {
	client   *k8s.Client
	interval time.Duration
	onUpdate func()

	mu              sync.RWMutex
	namespace       string
	nodeMetrics     map[string]k8s.NodeMetric
	podMetrics      map[string]k8s.PodMetric
	hasMetrics      bool
	nodeDeniedUntil time.Time
	podDeniedUntil  time.Time

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewMetricsPoller(client *k8s.Client, interval time.Duration, onUpdate func()) *MetricsPoller {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	return &MetricsPoller{
		client:      client,
		interval:    interval,
		onUpdate:    onUpdate,
		nodeMetrics: make(map[string]k8s.NodeMetric),
		podMetrics:  make(map[string]k8s.PodMetric),
	}
}

func (mp *MetricsPoller) Start(parent context.Context, namespace string) {
	mp.Stop()
	if mp.client == nil || mp.client.MetricsClient() == nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	mp.mu.Lock()
	mp.namespace = namespace
	mp.cancel = cancel
	mp.mu.Unlock()

	mp.wg.Add(1)
	go func() {
		defer mp.wg.Done()
		mp.pollOnce(ctx)
		ticker := time.NewTicker(mp.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				mp.pollOnce(ctx)
			}
		}
	}()
}

func (mp *MetricsPoller) SetNamespace(namespace string) {
	mp.mu.Lock()
	mp.namespace = namespace
	mp.mu.Unlock()
}

func (mp *MetricsPoller) Stop() {
	mp.mu.Lock()
	cancel := mp.cancel
	mp.cancel = nil
	mp.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	mp.wg.Wait()
}

func (mp *MetricsPoller) Snapshot() (map[string]k8s.NodeMetric, map[string]k8s.PodMetric, bool) {
	mp.mu.RLock()
	defer mp.mu.RUnlock()
	nm := make(map[string]k8s.NodeMetric, len(mp.nodeMetrics))
	for k, v := range mp.nodeMetrics {
		nm[k] = v
	}
	pm := make(map[string]k8s.PodMetric, len(mp.podMetrics))
	for k, v := range mp.podMetrics {
		pm[k] = v
	}
	return nm, pm, mp.hasMetrics
}

func (mp *MetricsPoller) pollOnce(ctx context.Context) {
	if mp.client == nil || mp.client.ShouldSkipMetrics() {
		return
	}
	mc := mp.client.MetricsClient()
	if mc == nil {
		return
	}
	mp.mu.RLock()
	ns := k8s.NormalizeNamespace(mp.namespace)
	skipNode := time.Now().Before(mp.nodeDeniedUntil)
	skipPod := time.Now().Before(mp.podDeniedUntil)
	mp.mu.RUnlock()

	updated := false
	if !skipNode {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		nml, err := mc.MetricsV1beta1().NodeMetricses().List(reqCtx, metav1.ListOptions{})
		cancel()
		if err != nil {
			if apierrors.IsForbidden(err) {
				mp.mu.Lock()
				mp.nodeDeniedUntil = time.Now().Add(60 * time.Second)
				mp.mu.Unlock()
			} else if ctx.Err() == nil {
				mp.client.MarkMetricsUnavailable(60 * time.Second)
				return
			}
		} else {
			mp.client.MarkMetricsAvailable()
			next := make(map[string]k8s.NodeMetric, len(nml.Items))
			for _, nm := range nml.Items {
				next[nm.Name] = k8s.NodeMetric{
					CPUMilli:  nm.Usage.Cpu().MilliValue(),
					MemBytes:  nm.Usage.Memory().Value(),
					Available: true,
				}
			}
			mp.mu.Lock()
			mp.nodeMetrics = next
			mp.hasMetrics = true
			mp.nodeDeniedUntil = time.Time{}
			mp.mu.Unlock()
			updated = true
		}
	}

	if !skipPod && !mp.client.ShouldSkipMetrics() {
		reqCtx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
		pml, err2 := mc.MetricsV1beta1().PodMetricses(ns).List(reqCtx2, metav1.ListOptions{})
		cancel2()
		if err2 != nil {
			if apierrors.IsForbidden(err2) {
				mp.mu.Lock()
				mp.podDeniedUntil = time.Now().Add(60 * time.Second)
				mp.mu.Unlock()
			} else if ctx.Err() == nil {
				mp.client.MarkMetricsUnavailable(60 * time.Second)
			}
		} else {
			mp.client.MarkMetricsAvailable()
			next := make(map[string]k8s.PodMetric, len(pml.Items))
			for _, pm := range pml.Items {
				var cpuM, memB int64
				for _, cont := range pm.Containers {
					cpuM += cont.Usage.Cpu().MilliValue()
					memB += cont.Usage.Memory().Value()
				}
				next[pm.Namespace+"/"+pm.Name] = k8s.PodMetric{
					CPUMilli:  cpuM,
					MemBytes:  memB,
					Available: true,
				}
			}
			mp.mu.Lock()
			mp.podMetrics = next
			mp.hasMetrics = true
			mp.podDeniedUntil = time.Time{}
			mp.mu.Unlock()
			updated = true
		}
	}

	if updated && mp.onUpdate != nil {
		mp.onUpdate()
	}
}
