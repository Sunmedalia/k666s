package k8s

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"k8s.io/client-go/tools/clientcmd"
)

// ClusterError records a non-fatal per-cluster failure during multi-cluster fan-out.
type ClusterError struct {
	Cluster string
	Err     error
}

// MultiClient manages a pool of Kubernetes clients across multiple kubeconfig contexts.
type MultiClient struct {
	mu             sync.RWMutex
	kubeconfigPath string
	readOnly       bool
	clients        map[string]*Client
	order          []string
	initErrors     []ClusterError
}

// NewMultiClient initializes clients for the specified kubeconfig contexts (or all contexts when allContexts is true).
// Unreachable clusters are recorded in InitErrors without failing healthy clusters.
func NewMultiClient(kubeconfigPath string, contexts []string, allContexts bool, readOnly bool) (*MultiClient, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfigPath != "" {
		rules.ExplicitPath = kubeconfigPath
	}
	rawCfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).RawConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load kubeconfig: %w", err)
	}

	var targetContexts []string
	if allContexts {
		for name := range rawCfg.Contexts {
			targetContexts = append(targetContexts, name)
		}
		sort.Strings(targetContexts)
	} else if len(contexts) > 0 {
		seen := make(map[string]bool, len(contexts))
		for _, c := range contexts {
			if c == "" || seen[c] {
				continue
			}
			if _, ok := rawCfg.Contexts[c]; !ok {
				return nil, fmt.Errorf("context not found in kubeconfig: %q", c)
			}
			seen[c] = true
			targetContexts = append(targetContexts, c)
		}
	} else {
		if rawCfg.CurrentContext == "" {
			return nil, fmt.Errorf("no current-context in kubeconfig; specify --context or --contexts")
		}
		targetContexts = []string{rawCfg.CurrentContext}
	}

	if len(targetContexts) == 0 {
		return nil, fmt.Errorf("no Kubernetes contexts available")
	}

	mc := &MultiClient{
		kubeconfigPath: kubeconfigPath,
		readOnly:       readOnly,
		clients:        make(map[string]*Client, len(targetContexts)),
		order:          targetContexts,
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 6)
	for _, ctxName := range targetContexts {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			cl, cerr := NewClient(kubeconfigPath, name, readOnly)
			mu.Lock()
			defer mu.Unlock()
			if cerr != nil {
				mc.initErrors = append(mc.initErrors, ClusterError{Cluster: name, Err: cerr})
				return
			}
			mc.clients[name] = cl
		}(ctxName)
	}
	wg.Wait()

	sort.Slice(mc.initErrors, func(i, j int) bool {
		return mc.initErrors[i].Cluster < mc.initErrors[j].Cluster
	})

	if len(mc.clients) == 0 && len(mc.initErrors) > 0 {
		return mc, fmt.Errorf("all clusters failed to initialize (first: %s: %v)", mc.initErrors[0].Cluster, mc.initErrors[0].Err)
	}
	return mc, nil
}

// NewMultiClientFromSingle wraps an already-connected Client (plus optional extra contexts).
func NewMultiClientFromSingle(primary *Client, extraContexts []string) *MultiClient {
	mc := &MultiClient{
		clients: make(map[string]*Client),
	}
	if primary == nil {
		return mc
	}
	mc.kubeconfigPath = primary.KubeconfigPath()
	mc.readOnly = primary.ReadOnly()
	primaryName := primary.CurrentContext()
	mc.clients[primaryName] = primary
	mc.order = append(mc.order, primaryName)

	seen := map[string]bool{primaryName: true}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, ctxName := range extraContexts {
		if ctxName == "" || seen[ctxName] {
			continue
		}
		seen[ctxName] = true
		mc.order = append(mc.order, ctxName)
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			cl, err := NewClient(primary.KubeconfigPath(), name, primary.ReadOnly())
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				mc.initErrors = append(mc.initErrors, ClusterError{Cluster: name, Err: err})
				return
			}
			mc.clients[name] = cl
		}(ctxName)
	}
	wg.Wait()
	sort.Slice(mc.initErrors, func(i, j int) bool {
		return mc.initErrors[i].Cluster < mc.initErrors[j].Cluster
	})
	return mc
}

// Clusters returns the ordered list of successfully initialized cluster context names.
func (m *MultiClient) Clusters() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.clients))
	for _, name := range m.order {
		if _, ok := m.clients[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

// Client returns the Client for a specific context name.
func (m *MultiClient) Client(cluster string) (*Client, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[cluster]
	return c, ok
}

// InitErrors returns any clusters that failed during initialization.
func (m *MultiClient) InitErrors() []ClusterError {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ClusterError, len(m.initErrors))
	copy(out, m.initErrors)
	return out
}

// ForEachCluster executes fn concurrently across all connected clusters with per-cluster timeout and error isolation.
func (m *MultiClient) ForEachCluster(ctx context.Context, concurrency int, perClusterTimeout time.Duration, fn func(ctx context.Context, cluster string, client *Client) error) []ClusterError {
	clusters := m.Clusters()
	if len(clusters) == 0 {
		return m.InitErrors()
	}
	if concurrency <= 0 {
		concurrency = 4
	}
	if perClusterTimeout <= 0 {
		perClusterTimeout = 15 * time.Second
	}

	errs := m.InitErrors()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	for _, name := range clusters {
		cl, ok := m.Client(name)
		if !ok {
			continue
		}
		wg.Add(1)
		go func(cluster string, client *Client) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				errs = append(errs, ClusterError{Cluster: cluster, Err: ctx.Err()})
				mu.Unlock()
				return
			}

			cctx, cancel := context.WithTimeout(ctx, perClusterTimeout)
			defer cancel()
			if err := fn(cctx, cluster, client); err != nil {
				mu.Lock()
				errs = append(errs, ClusterError{Cluster: cluster, Err: err})
				mu.Unlock()
			}
		}(name, cl)
	}
	wg.Wait()

	sort.Slice(errs, func(i, j int) bool {
		return errs[i].Cluster < errs[j].Cluster
	})
	return errs
}
