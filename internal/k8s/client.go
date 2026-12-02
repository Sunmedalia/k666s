package k8s

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	metricsv "k8s.io/metrics/pkg/client/clientset/versioned"
)

// Client wraps Kubernetes API clients and kubeconfig context state.
type Client struct {
	mu             sync.RWMutex
	kubeconfigPath string
	currentContext string
	contexts       []string
	readOnly       bool

	restConfig    *rest.Config
	clientset     kubernetes.Interface
	dynamicClient dynamic.Interface
	metricsClient metricsv.Interface
	serverVersion string

	metricsUnavailableUntil time.Time
}

// NewClient initializes a Kubernetes client from kubeconfig and optional context override.
func NewClient(kubeconfigPath, contextOverride string, readOnly bool) (*Client, error) {
	c := &Client{
		kubeconfigPath: kubeconfigPath,
		readOnly:       readOnly,
	}
	if err := c.loadContext(contextOverride); err != nil {
		return nil, err
	}
	return c, nil
}

// NewClientFromInterfaces constructs a Client backed by injected interfaces (primarily for testing).
func NewClientFromInterfaces(ctxName string, cs kubernetes.Interface, dyn dynamic.Interface, mc metricsv.Interface, rc *rest.Config, readOnly bool) *Client {
	var ctxs []string
	if ctxName != "" {
		ctxs = []string{ctxName}
	}
	return &Client{
		currentContext: ctxName,
		contexts:       ctxs,
		readOnly:       readOnly,
		restConfig:     rc,
		clientset:      cs,
		dynamicClient:  dyn,
		metricsClient:  mc,
	}
}

func (c *Client) loadingRules() *clientcmd.ClientConfigLoadingRules {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if c.kubeconfigPath != "" {
		rules.ExplicitPath = c.kubeconfigPath
	}
	return rules
}

func (c *Client) loadContext(contextOverride string) error {
	rules := c.loadingRules()
	overrides := &clientcmd.ConfigOverrides{}
	if contextOverride != "" {
		overrides.CurrentContext = contextOverride
	}

	clientCfg := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	rawCfg, err := clientCfg.RawConfig()
	if err != nil {
		return fmt.Errorf("failed to load kubeconfig: %w", err)
	}

	activeCtx := rawCfg.CurrentContext
	if contextOverride != "" {
		if _, ok := rawCfg.Contexts[contextOverride]; !ok {
			return fmt.Errorf("context not found: %q", contextOverride)
		}
		activeCtx = contextOverride
	}
	if activeCtx == "" {
		return fmt.Errorf("no current-context in kubeconfig; use --context to specify one")
	}

	restCfg, err := clientCfg.ClientConfig()
	if err != nil {
		return fmt.Errorf("failed to build rest config: %w", err)
	}
	// Keep restCfg.Timeout == 0 so long-lived streaming calls (Follow logs, Exec)
	// are not killed prematurely by http.Client.Timeout; non-streaming calls enforce
	// deadlines via context.WithTimeout.
	restCfg.Timeout = 0
	restCfg.QPS = 50
	restCfg.Burst = 100

	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("failed to init clientset: %w", err)
	}
	dyn, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("failed to init dynamic client: %w", err)
	}
	mc, _ := metricsv.NewForConfig(restCfg)

	var ctxNames []string
	for name := range rawCfg.Contexts {
		ctxNames = append(ctxNames, name)
	}
	sort.Strings(ctxNames)

	verStr := ""
	verCfg := rest.CopyConfig(restCfg)
	verCfg.Timeout = 4 * time.Second
	if verCS, verr := kubernetes.NewForConfig(verCfg); verr == nil {
		if ver, serr := verCS.Discovery().ServerVersion(); serr == nil && ver != nil {
			verStr = ver.GitVersion
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.currentContext = activeCtx
	c.contexts = ctxNames
	c.restConfig = restCfg
	c.clientset = cs
	c.dynamicClient = dyn
	c.metricsClient = mc
	c.serverVersion = verStr
	c.metricsUnavailableUntil = time.Time{}
	return nil
}

// SwitchContext hot-switches to another kubeconfig context.
func (c *Client) SwitchContext(contextName string) error {
	return c.loadContext(contextName)
}

// CurrentContext returns the active kubeconfig context name.
func (c *Client) CurrentContext() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.currentContext
}

// Contexts returns all available context names sorted alphabetically.
func (c *Client) Contexts() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, len(c.contexts))
	copy(out, c.contexts)
	return out
}

// ReadOnly returns whether mutating actions are blocked.
func (c *Client) ReadOnly() bool {
	return c.readOnly
}

// KubeconfigPath returns the explicit kubeconfig path configured on this client (empty if default).
func (c *Client) KubeconfigPath() string {
	return c.kubeconfigPath
}

// ServerVersion returns the cached Kubernetes server git version.
func (c *Client) ServerVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverVersion
}

// Clientset returns the typed Kubernetes clientset interface.
func (c *Client) Clientset() kubernetes.Interface {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientset
}

// RestConfig returns a shallow copy of the current rest.Config.
func (c *Client) RestConfig() *rest.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.restConfig == nil {
		return nil
	}
	return rest.CopyConfig(c.restConfig)
}

// MetricsClient returns the optional metrics clientset interface (may be nil).
func (c *Client) MetricsClient() metricsv.Interface {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.metricsClient
}

// ShouldSkipMetrics reports whether metrics-server was recently found unavailable.
func (c *Client) ShouldSkipMetrics() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.metricsUnavailableUntil.IsZero() && time.Now().Before(c.metricsUnavailableUntil)
}

// MarkMetricsUnavailable suppresses repeated failing metrics-server probes for a cooldown window.
func (c *Client) MarkMetricsUnavailable(cooldown time.Duration) {
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	c.mu.Lock()
	c.metricsUnavailableUntil = time.Now().Add(cooldown)
	c.mu.Unlock()
}

// MarkMetricsAvailable clears any metrics-server backoff window.
func (c *Client) MarkMetricsAvailable() {
	c.mu.Lock()
	c.metricsUnavailableUntil = time.Time{}
	c.mu.Unlock()
}

// DynamicClient returns the dynamic Kubernetes client.
func (c *Client) DynamicClient() dynamic.Interface {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dynamicClient
}

// DiscoveryClient returns the Kubernetes discovery client from the typed clientset.
func (c *Client) DiscoveryClient() discovery.DiscoveryInterface {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.clientset == nil {
		return nil
	}
	return c.clientset.Discovery()
}

// Close releases any idle client resources. Safe to call multiple times.
func (c *Client) Close() {
	// Reserved for future transport/cache lifecycle hooks; currently no-op for shared http.Transport.
}

// ListNamespaceNames lists all namespaces sorted alphabetically.
func (c *Client) ListNamespaceNames(ctx context.Context) ([]string, error) {
	list, err := c.Clientset().CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(list.Items))
	for _, ns := range list.Items {
		names = append(names, ns.Name)
	}
	sort.Strings(names)
	return names, nil
}
