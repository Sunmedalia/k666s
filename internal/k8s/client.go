package k8s

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	clientset     *kubernetes.Clientset
	dynamicClient dynamic.Interface
	metricsClient *metricsv.Clientset
	serverVersion string

	PortForwards *PortForwardManager
}

// NewClient initializes a Kubernetes client from kubeconfig and optional context override.
func NewClient(kubeconfigPath, contextOverride string, readOnly bool) (*Client, error) {
	c := &Client{
		kubeconfigPath: kubeconfigPath,
		readOnly:       readOnly,
	}
	c.PortForwards = NewPortForwardManager(c)
	if err := c.loadContext(contextOverride); err != nil {
		return nil, err
	}
	return c, nil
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
		return fmt.Errorf("读取 kubeconfig 失败: %w", err)
	}

	activeCtx := rawCfg.CurrentContext
	if contextOverride != "" {
		if _, ok := rawCfg.Contexts[contextOverride]; !ok {
			return fmt.Errorf("未找到指定的 context: %q", contextOverride)
		}
		activeCtx = contextOverride
	}
	if activeCtx == "" {
		return fmt.Errorf("kubeconfig 未设置 current-context，请使用 --context 指定")
	}

	restCfg, err := clientCfg.ClientConfig()
	if err != nil {
		return fmt.Errorf("构建 Kubernetes 客户端配置失败: %w", err)
	}
	restCfg.Timeout = 15 * time.Second
	restCfg.QPS = 50
	restCfg.Burst = 100

	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("初始化 clientset 失败: %w", err)
	}
	dyn, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("初始化 dynamic client 失败: %w", err)
	}
	mc, _ := metricsv.NewForConfig(restCfg)

	var ctxNames []string
	for name := range rawCfg.Contexts {
		ctxNames = append(ctxNames, name)
	}
	sort.Strings(ctxNames)

	verStr := ""
	if ver, verr := cs.Discovery().ServerVersion(); verr == nil && ver != nil {
		verStr = ver.GitVersion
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
	return nil
}

// SwitchContext hot-switches to another kubeconfig context and stops active port-forwards.
func (c *Client) SwitchContext(contextName string) error {
	if c.PortForwards != nil {
		c.PortForwards.StopAll()
	}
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

// ServerVersion returns the cached Kubernetes server git version.
func (c *Client) ServerVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverVersion
}

// Clientset returns the typed Kubernetes clientset.
func (c *Client) Clientset() *kubernetes.Clientset {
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
	cp := *c.restConfig
	return &cp
}

// MetricsClient returns the optional metrics clientset (may be nil).
func (c *Client) MetricsClient() *metricsv.Clientset {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.metricsClient
}

// DynamicClient returns the dynamic Kubernetes client.
func (c *Client) DynamicClient() dynamic.Interface {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dynamicClient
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
