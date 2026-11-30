package k8s

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

// PortForwardSession describes a live background port-forward tunnel.
type PortForwardSession struct {
	ID         int
	Namespace  string
	TargetKind ResourceKind
	TargetName string
	PodName    string
	LocalPort  int
	RemotePort int
	Status     string
	Error      string
	StartedAt  time.Time

	stopCh chan struct{}
}

// PortForwardManager maintains active background port-forwards.
type PortForwardManager struct {
	mu       sync.RWMutex
	client   *Client
	nextID   int
	sessions map[int]*PortForwardSession
}

// NewPortForwardManager creates a manager bound to a Client.
func NewPortForwardManager(c *Client) *PortForwardManager {
	return &PortForwardManager{
		client:   c,
		nextID:   1,
		sessions: make(map[int]*PortForwardSession),
	}
}

// Start creates and launches a native SPDY port-forward tunnel to a Pod or Service.
func (m *PortForwardManager) Start(ctx context.Context, kind ResourceKind, namespace, name string, localPort, remotePort int) (*PortForwardSession, error) {
	if m.client.ReadOnly() {
		return nil, ErrReadOnly
	}
	if localPort <= 0 || localPort > 65535 || remotePort <= 0 || remotePort > 65535 {
		return nil, fmt.Errorf("端口号必须在 1-65535 之间")
	}

	podName := name
	if kind == KindServices {
		resolvedPod, resolvedPort, err := m.resolveServiceTarget(ctx, namespace, name, remotePort)
		if err != nil {
			return nil, err
		}
		podName = resolvedPod
		if resolvedPort > 0 {
			remotePort = resolvedPort
		}
	}

	restCfg := m.client.RestConfig()
	transport, upgrader, err := spdy.RoundTripperFor(restCfg)
	if err != nil {
		return nil, fmt.Errorf("初始化 SPDY 通道失败: %w", err)
	}

	reqURL := m.client.Clientset().CoreV1().RESTClient().Post().
		Resource("pods").
		Namespace(namespace).
		Name(podName).
		SubResource("portforward").
		URL()

	dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, reqURL)
	stopCh := make(chan struct{})
	readyCh := make(chan struct{})
	errOut := &bytes.Buffer{}
	out := &bytes.Buffer{}

	ports := []string{fmt.Sprintf("%d:%d", localPort, remotePort)}
	fw, err := portforward.New(dialer, ports, stopCh, readyCh, out, errOut)
	if err != nil {
		return nil, fmt.Errorf("创建端口转发失败: %w", err)
	}

	m.mu.Lock()
	id := m.nextID
	m.nextID++
	sess := &PortForwardSession{
		ID:         id,
		Namespace:  namespace,
		TargetKind: kind,
		TargetName: name,
		PodName:    podName,
		LocalPort:  localPort,
		RemotePort: remotePort,
		Status:     "Starting",
		StartedAt:  time.Now(),
		stopCh:     stopCh,
	}
	m.sessions[id] = sess
	m.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- fw.ForwardPorts()
	}()

	select {
	case <-readyCh:
		m.mu.Lock()
		if s, ok := m.sessions[id]; ok {
			s.Status = "Running"
		}
		m.mu.Unlock()
		go func() {
			if ferr := <-errCh; ferr != nil {
				m.mu.Lock()
				if s, ok := m.sessions[id]; ok && s.Status == "Running" {
					s.Status = "Error"
					s.Error = ferr.Error()
				}
				m.mu.Unlock()
			}
		}()
		cp := *sess
		cp.Status = "Running"
		return &cp, nil

	case ferr := <-errCh:
		m.mu.Lock()
		delete(m.sessions, id)
		m.mu.Unlock()
		msg := errOut.String()
		if msg != "" {
			return nil, fmt.Errorf("端口转发启动失败: %s (%w)", msg, ferr)
		}
		return nil, fmt.Errorf("端口转发启动失败: %w", ferr)

	case <-time.After(8 * time.Second):
		close(stopCh)
		m.mu.Lock()
		delete(m.sessions, id)
		m.mu.Unlock()
		return nil, fmt.Errorf("端口转发启动超时")
	}
}

func (m *PortForwardManager) resolveServiceTarget(ctx context.Context, namespace, svcName string, requestedPort int) (string, int, error) {
	cs := m.client.Clientset()
	svc, err := cs.CoreV1().Services(namespace).Get(ctx, svcName, metav1.GetOptions{})
	if err != nil {
		return "", 0, err
	}
	if len(svc.Spec.Selector) == 0 {
		return "", 0, fmt.Errorf("Service %s 没有 Selector，无法自动定位后端 Pod", svcName)
	}
	targetPort := requestedPort
	for _, p := range svc.Spec.Ports {
		if int(p.Port) == requestedPort && p.TargetPort.IntValue() > 0 {
			targetPort = p.TargetPort.IntValue()
			break
		}
	}
	sel := labels.SelectorFromSet(svc.Spec.Selector).String()
	pods, err := cs.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: sel})
	if err != nil {
		return "", 0, err
	}
	for _, p := range pods.Items {
		ready, total, _, _, _ := PodStatusSummary(&p)
		if total > 0 && ready == total {
			return p.Name, targetPort, nil
		}
	}
	if len(pods.Items) > 0 {
		return pods.Items[0].Name, targetPort, nil
	}
	return "", 0, fmt.Errorf("Service %s 未找到匹配的后端 Pod", svcName)
}

// Stop terminates a running port-forward session by ID.
func (m *PortForwardManager) Stop(id int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		select {
		case <-s.stopCh:
		default:
			close(s.stopCh)
		}
		delete(m.sessions, id)
	}
}

// StopAll terminates all active port-forward sessions.
func (m *PortForwardManager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		select {
		case <-s.stopCh:
		default:
			close(s.stopCh)
		}
		delete(m.sessions, id)
	}
}

// List returns snapshots of all active port-forward sessions sorted by ID.
func (m *PortForwardManager) List() []PortForwardSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PortForwardSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ActiveCount returns the number of active port-forward sessions.
func (m *PortForwardManager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}
