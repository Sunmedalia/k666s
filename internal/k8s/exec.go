package k8s

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"

	"golang.org/x/term"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
)

// PodExecCommand implements tea.ExecCommand using native client-go SPDY remotecommand.
type PodExecCommand struct {
	client    *Client
	namespace string
	podName   string
	container string
	stdin     io.Reader
	stdout    io.Writer
	stderr    io.Writer
}

// NewPodExecCommand creates an interactive container shell command suitable for tea.Exec.
func (c *Client) NewPodExecCommand(namespace, podName, container string) *PodExecCommand {
	return &PodExecCommand{
		client:    c,
		namespace: namespace,
		podName:   podName,
		container: container,
	}
}

func (e *PodExecCommand) SetStdin(r io.Reader)  { e.stdin = r }
func (e *PodExecCommand) SetStdout(w io.Writer) { e.stdout = w }
func (e *PodExecCommand) SetStderr(w io.Writer) { e.stderr = w }

// Run attaches an interactive TTY shell (/bin/bash with automatic fallback to /bin/sh).
func (e *PodExecCommand) Run() error {
	if e.client.ReadOnly() {
		return ErrReadOnly
	}
	stdin := e.stdin
	stdout := e.stdout
	stderr := e.stderr
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	fmt.Fprintf(stdout, "\r\nConnecting to container %s/%s (%s) ... type 'exit' to return to k666s\r\n", e.namespace, e.podName, e.container)

	fd := int(os.Stdin.Fd())
	isTTY := term.IsTerminal(fd)
	if isTTY {
		oldState, err := term.MakeRaw(fd)
		if err == nil {
			defer term.Restore(fd, oldState)
		}
	}

	// Shell fallback command: prefer bash if available, otherwise sh.
	cmd := []string{"/bin/sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi"}

	req := e.client.Clientset().CoreV1().RESTClient().Post().
		Resource("pods").
		Name(e.podName).
		Namespace(e.namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: e.container,
			Command:   cmd,
			Stdin:     true,
			Stdout:    true,
			Stderr:    true,
			TTY:       isTTY,
		}, scheme.ParameterCodec)

	exec, err := newPodExecutor(e.client.RestConfig(), req.URL())
	if err != nil {
		return fmt.Errorf("failed to create pod executor: %w", err)
	}

	sizeQueue := newTermSizeQueue(fd, isTTY)
	defer sizeQueue.Stop()

	return exec.StreamWithContext(context.Background(), remotecommand.StreamOptions{
		Stdin:             stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		Tty:               isTTY,
		TerminalSizeQueue: sizeQueue,
	})
}

// newPodExecutor creates a WebSocket-first executor that automatically falls back to SPDY
// on older Kubernetes API servers or proxies that reject WebSocket upgrades.
func newPodExecutor(restCfg *rest.Config, reqURL *url.URL) (remotecommand.Executor, error) {
	if restCfg == nil {
		return nil, fmt.Errorf("kubernetes rest config is not initialized")
	}
	spdyExec, err := remotecommand.NewSPDYExecutor(restCfg, "POST", reqURL)
	if err != nil {
		return nil, err
	}
	wsExec, wsErr := remotecommand.NewWebSocketExecutor(restCfg, "GET", reqURL.String())
	if wsErr != nil {
		return spdyExec, nil
	}
	return remotecommand.NewFallbackExecutor(wsExec, spdyExec, func(err error) bool {
		return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
	})
}

type termSizeQueue struct {
	ch   chan remotecommand.TerminalSize
	done chan struct{}
}

func newTermSizeQueue(fd int, isTTY bool) *termSizeQueue {
	q := &termSizeQueue{
		ch:   make(chan remotecommand.TerminalSize, 4),
		done: make(chan struct{}),
	}
	if !isTTY {
		return q
	}
	pushSize := func() {
		w, h, err := term.GetSize(fd)
		if err == nil && w > 0 && h > 0 {
			select {
			case q.ch <- remotecommand.TerminalSize{Width: uint16(w), Height: uint16(h)}:
			default:
			}
		}
	}
	pushSize()
	watchTermResize(pushSize, q.done)
	return q
}

func (q *termSizeQueue) Next() *remotecommand.TerminalSize {
	select {
	case sz := <-q.ch:
		return &sz
	case <-q.done:
		return nil
	}
}

func (q *termSizeQueue) Stop() {
	select {
	case <-q.done:
	default:
		close(q.done)
	}
}
