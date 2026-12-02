package k8s

import (
	"bytes"
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
)

// limitedBuffer caps captured command output to prevent OOM on noisy containers.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit <= 0 {
		return l.buf.Write(p)
	}
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		l.buf.Write(p[:rem])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

// ExecCapture runs a non-interactive command inside a container via native SPDY exec
// and returns captured stdout/stderr with bounded memory and context timeout enforcement.
func (c *Client) ExecCapture(ctx context.Context, namespace, podName, container string, cmd []string, maxBytes int) (string, string, error) {
	if len(cmd) == 0 {
		return "", "", fmt.Errorf("empty exec command")
	}
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}

	req := c.Clientset().CoreV1().RESTClient().Post().
		Resource("pods").
		Name(podName).
		Namespace(namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   cmd,
			Stdin:     false,
			Stdout:    true,
			Stderr:    true,
			TTY:       false,
		}, scheme.ParameterCodec)

	restCfg := c.RestConfig()
	if restCfg == nil {
		return "", "", fmt.Errorf("kubernetes rest config is not initialized")
	}
	exec, err := newPodExecutor(restCfg, req.URL())
	if err != nil {
		return "", "", fmt.Errorf("failed to create pod executor: %w", err)
	}

	stdoutBuf := &limitedBuffer{limit: maxBytes}
	stderrBuf := &limitedBuffer{limit: maxBytes / 4}

	err = exec.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: stdoutBuf,
		Stderr: stderrBuf,
		Tty:    false,
	})
	return stdoutBuf.String(), stderrBuf.String(), err
}
