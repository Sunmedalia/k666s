package k8s

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// LogOptions controls how container logs are fetched or streamed.
type LogOptions struct {
	Kind          ResourceKind
	Namespace     string
	Name          string
	Container     string // empty or "all" means all containers
	AllContainers bool
	Follow        bool
	Previous      bool
	TailLines     int64
	Timestamps    bool
}

// LogLine is a single structured line emitted by the log streamer.
type LogLine struct {
	Source        string // pod/container or container name
	Namespace     string
	PodName       string
	ContainerName string
	Timestamp     string
	Text          string
	IsSystem      bool
	SystemEvent   string // "+", "-", "err", "cap"
}

// GetPodContainers returns regular container names and init container names for a Pod.
func (c *Client) GetPodContainers(ctx context.Context, namespace, podName string) (containers []string, initContainers []string, err error) {
	pod, err := c.Clientset().CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}
	for _, cont := range pod.Spec.Containers {
		containers = append(containers, cont.Name)
	}
	for _, cont := range pod.Spec.InitContainers {
		initContainers = append(initContainers, cont.Name)
	}
	return containers, initContainers, nil
}

// StreamLogs streams logs for a Pod or Workload (Deployment/StatefulSet/DaemonSet) into out.
// It closes out when all streams finish or ctx is canceled.
func (c *Client) StreamLogs(ctx context.Context, opts LogOptions, out chan<- LogLine) error {
	defer close(out)

	type target struct {
		podName   string
		container string
		label     string
	}

	var targets []target
	cs := c.Clientset()

	switch opts.Kind {
	case KindPods, "":
		pod, err := cs.CoreV1().Pods(opts.Namespace).Get(ctx, opts.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if opts.AllContainers || opts.Container == "" || opts.Container == "all" {
			all := make([]string, 0, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))
			for _, cont := range pod.Spec.Containers {
				all = append(all, cont.Name)
			}
			if len(all) == 0 {
				for _, cont := range pod.Spec.InitContainers {
					all = append(all, cont.Name)
				}
			}
			for _, cn := range all {
				lbl := ""
				if len(all) > 1 {
					lbl = cn
				}
				targets = append(targets, target{podName: pod.Name, container: cn, label: lbl})
			}
		} else {
			targets = append(targets, target{podName: pod.Name, container: opts.Container, label: ""})
		}

	case KindDeployments, KindStatefulSets, KindDaemonSets:
		sel, err := c.workloadSelector(ctx, opts.Kind, opts.Namespace, opts.Name)
		if err != nil {
			return err
		}
		pods, err := cs.CoreV1().Pods(opts.Namespace).List(ctx, metav1.ListOptions{LabelSelector: sel})
		if err != nil {
			return err
		}
		if len(pods.Items) == 0 {
			emitLine(ctx, out, LogLine{IsSystem: true, Text: "No running pods found for this workload"})
			return nil
		}
		for _, p := range pods.Items {
			for _, cont := range p.Spec.Containers {
				if opts.Container != "" && opts.Container != "all" && !opts.AllContainers && cont.Name != opts.Container {
					continue
				}
				lbl := p.Name
				if len(p.Spec.Containers) > 1 {
					lbl = p.Name + "/" + cont.Name
				}
				targets = append(targets, target{podName: p.Name, container: cont.Name, label: lbl})
			}
		}

	default:
		return fmt.Errorf("logs not supported for resource kind %s", opts.Kind)
	}

	if len(targets) == 0 {
		emitLine(ctx, out, LogLine{IsSystem: true, Text: "No containers found for log streaming"})
		return nil
	}

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error

	for _, t := range targets {
		t := t
		wg.Add(1)
		go func() {
			defer wg.Done()
			podLogOpts := &corev1.PodLogOptions{
				Container:  t.container,
				Follow:     opts.Follow,
				Previous:   opts.Previous,
				Timestamps: opts.Timestamps,
			}
			if opts.TailLines > 0 {
				tl := opts.TailLines
				podLogOpts.TailLines = &tl
			}
			req := cs.CoreV1().Pods(opts.Namespace).GetLogs(t.podName, podLogOpts)
			stream, err := req.Stream(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				emitLine(ctx, out, LogLine{
					Source:   t.label,
					IsSystem: true,
					Text:     fmt.Sprintf("[log stream failed: %v]", err),
				})
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			defer stream.Close()

			reader := bufio.NewReaderSize(stream, 64*1024)
			for {
				line, rerr := readBoundedLine(reader, maxLogLineBytes)
				if len(line) > 0 {
					ts, body := splitLogTimestamp(line, opts.Timestamps)
					if !emitLine(ctx, out, LogLine{Source: t.label, Timestamp: ts, Text: body}) {
						return
					}
				}
				if rerr != nil {
					if rerr != io.EOF && ctx.Err() == nil {
						emitLine(ctx, out, LogLine{Source: t.label, IsSystem: true, Text: fmt.Sprintf("[log stream interrupted: %v]", rerr)})
					}
					return
				}
			}
		}()
	}

	wg.Wait()
	if len(targets) == 1 {
		return firstErr
	}
	return nil
}

func (c *Client) workloadSelector(ctx context.Context, kind ResourceKind, namespace, name string) (string, error) {
	cs := c.Clientset()
	var sel *metav1.LabelSelector
	switch kind {
	case KindDeployments:
		d, err := cs.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", err
		}
		sel = d.Spec.Selector
	case KindStatefulSets:
		s, err := cs.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", err
		}
		sel = s.Spec.Selector
	case KindDaemonSets:
		d, err := cs.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", err
		}
		sel = d.Spec.Selector
	}
	if sel == nil {
		return "", fmt.Errorf("workload selector is empty")
	}
	s, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return "", err
	}
	return s.String(), nil
}

// ReadBoundedLine reads one newline-delimited line without allocating unbounded memory
// when a container writes huge single-line payloads without newlines.
func ReadBoundedLine(r *bufio.Reader, limit int) (string, error) {
	return readBoundedLine(r, limit)
}

// SplitLogTimestamp separates an RFC3339Nano kubelet log prefix into compact HH:MM:SS.mmm and body.
func SplitLogTimestamp(line string, hasTS bool) (string, string) {
	return splitLogTimestamp(line, hasTS)
}

const maxLogLineBytes = 64 * 1024

// readBoundedLine reads one newline-delimited line without allocating unbounded memory
// when a container writes huge single-line payloads without newlines.
func readBoundedLine(r *bufio.Reader, limit int) (string, error) {
	if limit <= 0 {
		limit = maxLogLineBytes
	}
	var b strings.Builder
	truncated := false
	for {
		frag, err := r.ReadSlice('\n')
		if !truncated && len(frag) > 0 {
			rem := limit - b.Len()
			if rem > 0 {
				if len(frag) > rem {
					b.Write(frag[:rem])
					truncated = true
				} else {
					b.Write(frag)
				}
			} else {
				truncated = true
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		line := strings.TrimRight(b.String(), "\r\n")
		if truncated {
			line += " ... [truncated]"
		}
		return line, err
	}
}

func emitLine(ctx context.Context, out chan<- LogLine, line LogLine) bool {
	select {
	case out <- line:
		return true
	case <-ctx.Done():
		return false
	}
}

func splitLogTimestamp(line string, hasTS bool) (string, string) {
	if !hasTS {
		return "", line
	}
	idx := strings.IndexByte(line, ' ')
	if idx <= 0 || idx > 40 {
		return "", line
	}
	candidate := line[:idx]
	// RFC3339Nano from kubelet looks like 2026-11-30T09:12:34.123456789Z
	if len(candidate) >= 20 && candidate[4] == '-' && candidate[10] == 'T' {
		// Compact display: HH:MM:SS.mmm
		if len(candidate) >= 23 {
			return candidate[11:23], line[idx+1:]
		}
		return candidate[11:19], line[idx+1:]
	}
	return "", line
}
