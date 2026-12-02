package ir

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

// PodHuntOptions configures a concurrent multi-Pod runtime forensic sweep.
type PodHuntOptions struct {
	Namespace      string
	LabelSelector  string
	PodNames       []string // Optional explicit pod names (ns/name or name)
	SuspiciousOnly bool     // Only hunt Pods flagged in SuspiciousSet
	SuspiciousSet  map[string]bool
	IOC            *IOCQuery
	Concurrency    int
	PerPodTimeout  time.Duration
}

type podTarget struct {
	cluster   string
	client    *k8s.Client
	namespace string
	podName   string
	container string
	nodeName  string
}

// buildCollectorScript generates a POSIX /bin/sh read-only forensic collector script.
// fsPrefix is "" inside containers and "/host" inside node host-probe pods.
// When useHostProcDirectly is true (HostPID+HostNetwork probe pod), /proc is read directly
// from the container's host PID/network namespaces rather than a potentially empty /host/proc mountpoint.
func buildCollectorScript(fsPrefix string, useHostProcDirectly bool, customPaths []string) string {
	procDir := fsPrefix + "/proc"
	if useHostProcDirectly {
		procDir = "/proc"
	}
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString("echo '" + markerProcs + "'\n")
	b.WriteString(fmt.Sprintf(`for p in %s/[0-9]*; do
  [ -d "$p" ] || continue
  pid="${p##*/}"
  ppid=$(awk '/^PPid:/{print $2; exit}' "$p/status" 2>/dev/null)
  uid=$(awk '/^Uid:/{print $2; exit}' "$p/status" 2>/dev/null)
  exe=$(readlink "$p/exe" 2>/dev/null | tr '\r\n|' '   ' || true)
  cmd=$(tr '\0\r\n' '   ' < "$p/cmdline" 2>/dev/null | cut -c1-240)
  [ -z "$cmd" ] && cmd=$(tr '\r\n' '  ' < "$p/comm" 2>/dev/null)
  printf '%%s|%%s|%%s|%%s|%%s\n' "$pid" "$ppid" "$uid" "$exe" "$cmd"
done
`, procDir))

	b.WriteString("echo '" + markerTCP4 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/tcp 2>/dev/null || true\n", procDir))
	b.WriteString("echo '" + markerTCP6 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/tcp6 2>/dev/null || true\n", procDir))

	b.WriteString("echo '" + markerFiles + "'\n")
	b.WriteString(fmt.Sprintf(`for d in %s/tmp %s/dev/shm %s/var/tmp; do
  [ -d "$d" ] || continue
  ls -la "$d" 2>/dev/null | tail -n +2 | head -n 30 | sed "s|^|$d: |"
done
`, fsPrefix, fsPrefix, fsPrefix))

	b.WriteString("echo '" + markerPersistence + "'\n")
	b.WriteString(fmt.Sprintf(`if [ -s %s/etc/ld.so.preload ]; then
  echo "ld.so.preload: $(tr '\n' ' ' < %s/etc/ld.so.preload 2>/dev/null | cut -c1-200)"
fi
for f in %s/etc/crontab %s/root/.ssh/authorized_keys; do
  if [ -s "$f" ]; then
    echo "$f: $(grep -v '^[[:space:]]*#' "$f" 2>/dev/null | grep -v '^$' | head -n 5 | tr '\n' '; ' | cut -c1-200)"
  fi
done
`, fsPrefix, fsPrefix, fsPrefix, fsPrefix))

	if fsPrefix != "" {
		// Node-level extra persistence checks: static pod manifests & systemd custom units
		b.WriteString(fmt.Sprintf(`if [ -d %s/etc/kubernetes/manifests ]; then
  for mf in %s/etc/kubernetes/manifests/*; do
    [ -f "$mf" ] && echo "static-manifest: $mf"
  done
fi
if [ -d %s/var/spool/cron ]; then
  ls -la %s/var/spool/cron %s/var/spool/cron/crontabs 2>/dev/null | head -n 20 | sed 's|^|spool-cron: |'
fi
`, fsPrefix, fsPrefix, fsPrefix, fsPrefix, fsPrefix))
	}

	if len(customPaths) > 0 {
		b.WriteString("echo '" + markerCustomPaths + "'\n")
		for _, cp := range customPaths {
			cp = strings.TrimSpace(cp)
			if cp == "" || !strings.HasPrefix(cp, "/") || strings.ContainsAny(cp, "'\"`$;&|\r\n") {
				continue
			}
			full := fsPrefix + cp
			b.WriteString(fmt.Sprintf("[ -e '%s' ] && echo 'FOUND_CUSTOM_PATH:%s'\n", full, cp))
		}
	}
	return b.String()
}

// HuntPods runs concurrent non-interactive runtime triage across matching Pods in one or more clusters.
func HuntPods(ctx context.Context, mc *k8s.MultiClient, opts PodHuntOptions) []RuntimeTargetResult {
	if mc == nil {
		return nil
	}
	if opts.SuspiciousOnly && len(opts.SuspiciousSet) == 0 {
		return nil
	}
	if opts.IOC != nil {
		opts.IOC.Compile()
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 12
	}
	if opts.PerPodTimeout <= 0 {
		opts.PerPodTimeout = 6 * time.Second
	}

	var targets []podTarget
	var targetMu sync.Mutex

	explicitSet := make(map[string]bool, len(opts.PodNames))
	for _, n := range opts.PodNames {
		if n != "" {
			explicitSet[n] = true
		}
	}

	ns := k8s.NormalizeNamespace(opts.Namespace)
	listOpts := metav1.ListOptions{LabelSelector: opts.LabelSelector}

	mc.ForEachCluster(ctx, 4, 10*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
		podList, err := cl.Clientset().CoreV1().Pods(ns).List(cctx, listOpts)
		if err != nil {
			return err
		}
		for _, p := range podList.Items {
			if !shouldHuntPod(cluster, &p, explicitSet, opts.SuspiciousOnly, opts.SuspiciousSet) {
				continue
			}
			for _, c := range p.Spec.Containers {
				targetMu.Lock()
				targets = append(targets, podTarget{
					cluster:   cluster,
					client:    cl,
					namespace: p.Namespace,
					podName:   p.Name,
					container: c.Name,
					nodeName:  p.Spec.NodeName,
				})
				targetMu.Unlock()
			}
		}
		return nil
	})

	if len(targets) == 0 {
		return nil
	}
	return executePodTargets(ctx, targets, opts.IOC, opts.Concurrency, opts.PerPodTimeout)
}

func shouldHuntPod(cluster string, p *corev1.Pod, explicitSet map[string]bool, suspiciousOnly bool, suspiciousSet map[string]bool) bool {
	if p == nil || p.Status.Phase != corev1.PodRunning {
		return false
	}
	if p.Labels[k8s.LabelIRProbe] == "true" {
		return false
	}
	key := p.Namespace + "/" + p.Name
	if len(explicitSet) > 0 && !explicitSet[key] && !explicitSet[p.Name] {
		return false
	}
	if suspiciousOnly {
		if len(suspiciousSet) == 0 {
			return false
		}
		if !suspiciousSet[cluster+"/"+key] && !suspiciousSet[key] {
			return false
		}
	}
	return true
}

// huntSinglePod runs runtime /proc collection directly on an already-fetched Pod without listing its namespace.
func huntSinglePod(ctx context.Context, client *k8s.Client, cluster string, pod *corev1.Pod, ioc *IOCQuery, timeout time.Duration) []RuntimeTargetResult {
	if client == nil || pod == nil || pod.Status.Phase != corev1.PodRunning {
		return nil
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	targets := make([]podTarget, 0, len(pod.Spec.Containers))
	for _, c := range pod.Spec.Containers {
		targets = append(targets, podTarget{
			cluster:   cluster,
			client:    client,
			namespace: pod.Namespace,
			podName:   pod.Name,
			container: c.Name,
			nodeName:  pod.Spec.NodeName,
		})
	}
	if len(targets) == 0 {
		return nil
	}
	return executePodTargets(ctx, targets, ioc, 4, timeout)
}

func executePodTargets(ctx context.Context, targets []podTarget, ioc *IOCQuery, concurrency int, perPodTimeout time.Duration) []RuntimeTargetResult {
	if ioc != nil {
		ioc.Compile()
	}
	var customPaths []string
	if ioc != nil {
		customPaths = ioc.Paths
	}
	script := buildCollectorScript("", false, customPaths)
	cmd := []string{"/bin/sh", "-c", script}

	results := make([]RuntimeTargetResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t podTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = RuntimeTargetResult{
					Cluster:    t.cluster,
					TargetType: "Pod",
					Namespace:  t.namespace,
					Name:       t.podName,
					Container:  t.container,
					NodeName:   t.nodeName,
					Status:     "Error",
					Error:      ctx.Err().Error(),
				}
				return
			}

			start := time.Now()
			pctx, cancel := context.WithTimeout(ctx, perPodTimeout)
			defer cancel()

			stdout, stderr, err := t.client.ExecCapture(pctx, t.namespace, t.podName, t.container, cmd, 256*1024)
			res := RuntimeTargetResult{
				Cluster:    t.cluster,
				TargetType: "Pod",
				Namespace:  t.namespace,
				Name:       t.podName,
				Container:  t.container,
				NodeName:   t.nodeName,
				DurationMs: time.Since(start).Milliseconds(),
			}

			if err != nil {
				errMsg := strings.TrimSpace(err.Error() + " " + stderr)
				if isNoShellExecError(errMsg) {
					res.Status = "Skipped (no /bin/sh)"
					res.Error = "Distroless/scratch container without /bin/sh; use Node deep-probe to inspect host /proc"
				} else {
					res.Status = "Error"
					res.Error = truncateEvidence(errMsg, 140)
				}
				results[idx] = res
				return
			}

			procs, conns, files, persist := ParseCollectorOutput(stdout)
			res.Processes = procs
			res.Connections = conns
			res.Files = files
			res.Persistence = persist
			res.Alerts = EvaluateRuntimeArtifacts(&res, ioc)
			if len(res.Alerts) > 0 {
				res.Status = fmt.Sprintf("ALERTS (%d)", len(res.Alerts))
			} else {
				res.Status = "OK"
			}
			results[idx] = res
		}(i, tgt)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if len(results[i].Alerts) != len(results[j].Alerts) {
			return len(results[i].Alerts) > len(results[j].Alerts)
		}
		if results[i].Cluster != results[j].Cluster {
			return results[i].Cluster < results[j].Cluster
		}
		return results[i].TargetLabel() < results[j].TargetLabel()
	})
	return results
}

func isNoShellExecError(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "executable file not found") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "stat /bin/sh") ||
		strings.Contains(lower, "exec format error")
}
