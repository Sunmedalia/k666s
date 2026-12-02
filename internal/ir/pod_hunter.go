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
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
)

// PodHuntOptions configures a concurrent multi-Pod runtime forensic sweep.
type PodHuntOptions struct {
	Namespace         string
	LabelSelector     string
	PodNames          []string // Optional explicit pod names (ns/name or name)
	SuspiciousOnly    bool     // Only hunt Pods flagged in SuspiciousSet
	SuspiciousSet     map[string]bool
	IOC               *IOCQuery
	RuntimePack       *policy.RuntimeSignaturePack
	Concurrency       int
	PerPodTimeout     time.Duration
	ExecMode          string // "exec" (default read-only) or "ephemeral" (explicit opt-in)
	EphemeralFallback bool   // Opt-in: attach ephemeral debug container when /bin/sh is absent (distroless/scratch)
	DebugImage        string // Trusted debug image for ephemeral fallback (default: busybox:1.36)
	DebugProfile      string // "auto" (default, PSA restricted-safe) or "forensic" (adds SYS_PTRACE if allowed)
}

type podTarget struct {
	cluster   string
	client    *k8s.Client
	namespace string
	podName   string
	container string
	nodeName  string
}

// buildCollectorScript generates a pure POSIX /bin/sh read-only forensic collector script
// with ZERO dependency on awk (uses shell built-in read loops so minimal BusyBox/Alpine images work reliably).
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
	b.WriteString(fmt.Sprintf(`self_pid="$$"
meta_buf=""
for p in %s/[0-9]*; do
  [ -d "$p" ] || continue
  pid="${p##*/}"
  [ "$pid" = "$self_pid" ] && continue
  ppid="" ; uid="" ; capeff="" ; nnp="" ; seccomp=""
  if [ -r "$p/status" ]; then
    while IFS= read -r line; do
      case "$line" in
        PPid:*)       ppid="${line#PPid:}"; ppid=$(echo $ppid) ;;
        Uid:*)        set -- ${line#Uid:}; uid="$1" ;;
        CapEff:*)     capeff="${line#CapEff:}"; capeff=$(echo $capeff) ;;
        NoNewPrivs:*) nnp="${line#NoNewPrivs:}"; nnp=$(echo $nnp) ;;
        Seccomp:*)    seccomp="${line#Seccomp:}"; seccomp=$(echo $seccomp) ;;
      esac
    done < "$p/status"
  fi
  [ "$ppid" = "$self_pid" ] && continue
  exe=""
  if command -v readlink >/dev/null 2>&1; then
    exe=$(readlink "$p/exe" 2>/dev/null | tr '\r\n|' '   ')
  fi
  cmd=""
  if [ -r "$p/cmdline" ]; then
    cmd=$(tr '\0\r\n' '   ' < "$p/cmdline" 2>/dev/null | cut -c1-512)
  fi
  [ -z "$cmd" ] && [ -r "$p/comm" ] && cmd=$(tr '\r\n' '  ' < "$p/comm" 2>/dev/null)
  printf '%%s|%%s|%%s|%%s|%%s\n' "$pid" "$ppid" "$uid" "$exe" "$cmd"

  cg=""
  if [ -r "$p/cgroup" ]; then
    cg=$(tr '\r\n|' ';; ' < "$p/cgroup" 2>/dev/null | cut -c1-240)
  fi
  socks="" ; sfiles="" ; fdcnt=0
  if [ -d "$p/fd" ] && command -v readlink >/dev/null 2>&1; then
    for fdp in "$p"/fd/*; do
      [ -L "$fdp" ] || continue
      fdcnt=$((fdcnt+1))
      [ "$fdcnt" -gt 128 ] && break
      tgt=$(readlink "$fdp" 2>/dev/null)
      case "$tgt" in
        socket:\[*\])
          ino="${tgt#socket:[}"; ino="${ino%%]}"
          [ -n "$socks" ] && socks="$socks,$ino" || socks="$ino"
          ;;
        *serviceaccount/token*|*memfd:*|*/etc/shadow*)
          clean_sf=$(printf '%%s' "$tgt" | tr '\r\n,|' '    ')
          [ -n "$sfiles" ] && sfiles="$sfiles,$clean_sf" || sfiles="$clean_sf"
          ;;
      esac
    done
  fi
  senv=""
  if [ -r "$p/environ" ]; then
    # Security: ONLY extract known dynamic-linker / shell-hook hijack env keys; NEVER dump business secrets!
    senv=$(tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -E '^(LD_PRELOAD|LD_AUDIT|BASH_ENV|PROMPT_COMMAND|PYTHONSTARTUP)=' | head -n 5 | tr '\r\n,|' '  ; ' | cut -c1-200)
  fi
  meta_buf="${meta_buf}${pid}|${capeff}|${nnp}|${seccomp}|${cg}|${socks}|${sfiles}|${senv}
"
done
echo '%s'
printf '%%s' "$meta_buf"
`, procDir, markerProcMeta))

	b.WriteString("echo '" + markerTCP4 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/tcp 2>/dev/null || true\n", procDir))
	b.WriteString("echo '" + markerTCP6 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/tcp6 2>/dev/null || true\n", procDir))
	b.WriteString("echo '" + markerUDP4 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/udp 2>/dev/null || true\n", procDir))
	b.WriteString("echo '" + markerUDP6 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/udp6 2>/dev/null || true\n", procDir))
	b.WriteString("echo '" + markerRAW4 + "'\n")
	b.WriteString(fmt.Sprintf("cat %s/net/raw 2>/dev/null || true\n", procDir))

	b.WriteString("echo '" + markerFiles + "'\n")
	b.WriteString(fmt.Sprintf(`for d in %s/tmp %s/dev/shm %s/var/tmp; do
  [ -d "$d" ] || continue
  if command -v find >/dev/null 2>&1; then
    find "$d" -maxdepth 3 -not -path "$d" 2>/dev/null | head -n 50 | while IFS= read -r fp; do
      ls -ld "$fp" 2>/dev/null | sed "s|^|$d: |"
    done
  else
    ls -la "$d" 2>/dev/null | tail -n +2 | head -n 30 | sed "s|^|$d: |"
  fi
done
`, fsPrefix, fsPrefix, fsPrefix))

	b.WriteString("echo '" + markerFileHashes + "'\n")
	b.WriteString(fmt.Sprintf(`if command -v sha256sum >/dev/null 2>&1 && command -v find >/dev/null 2>&1; then
  for d in %s/tmp %s/dev/shm %s/var/tmp; do
    [ -d "$d" ] || continue
    find "$d" -maxdepth 3 -type f -size -20M 2>/dev/null | head -n 25 | while IFS= read -r hf; do
      sha256sum "$hf" 2>/dev/null
    done
  done
fi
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
		// Node-level enhanced persistence checks: dynamic kubelet staticPodPath, systemd units/timers,
		// cron.d/hourly/daily/weekly, profile.d, user authorized_keys, and /proc/modules.
		b.WriteString(fmt.Sprintf(`static_dir="%s/etc/kubernetes/manifests"
if [ -r %s/var/lib/kubelet/config.yaml ]; then
  cfg_sp=$(grep -E '^[[:space:]]*staticPodPath:' %s/var/lib/kubelet/config.yaml 2>/dev/null | head -n 1 | sed 's/.*staticPodPath:[[:space:]]*//' | tr -d "\"' ")
  [ -n "$cfg_sp" ] && static_dir="%s$cfg_sp"
fi
if [ -d "$static_dir" ]; then
  for mf in "$static_dir"/*; do
    [ -f "$mf" ] || continue
    img=$(grep -m 2 'image:' "$mf" 2>/dev/null | tr '\n' ' ' | cut -c1-120)
    echo "static-manifest: $mf ($img)"
  done
fi
if [ -d %s/etc/systemd/system ]; then
  for uf in %s/etc/systemd/system/*.service %s/etc/systemd/system/*.timer; do
    [ -f "$uf" ] || continue
    exec_line=$(grep -E '^(ExecStart|ExecStartPre)=' "$uf" 2>/dev/null | head -n 2 | tr '\n' '; ' | cut -c1-160)
    [ -n "$exec_line" ] && echo "systemd-unit: $uf -> $exec_line"
  done
fi
for cd_dir in %s/etc/cron.d %s/etc/cron.hourly %s/etc/cron.daily %s/etc/cron.weekly; do
  [ -d "$cd_dir" ] || continue
  for cf in "$cd_dir"/*; do
    [ -f "$cf" ] || continue
    line=$(grep -v '^[[:space:]]*#' "$cf" 2>/dev/null | grep -v '^$' | head -n 2 | tr '\n' '; ' | cut -c1-140)
    [ -n "$line" ] && echo "cron-d: $cf -> $line"
  done
done
if [ -d %s/etc/profile.d ]; then
  for pf in %s/etc/profile.d/*.sh; do
    [ -f "$pf" ] || continue
    susp=$(grep -E '(curl|wget|/dev/tcp|base64|xmrig|/tmp/)' "$pf" 2>/dev/null | head -n 1 | cut -c1-140)
    [ -n "$susp" ] && echo "profile-d: $pf -> $susp"
  done
fi
for hk in %s/home/*/.ssh/authorized_keys; do
  if [ -s "$hk" ]; then
    cnt=$(grep -cv '^[[:space:]]*#' "$hk" 2>/dev/null || echo 0)
    echo "user-ssh-keys: $hk (entries=$cnt)"
  fi
done
if [ -d %s/var/spool/cron ]; then
  ls -la %s/var/spool/cron %s/var/spool/cron/crontabs 2>/dev/null | head -n 20 | sed 's|^|spool-cron: |'
fi
echo '%s'
head -n 80 %s/modules 2>/dev/null || true
`, fsPrefix, fsPrefix, fsPrefix, fsPrefix,
			fsPrefix, fsPrefix, fsPrefix,
			fsPrefix, fsPrefix, fsPrefix, fsPrefix,
			fsPrefix, fsPrefix,
			fsPrefix,
			fsPrefix, fsPrefix, fsPrefix,
			markerModules, procDir))
	}

	if len(customPaths) > 0 {
		b.WriteString("echo '" + markerCustomPaths + "'\n")
		for _, cp := range customPaths {
			cp = strings.TrimSpace(cp)
			if cp == "" || !strings.HasPrefix(cp, "/") || strings.ContainsAny(cp, "'\"`$;&|\\\r\n") {
				continue
			}
			full := fsPrefix + cp
			b.WriteString(fmt.Sprintf("[ -e '%s' ] && echo 'FOUND_CUSTOM_PATH:%s'\n", full, cp))
		}
	}
	return b.String()
}

// buildEphemeralTargetCollectorScript builds a pure-POSIX collector script designed to execute
// inside a cdebug-style EphemeralContainer sharing the target container's PID namespace.
// It locates the target workload's main PID and traverses /proc/<target-pid>/root read-only
// so distroless/scratch containers without /bin/sh can be inspected thoroughly.
// If /proc/<target-pid>/root is unreadable (e.g. UID mismatch under PSA restricted), it emits
// an explicit error marker rather than silently scanning the debug container's own rootfs.
func buildEphemeralTargetCollectorScript(customPaths []string) string {
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString(`self_pid="$$"
target_pid=""
for p in /proc/[0-9]*; do
  [ -d "$p" ] || continue
  pid="${p##*/}"
  [ "$pid" = "$self_pid" ] && continue
  if [ -r "$p/root" ] && [ -d "$p/root" ]; then
    if [ -z "$target_pid" ] || [ "$pid" -lt "$target_pid" ] 2>/dev/null; then
      target_pid="$pid"
    fi
  fi
done
fs_prefix=""
if [ -n "$target_pid" ] && [ -r "/proc/$target_pid/root" ] && [ -d "/proc/$target_pid/root" ]; then
  fs_prefix="/proc/$target_pid/root"
else
  echo '` + markerEphemeralErr + `'
  echo 'target container /proc/<pid>/root unreadable (UID mismatch or PSA restricted); re-run with --debug-profile=forensic or --deep-node'
fi
`)
	// Delegate to the standard collector logic using $fs_prefix dynamically for files/persistence
	// while reading /proc directly from the shared PID/net namespace.
	body := buildCollectorScript("__K666S_FSPREFIX__", true, customPaths)
	body = strings.ReplaceAll(body, "__K666S_FSPREFIX__", "$fs_prefix")
	// In custom paths, single quotes would prevent $fs_prefix expansion — switch those to double quotes safely.
	body = strings.ReplaceAll(body, "'$fs_prefix/", "\"$fs_prefix/")
	body = strings.ReplaceAll(body, "' ] && echo 'FOUND_CUSTOM_PATH:", "\" ] && echo 'FOUND_CUSTOM_PATH:")
	// Remove node-only /host persistence sections since ephemeral containers run in container context, not /host.
	if idx := strings.Index(body, `static_dir="$fs_prefix/etc/kubernetes/manifests"`); idx >= 0 {
		endIdx := strings.Index(body[idx:], "echo '"+markerCustomPaths+"'")
		if endIdx >= 0 {
			body = body[:idx] + body[idx+endIdx:]
		} else {
			body = body[:idx]
		}
	}
	// Guard filesystem / hashes / persistence / custom-path inspection on [ -n "$fs_prefix" ] so we
	// NEVER silently scan the busybox debug container's own rootfs when /proc/<pid>/root is unreadable.
	if idx := strings.Index(body, "echo '"+markerFiles+"'"); idx >= 0 {
		body = body[:idx] + "if [ -n \"$fs_prefix\" ]; then\n" + body[idx:] + "fi\n"
	}
	b.WriteString(body)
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
	return executePodTargetsWithOptions(ctx, targets, opts)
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
	return huntSinglePodWithOptions(ctx, client, cluster, pod, PodHuntOptions{
		IOC:           ioc,
		PerPodTimeout: timeout,
		Concurrency:   4,
	})
}

func huntSinglePodWithOptions(ctx context.Context, client *k8s.Client, cluster string, pod *corev1.Pod, opts PodHuntOptions) []RuntimeTargetResult {
	if client == nil || pod == nil || pod.Status.Phase != corev1.PodRunning {
		return nil
	}
	if opts.PerPodTimeout <= 0 {
		opts.PerPodTimeout = 6 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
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
	return executePodTargetsWithOptions(ctx, targets, opts)
}

func executePodTargets(ctx context.Context, targets []podTarget, ioc *IOCQuery, concurrency int, perPodTimeout time.Duration) []RuntimeTargetResult {
	return executePodTargetsWithOptions(ctx, targets, PodHuntOptions{
		IOC:           ioc,
		Concurrency:   concurrency,
		PerPodTimeout: perPodTimeout,
	})
}

func executePodTargetsWithOptions(ctx context.Context, targets []podTarget, opts PodHuntOptions) []RuntimeTargetResult {
	ioc := opts.IOC
	if ioc != nil {
		ioc.Compile()
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 12
	}
	perPodTimeout := opts.PerPodTimeout
	if perPodTimeout <= 0 {
		perPodTimeout = 6 * time.Second
	}
	execMode := strings.ToLower(strings.TrimSpace(opts.ExecMode))
	if execMode == "" {
		execMode = "exec"
	}
	debugImg := strings.TrimSpace(opts.DebugImage)
	if debugImg == "" {
		debugImg = DefaultDebugImage
	}
	debugProfile := strings.TrimSpace(opts.DebugProfile)
	if debugProfile == "" {
		debugProfile = k8s.DebugProfileAuto
	}

	var customPaths []string
	if ioc != nil {
		customPaths = ioc.Paths
	}
	execScript := buildCollectorScript("", false, customPaths)
	execCmd := []string{"/bin/sh", "-c", execScript}

	var ephemCmd []string
	if execMode == "ephemeral" || opts.EphemeralFallback {
		ephemCmd = []string{"/bin/sh", "-c", buildEphemeralTargetCollectorScript(customPaths)}
	}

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
					Cluster:        t.cluster,
					TargetType:     "Pod",
					Namespace:      t.namespace,
					Name:           t.podName,
					Container:      t.container,
					NodeName:       t.nodeName,
					CollectionMode: execMode,
					Status:         "Error",
					Error:          ctx.Err().Error(),
				}
				return
			}

			start := time.Now()
			timeout := perPodTimeout
			if execMode == "ephemeral" && timeout < 25*time.Second {
				timeout = 25 * time.Second
			}
			pctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			res := RuntimeTargetResult{
				Cluster:        t.cluster,
				TargetType:     "Pod",
				Namespace:      t.namespace,
				Name:           t.podName,
				Container:      t.container,
				NodeName:       t.nodeName,
				CollectionMode: "exec",
			}

			var (
				stdout string
				stderr string
				err    error
				runEph = execMode == "ephemeral"
			)

			if !runEph {
				stdout, stderr, err = t.client.ExecCapture(pctx, t.namespace, t.podName, t.container, execCmd, 512*1024)
				if err != nil {
					errMsg := strings.TrimSpace(err.Error() + " " + stderr)
					if isNoShellExecError(errMsg) {
						if opts.EphemeralFallback {
							runEph = true
						} else {
							res.DurationMs = time.Since(start).Milliseconds()
							res.Status = "Skipped (no /bin/sh)"
							res.Error = "Distroless/scratch container without /bin/sh; pass --ephemeral-fallback or --deep-node"
							results[idx] = res
							return
						}
					} else {
						res.DurationMs = time.Since(start).Milliseconds()
						res.Status = "Error"
						res.Error = truncateEvidence(errMsg, 140)
						results[idx] = res
						return
					}
				}
			}

			if runEph {
				res.CollectionMode = "ephemeral"
				ectx, ecancel := context.WithTimeout(ctx, maxDuration(timeout, 30*time.Second))
				defer ecancel()
				var meta *k8s.EphemeralResult
				stdout, meta, err = t.client.RunEphemeralDebugCollector(ectx, k8s.EphemeralCollectorOptions{
					Namespace:       t.namespace,
					PodName:         t.podName,
					TargetContainer: t.container,
					DebugImage:      debugImg,
					Profile:         debugProfile,
					Command:         ephemCmd,
					MaxLogBytes:     512 * 1024,
				})
				if err != nil {
					res.DurationMs = time.Since(start).Milliseconds()
					res.Status = "Error"
					res.Error = truncateEvidence(err.Error(), 180)
					results[idx] = res
					return
				}
				if meta != nil && meta.SecurityNote != "" {
					res.Error = meta.SecurityNote
				}
			}

			res.DurationMs = time.Since(start).Milliseconds()
			parsed := ParseCollectorOutputFull(stdout)
			res.Processes = parsed.Processes
			res.Connections = parsed.Connections
			res.Files = parsed.Files
			res.FileHashes = parsed.FileHashes
			res.Persistence = parsed.Persistence
			res.KernelModules = parsed.KernelModules
			if len(parsed.CollectorErrors) > 0 {
				note := strings.Join(parsed.CollectorErrors, "; ")
				if res.Error != "" {
					res.Error = res.Error + "; " + note
				} else {
					res.Error = note
				}
			}
			res.Alerts = EvaluateRuntimeArtifactsWithPack(&res, ioc, opts.RuntimePack)
			if len(res.Alerts) > 0 {
				res.Status = fmt.Sprintf("ALERTS (%d)", len(res.Alerts))
			} else if len(parsed.CollectorErrors) > 0 {
				res.Status = "Partial (rootfs unreadable)"
			} else if res.CollectionMode == "ephemeral" {
				res.Status = "OK (ephemeral)"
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

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func isNoShellExecError(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "executable file not found") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "stat /bin/sh") ||
		strings.Contains(lower, "exec format error")
}
