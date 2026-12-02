package ir

import (
	"context"
	"errors"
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

// AnalyzeNodeRisks computes Tier 1 (API-only, zero-touch) Node security exposure scorecards.
func AnalyzeNodeRisks(snap *k8s.IRSnapshot) []NodeRisk {
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil
	}
	byNode := make(map[string]*NodeRisk, len(snap.Nodes))
	for _, n := range snap.Nodes {
		ip := ""
		for _, addr := range n.Status.Addresses {
			if addr.Type == corev1.NodeInternalIP {
				ip = addr.Address
				break
			}
		}
		byNode[n.Name] = &NodeRisk{
			Cluster:        snap.ClusterName,
			NodeName:       n.Name,
			InternalIP:     ip,
			OSImage:        n.Status.NodeInfo.OSImage,
			KubeletVersion: n.Status.NodeInfo.KubeletVersion,
			Runtime:        n.Status.NodeInfo.ContainerRuntimeVersion,
			Cordoned:       n.Spec.Unschedulable,
			RiskLevel:      SeverityInfo,
		}
	}

	for _, p := range snap.Pods {
		if p.Status.Phase == corev1.PodSucceeded || p.Spec.NodeName == "" {
			continue
		}
		nr, ok := byNode[p.Spec.NodeName]
		if !ok {
			continue
		}
		nr.TotalPods++

		isStatic := isStaticMirrorPod(&p)
		if isStatic {
			nr.StaticPods++
			if !isExpectedControlPlaneStaticPod(&p) {
				nr.RogueStatics++
			}
		}

		if isExpectedSystemPod(&p) {
			continue
		}

		if p.Spec.HostPID || p.Spec.HostIPC || p.Spec.HostNetwork {
			nr.HostNSProcs++
		}
		hasRiskyHostPath := false
		for _, v := range p.Spec.Volumes {
			if v.HostPath != nil {
				if _, _, bad := classifyHostPath(v.HostPath.Path); bad {
					hasRiskyHostPath = true
					break
				}
			}
		}
		if hasRiskyHostPath {
			nr.HostPathPods++
		}

		hasPriv := false
		for _, c := range append(append([]corev1.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
			if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				hasPriv = true
				break
			}
		}
		if hasPriv {
			nr.PrivilegedPods++
		}
	}

	out := make([]NodeRisk, 0, len(byNode))
	for _, nr := range byNode {
		var notes []string
		if nr.RogueStatics > 0 {
			nr.RiskLevel = SeverityCritical
			notes = append(notes, fmt.Sprintf("%d rogue static pod(s)", nr.RogueStatics))
		}
		if nr.PrivilegedPods > 0 {
			nr.RiskLevel = minSev(nr.RiskLevel, SeverityHigh)
			notes = append(notes, fmt.Sprintf("%d privileged", nr.PrivilegedPods))
		}
		if nr.HostPathPods > 0 {
			nr.RiskLevel = minSev(nr.RiskLevel, SeverityHigh)
			notes = append(notes, fmt.Sprintf("%d hostPath", nr.HostPathPods))
		}
		if nr.HostNSProcs > 0 {
			nr.RiskLevel = minSev(nr.RiskLevel, SeverityMedium)
			notes = append(notes, fmt.Sprintf("%d hostNS", nr.HostNSProcs))
		}
		if len(notes) == 0 {
			nr.RiskSummary = "Clean baseline"
		} else {
			nr.RiskSummary = strings.Join(notes, ", ")
		}
		out = append(out, *nr)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskLevel != out[j].RiskLevel {
			return out[i].RiskLevel < out[j].RiskLevel
		}
		return out[i].NodeName < out[j].NodeName
	})
	return out
}

// NodeHuntOptions configures Tier 2 opt-in ephemeral host-probe execution across Nodes
// (Tier 2A enhanced static /proc probe, or Tier 2B CO-RE eBPF short-window collector with automatic graceful fallback).
type NodeHuntOptions struct {
	NodeNames               []string
	ProbeNamespace          string
	ProbeImage              string
	Mode                    string        // "static" (default) or "ebpf"
	Duration                time.Duration // eBPF capture window (default 20s)
	EBPFImage               string        // CO-RE eBPF collector image (default k666s-ebpf-probe:latest)
	StrictEBPF              bool          // When true, return explicit error instead of degrading to static probe
	AllowPrivilegedFallback bool          // Explicit opt-in required before eBPF failure may escalate to privileged:true static probe
	EBPFBackend             string        // "probe" (default standalone CO-RE probe) or "ig" (Inspektor Gadget compatibility check)
	IOC                     *IOCQuery
	RuntimePack             *policy.RuntimeSignaturePack
	Concurrency             int
	PerNodeTimeout          time.Duration
	PollInterval            time.Duration // optional override for unit tests
}

type nodeTarget struct {
	cluster       string
	client        *k8s.Client
	nodeName      string
	kernelVersion string
}

// PodContainerInfo identifies the Kubernetes Pod and container owning a containerID.
type PodContainerInfo struct {
	Namespace     string
	PodName       string
	ContainerName string
	Image         string
}

// FormatPodRef formats a human-readable Pod attribution badge for node-level processes/sockets.
func (p PodContainerInfo) FormatPodRef() string {
	if p.ContainerName != "" {
		return fmt.Sprintf("[Pod: %s/%s (%s)]", p.Namespace, p.PodName, p.ContainerName)
	}
	return fmt.Sprintf("[Pod: %s/%s]", p.Namespace, p.PodName)
}

// BuildContainerIDIndex indexes Pod container statuses (full 64-char and 12-char prefix) for
// client-side node forensic enrichment without granting the node probe any APIServer RBAC.
func BuildContainerIDIndex(pods []corev1.Pod) map[string]PodContainerInfo {
	idx := make(map[string]PodContainerInfo)
	addStatuses := func(ns, podName string, statuses []corev1.ContainerStatus) {
		for _, st := range statuses {
			cid := normalizeContainerID(st.ContainerID)
			if cid == "" {
				continue
			}
			info := PodContainerInfo{
				Namespace:     ns,
				PodName:       podName,
				ContainerName: st.Name,
				Image:         st.Image,
			}
			idx[cid] = info
			if len(cid) >= 12 {
				idx[cid[:12]] = info
			}
		}
	}
	for _, p := range pods {
		addStatuses(p.Namespace, p.Name, p.Status.ContainerStatuses)
		addStatuses(p.Namespace, p.Name, p.Status.InitContainerStatuses)
		addStatuses(p.Namespace, p.Name, p.Status.EphemeralContainerStatuses)
	}
	return idx
}

func normalizeContainerID(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	return strings.TrimSpace(s)
}

// EnrichNodeResultWithPods maps every node-level process and socket to its Kubernetes Pod
// (or "[Host]" when running directly on the host) using client-side Pod metadata.
func EnrichNodeResultWithPods(res *RuntimeTargetResult, pods []corev1.Pod) {
	if res == nil {
		return
	}
	cidIdx := BuildContainerIDIndex(pods)
	for i := range res.Processes {
		p := &res.Processes[i]
		cid := normalizeContainerID(p.ContainerID)
		if cid == "" && p.Cgroup != "" {
			cid = ExtractContainerIDFromCgroup(p.Cgroup)
			p.ContainerID = cid
		}
		if cid != "" {
			if info, ok := cidIdx[cid]; ok {
				p.PodRef = info.FormatPodRef()
				continue
			}
			if len(cid) >= 12 {
				if info, ok := cidIdx[cid[:12]]; ok {
					p.PodRef = info.FormatPodRef()
					continue
				}
			}
			p.PodRef = "[Container:" + cid[:minIntLocal(len(cid), 12)] + "]"
		} else {
			p.PodRef = "[Host]"
		}
	}
	CorrelateSocketsToProcs(res.Processes, res.Connections)
}

func minIntLocal(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func fetchNodePodsForEnrichment(ctx context.Context, cl *k8s.Client, nodeName string) []corev1.Pod {
	if cl == nil || cl.Clientset() == nil || nodeName == "" {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list, err := cl.Clientset().CoreV1().Pods(metav1.NamespaceAll).List(pctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil || list == nil {
		return nil
	}
	return list.Items
}

// HuntNodesDeep runs opt-in read-only /host probe pods across target Nodes in parallel,
// collecting host /proc processes, TCP/UDP/RAW sockets, static pod manifests, systemd/cron/ssh
// persistence artifacts, kernel modules, and enriching processes with Kubernetes Pod identity.
func HuntNodesDeep(ctx context.Context, mc *k8s.MultiClient, opts NodeHuntOptions) []RuntimeTargetResult {
	if mc == nil {
		return nil
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.PerNodeTimeout <= 0 {
		opts.PerNodeTimeout = 30 * time.Second
	}
	if opts.ProbeNamespace == "" {
		opts.ProbeNamespace = DefaultProbeNamespace
	}
	if opts.ProbeImage == "" {
		opts.ProbeImage = DefaultProbeImage
	}

	nodeFilter := make(map[string]bool, len(opts.NodeNames))
	for _, n := range opts.NodeNames {
		if n != "" {
			nodeFilter[n] = true
		}
	}

	var targets []nodeTarget
	var mu sync.Mutex
	mc.ForEachCluster(ctx, 4, 10*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
		nodes, err := cl.Clientset().CoreV1().Nodes().List(cctx, metav1.ListOptions{})
		if err != nil {
			return err
		}
		for _, n := range nodes.Items {
			if len(nodeFilter) > 0 && !nodeFilter[n.Name] {
				continue
			}
			mu.Lock()
			targets = append(targets, nodeTarget{
				cluster:       cluster,
				client:        cl,
				nodeName:      n.Name,
				kernelVersion: n.Status.NodeInfo.KernelVersion,
			})
			mu.Unlock()
		}
		return nil
	})

	if len(targets) == 0 {
		return nil
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "static"
	}
	ebpfDur := opts.Duration
	if ebpfDur <= 0 {
		ebpfDur = 20 * time.Second
	}
	ebpfImg := strings.TrimSpace(opts.EBPFImage)
	if ebpfImg == "" {
		ebpfImg = DefaultEBPFImage
	}

	if opts.IOC != nil {
		opts.IOC.Compile()
	}
	var customPaths []string
	if opts.IOC != nil {
		customPaths = opts.IOC.Paths
	}
	// Probe pod runs with HostPID: true and HostNetwork: true, so container /proc directly
	// exposes the host PID & network namespaces while /host exposes the host root filesystem.
	staticScript := []string{"/bin/sh", "-c", buildCollectorScript("/host", true, customPaths)}

	results := make([]RuntimeTargetResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, opts.Concurrency)

	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t nodeTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = RuntimeTargetResult{
					Cluster:        t.cluster,
					TargetType:     "Node",
					Name:           t.nodeName,
					NodeName:       t.nodeName,
					CollectionMode: "node-" + mode,
					Status:         "Error",
					Error:          ctx.Err().Error(),
				}
				return
			}

			start := time.Now()
			timeout := opts.PerNodeTimeout
			if mode == "ebpf" && timeout < ebpfDur+25*time.Second {
				timeout = ebpfDur + 25*time.Second
			}
			nctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			// Fetch Pods scheduled on this node for client-side metadata enrichment (probe pod has NO SA token!)
			nodePods := fetchNodePodsForEnrichment(nctx, t.client, t.nodeName)

			res := RuntimeTargetResult{
				Cluster:        t.cluster,
				TargetType:     "Node",
				Name:           t.nodeName,
				NodeName:       t.nodeName,
				CollectionMode: "node-static",
			}

			runStaticFallback := func(reason string) {
				if reason != "" {
					res.DegradationReason = reason
					res.CollectionMode = "node-static (fallback)"
				} else {
					res.CollectionMode = "node-static"
				}
				stdout, err := t.client.RunNodeProbePodWithOptions(nctx, k8s.NodeProbePodOptions{
					NodeName:       t.nodeName,
					ProbeNamespace: opts.ProbeNamespace,
					ProbeImage:     opts.ProbeImage,
					Mode:           "static",
					Command:        staticScript,
					PollInterval:   opts.PollInterval,
				})
				res.DurationMs = time.Since(start).Milliseconds()
				if err != nil {
					res.Status = "Error"
					res.Error = truncateEvidence(err.Error(), 160)
					return
				}
				parsed := ParseCollectorOutputFull(stdout)
				res.Processes = parsed.Processes
				res.Connections = parsed.Connections
				res.Files = parsed.Files
				res.FileHashes = parsed.FileHashes
				res.Persistence = parsed.Persistence
				res.KernelModules = parsed.KernelModules
				EnrichNodeResultWithPods(&res, nodePods)
				res.Alerts = EvaluateRuntimeArtifactsWithPack(&res, opts.IOC, opts.RuntimePack)
				if len(res.Alerts) > 0 {
					res.Status = fmt.Sprintf("ALERTS (%d)", len(res.Alerts))
				} else if res.DegradationReason != "" {
					res.Status = "OK (static fallback)"
				} else {
					res.Status = "OK"
				}
			}

			handleEBPFFailure := func(reason string) {
				if opts.StrictEBPF {
					res.CollectionMode = "node-ebpf"
					res.DegradationReason = reason
					res.DurationMs = time.Since(start).Milliseconds()
					res.Status = "Error"
					res.Error = truncateEvidence("strict eBPF mode failed: "+reason, 200)
					return
				}
				if !opts.AllowPrivilegedFallback {
					res.CollectionMode = "node-ebpf"
					res.DegradationReason = reason
					res.DurationMs = time.Since(start).Milliseconds()
					res.Status = "Error"
					res.Error = truncateEvidence("eBPF probe failed (refusing silent escalation to privileged static probe; pass --allow-privileged-fallback or --node-mode=static): "+reason, 220)
					return
				}
				runStaticFallback(reason)
			}

			if mode == "ebpf" {
				// Step 1: Kernel version preflight (>= 5.8 required for CO-RE BTF + CAP_BPF)
				if ok, reason := CheckEBPFKernelSupport(t.kernelVersion); !ok {
					handleEBPFFailure(reason)
					results[idx] = res
					return
				}

				// Step 2: Launch least-privilege CO-RE eBPF collector probe pod for short observation window
				ebpfArgs := []string{
					"--duration", ebpfDur.String(),
					"--events", "exec,tcp,dns,open",
				}
				stdout, err := t.client.RunNodeProbePodWithOptions(nctx, k8s.NodeProbePodOptions{
					NodeName:       t.nodeName,
					ProbeNamespace: opts.ProbeNamespace,
					ProbeImage:     ebpfImg,
					Mode:           "ebpf",
					Args:           ebpfArgs,
					MaxLogBytes:    2 * 1024 * 1024,
					PollInterval:   opts.PollInterval,
				})
				if err != nil {
					if errors.Is(err, k8s.ErrReadOnly) {
						res.CollectionMode = "node-ebpf"
						res.DurationMs = time.Since(start).Milliseconds()
						res.Status = "Error"
						res.Error = truncateEvidence(err.Error(), 180)
						results[idx] = res
						return
					}
					handleEBPFFailure("eBPF probe execution failed: " + err.Error())
					results[idx] = res
					return
				}

				events, btfErr, ebpfWarns := ParseEBPFStreamWithWarnings(stdout)
				if btfErr != "" {
					handleEBPFFailure(btfErr)
					results[idx] = res
					return
				}

				res.CollectionMode = "node-ebpf"
				res.DurationMs = time.Since(start).Milliseconds()
				if len(ebpfWarns) > 0 {
					res.DegradationReason = strings.Join(ebpfWarns, "; ")
				}
				ApplyEBPFEventsToResult(&res, events, nodePods)
				res.Alerts = EvaluateRuntimeArtifactsWithPack(&res, opts.IOC, opts.RuntimePack)
				if len(res.Alerts) > 0 {
					res.Status = fmt.Sprintf("ALERTS (%d) [eBPF]", len(res.Alerts))
				} else if len(ebpfWarns) > 0 {
					res.Status = fmt.Sprintf("OK [eBPF fallback %d ev]", len(events))
				} else {
					res.Status = fmt.Sprintf("OK [eBPF %d ev]", len(events))
				}
				results[idx] = res
				return
			}

			runStaticFallback("")
			results[idx] = res
		}(i, tgt)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if len(results[i].Alerts) != len(results[j].Alerts) {
			return len(results[i].Alerts) > len(results[j].Alerts)
		}
		return results[i].Name < results[j].Name
	})
	return results
}
