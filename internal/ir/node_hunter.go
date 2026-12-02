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

// NodeHuntOptions configures Tier 2 opt-in ephemeral host-probe execution across Nodes.
type NodeHuntOptions struct {
	NodeNames      []string
	ProbeNamespace string
	ProbeImage     string
	IOC            *IOCQuery
	Concurrency    int
	PerNodeTimeout time.Duration
}

type nodeTarget struct {
	cluster  string
	client   *k8s.Client
	nodeName string
}

// HuntNodesDeep runs opt-in read-only /host probe pods across target Nodes in parallel,
// collecting host /proc processes, TCP sockets, static pod manifests, and persistence artifacts.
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
		opts.ProbeNamespace = "kube-system"
	}
	if opts.ProbeImage == "" {
		opts.ProbeImage = "busybox:1.36"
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
			targets = append(targets, nodeTarget{cluster: cluster, client: cl, nodeName: n.Name})
			mu.Unlock()
		}
		return nil
	})

	if len(targets) == 0 {
		return nil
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
	script := []string{"/bin/sh", "-c", buildCollectorScript("/host", true, customPaths)}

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
					Cluster:    t.cluster,
					TargetType: "Node",
					Name:       t.nodeName,
					NodeName:   t.nodeName,
					Status:     "Error",
					Error:      ctx.Err().Error(),
				}
				return
			}

			start := time.Now()
			nctx, cancel := context.WithTimeout(ctx, opts.PerNodeTimeout)
			defer cancel()

			stdout, err := t.client.RunNodeProbePod(nctx, t.nodeName, opts.ProbeNamespace, opts.ProbeImage, script)
			res := RuntimeTargetResult{
				Cluster:    t.cluster,
				TargetType: "Node",
				Name:       t.nodeName,
				NodeName:   t.nodeName,
				DurationMs: time.Since(start).Milliseconds(),
			}
			if err != nil {
				res.Status = "Error"
				res.Error = truncateEvidence(err.Error(), 160)
				results[idx] = res
				return
			}

			procs, conns, files, persist := ParseCollectorOutput(stdout)
			res.Processes = procs
			res.Connections = conns
			res.Files = files
			res.Persistence = persist
			res.Alerts = EvaluateRuntimeArtifacts(&res, opts.IOC)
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
		return results[i].Name < results[j].Name
	})
	return results
}
