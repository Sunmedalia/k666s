package rbac

import (
	"fmt"
	"sort"
	"strings"
)

// ChokePoint identifies a high-leverage actionable bottleneck node/resource where a single
// remediation severs multiple multi-hop attack paths simultaneously.
type ChokePoint struct {
	Rank                  int              `json:"rank"`
	Node                  *GraphNode       `json:"node"`
	CoveredPaths          int              `json:"coveredPaths"`
	TotalPaths            int              `json:"totalPaths"`
	CoveragePct           float64          `json:"coveragePct"`
	IncrementalCuts       int              `json:"incrementalCuts"`
	CumulativeCoveragePct float64          `json:"cumulativeCoveragePct"`
	SeveredEntries        int              `json:"severedEntries"`
	ReachableSinks        []string         `json:"reachableSinks"`
	PathIDs               []string         `json:"pathIds"`
	Remediation           *RemediationPlan `json:"remediation,omitempty"`
}

// ComputeChokePoints runs single-point blast-radius coverage analysis followed by Greedy Minimum
// Hitting Set (Min-Cut Top-K) selection over actionable governance entities (Bindings, Roles,
// Aggregated child ClusterRoles, ServiceAccounts, and Workloads/Pods).
func ComputeChokePoints(g *AttackGraph, paths []*AttackPath, topK int) []*ChokePoint {
	if g == nil || len(paths) == 0 {
		return nil
	}
	if topK <= 0 {
		topK = 10
	}

	// Collect all paths touching each actionable candidate node.
	type candInfo struct {
		node        *GraphNode
		pathIndices map[int]bool
		sinks       map[string]bool
		maxScore    int
	}
	cands := make(map[string]*candInfo)

	// Map each entrypoint to all path indices originating from it (for SeveredEntries computation).
	entryPaths := make(map[string][]int)
	for pi, p := range paths {
		if p == nil || p.Entry == nil {
			continue
		}
		entryPaths[p.Entry.ID] = append(entryPaths[p.Entry.ID], pi)

		seenInPath := make(map[string]bool)
		for _, n := range p.Nodes {
			if n == nil || seenInPath[n.ID] {
				continue
			}
			if !isActionableCutCandidate(n) {
				continue
			}
			seenInPath[n.ID] = true
			ci := cands[n.ID]
			if ci == nil {
				ci = &candInfo{
					node:        n,
					pathIndices: make(map[int]bool),
					sinks:       make(map[string]bool),
				}
				cands[n.ID] = ci
			}
			ci.pathIndices[pi] = true
			if p.Sink != nil {
				ci.sinks[p.Sink.ID] = true
			}
			if p.Score > ci.maxScore {
				ci.maxScore = p.Score
			}
		}

		// Also include contributing aggregated child ClusterRoles when an attack edge came via aggregation!
		for _, e := range p.Edges {
			if strings.Contains(e.Evidence, "[Aggregated<-") {
				for _, childName := range extractAggregatedChildren(e.Evidence) {
					childID := fmt.Sprintf("role:*/ClusterRole/%s", childName)
					childNode := g.Nodes[childID]
					if childNode == nil || seenInPath[childID] || !isActionableCutCandidate(childNode) {
						continue
					}
					seenInPath[childID] = true
					ci := cands[childID]
					if ci == nil {
						ci = &candInfo{
							node:        childNode,
							pathIndices: make(map[int]bool),
							sinks:       make(map[string]bool),
						}
						cands[childID] = ci
					}
					ci.pathIndices[pi] = true
					if p.Sink != nil {
						ci.sinks[p.Sink.ID] = true
					}
					if p.Score > ci.maxScore {
						ci.maxScore = p.Score
					}
				}
			}
		}
	}

	if len(cands) == 0 {
		return nil
	}

	// Precompute SeveredEntries for every candidate (how many entrypoints have 100% of their paths cut).
	severedCount := make(map[string]int, len(cands))
	for id, ci := range cands {
		sev := 0
		for _, pIdxs := range entryPaths {
			allCut := true
			for _, pi := range pIdxs {
				if !ci.pathIndices[pi] {
					allCut = false
					break
				}
			}
			if allCut {
				sev++
			}
		}
		severedCount[id] = sev
	}

	// Greedy Minimum Hitting Set (Min-Cut Top-K)
	remaining := make(map[int]bool, len(paths))
	for i := range paths {
		remaining[i] = true
	}
	used := make(map[string]bool)
	totalPaths := len(paths)
	cumCovered := 0

	var result []*ChokePoint
	for rank := 1; rank <= topK && len(remaining) > 0; rank++ {
		var bestID string
		bestInc := 0
		bestPri := 999
		bestSev := -1
		bestScore := -1

		for id, ci := range cands {
			if used[id] {
				continue
			}
			inc := 0
			for pi := range ci.pathIndices {
				if remaining[pi] {
					inc++
				}
			}
			if inc == 0 {
				continue
			}
			pri := cutCandidatePriority(ci.node)
			sev := severedCount[id]

			better := false
			switch {
			case inc != bestInc:
				better = inc > bestInc
			case pri != bestPri:
				better = pri < bestPri // prefer Bindings > Roles > SAs > Workloads
			case sev != bestSev:
				better = sev > bestSev
			case ci.maxScore != bestScore:
				better = ci.maxScore > bestScore
			default:
				better = id < bestID
			}
			if better {
				bestID = id
				bestInc = inc
				bestPri = pri
				bestSev = sev
				bestScore = ci.maxScore
			}
		}
		if bestID == "" {
			break
		}

		used[bestID] = true
		ci := cands[bestID]
		for pi := range ci.pathIndices {
			if remaining[pi] {
				delete(remaining, pi)
				cumCovered++
			}
		}

		var sinks []string
		for s := range ci.sinks {
			sinks = append(sinks, s)
		}
		sort.Strings(sinks)

		var pIDs []string
		for pi := range ci.pathIndices {
			pIDs = append(pIDs, paths[pi].ID)
		}
		sort.Strings(pIDs)

		cp := &ChokePoint{
			Rank:                  rank,
			Node:                  ci.node,
			CoveredPaths:          len(ci.pathIndices),
			TotalPaths:            totalPaths,
			CoveragePct:           float64(len(ci.pathIndices)) * 100.0 / float64(totalPaths),
			IncrementalCuts:       bestInc,
			CumulativeCoveragePct: float64(cumCovered) * 100.0 / float64(totalPaths),
			SeveredEntries:        severedCount[bestID],
			ReachableSinks:        sinks,
			PathIDs:               pIDs,
		}
		cp.Remediation = SynthesizeRemediation(g, cp, paths)
		result = append(result, cp)
	}

	// Annotate each AttackPath with its highest-ranking ChokePoint for UI/CLI clarity.
	for _, cp := range result {
		for _, p := range paths {
			if p.ChokePointID == "" && p.ContainsNode(cp.Node.ID) {
				p.ChokePointID = cp.Node.ID
				p.ChokePointLabel = cp.Node.DisplayName()
			}
		}
	}

	return result
}

func isActionableCutCandidate(n *GraphNode) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case NodeBinding, NodeRole, NodeServiceAccount, NodeWorkload, NodePod:
		// Never suggest modifying immutable Kubernetes system: cluster-admin ClusterRole itself
		if n.Kind == NodeRole && n.Name == "cluster-admin" {
			return false
		}
		return true
	default:
		return false
	}
}

// Lower number = preferred cut target when covering the same number of paths.
// Cutting a Binding or Aggregated child Role is far less disruptive than altering a Workload.
func cutCandidatePriority(n *GraphNode) int {
	switch n.Kind {
	case NodeBinding:
		return 1
	case NodeRole:
		if n.Metadata != nil && n.Metadata["aggregatesInto"] != nil {
			return 1
		}
		return 2
	case NodeServiceAccount:
		return 3
	case NodeWorkload, NodePod:
		return 4
	default:
		return 9
	}
}

func extractAggregatedChildren(evidence string) []string {
	idx := strings.Index(evidence, "[Aggregated<-")
	if idx < 0 {
		return nil
	}
	rest := evidence[idx+len("[Aggregated<-"):]
	end := strings.Index(rest, "]")
	if end < 0 {
		return nil
	}
	raw := rest[:end]
	var out []string
	for _, part := range strings.Split(raw, "->") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = appendUniqueStr(out, p)
		}
	}
	return out
}
