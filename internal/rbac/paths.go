package rbac

import (
	"container/heap"
	"fmt"
	"sort"
	"strings"
)

// PathStep represents one directed hop along a multi-hop AttackPath.
type PathStep struct {
	FromNode *GraphNode `json:"from"`
	Edge     *GraphEdge `json:"edge"`
	ToNode   *GraphNode `json:"to"`
}

// AttackPath is a complete acyclic escalation chain from a foothold Entrypoint to a critical Sink.
type AttackPath struct {
	ID              string      `json:"id"`
	Cluster         string      `json:"cluster,omitempty"`
	Entry           *GraphNode  `json:"entry"`
	Sink            *GraphNode  `json:"sink"`
	Nodes           []*GraphNode `json:"nodes"`
	Edges           []*GraphEdge `json:"edges"`
	Steps           []PathStep  `json:"steps"`
	TotalWeight     int         `json:"totalWeight"`
	AttackHops      int         `json:"attackHops"` // number of edges with Weight > 0
	Score           int         `json:"score"`      // 0-100 risk score
	Severity        Severity    `json:"severity"`
	KeyPrimitives   []string    `json:"keyPrimitives"` // ordered RuleIDs / edge kinds
	MITRETechniques []string    `json:"mitreTechniques,omitempty"`
	Summary         string      `json:"summary"`
	ChokePointID    string      `json:"chokePointId,omitempty"`
	ChokePointLabel string      `json:"chokePointLabel,omitempty"`
}

// ContainsNode reports whether nodeID appears anywhere along the path.
func (p *AttackPath) ContainsNode(nodeID string) bool {
	for _, n := range p.Nodes {
		if n != nil && n.ID == nodeID {
			return true
		}
	}
	return false
}

// Signature returns a canonical fingerprint for path deduplication and Snapshot Diff comparisons.
func (p *AttackPath) Signature() string {
	if p == nil || len(p.Nodes) == 0 {
		return ""
	}
	parts := make([]string, 0, len(p.Nodes))
	for _, n := range p.Nodes {
		parts = append(parts, n.ID)
	}
	return strings.Join(parts, "->")
}

// PathQueryOptions configures multi-hop attack path discovery on an AttackGraph.
type PathQueryOptions struct {
	From            string   // "", "all", "external", "workloads", or a specific node ID / pod name / SA name
	ToSink          string   // "", "all", or sink suffix/id like "cluster-admin" or "sink:cluster-admin"
	MaxDepth        int      // max attack hops (weight > 0); default 6
	MaxPathsPerPair int      // K paths per (entry, sink); default 2 (capped at 3)
	MaxTotalPaths   int      // overall cap to keep UI/CLI crisp; default 200
	MinSeverity     Severity // filter out paths weaker than MinSeverity; default SeverityLow
	IncludeSystem   bool     // include system namespaces/subjects as entrypoints
}

// FindAttackPaths executes backward reachability pruning from Sinks followed by weighted Dijkstra
// shortest paths and bounded acyclic K-shortest path search.
func FindAttackPaths(g *AttackGraph, opts PathQueryOptions) []*AttackPath {
	if g == nil || len(g.Nodes) == 0 {
		return nil
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 6
	}
	if opts.MaxPathsPerPair <= 0 {
		opts.MaxPathsPerPair = 2
	}
	if opts.MaxPathsPerPair > 3 {
		opts.MaxPathsPerPair = 3
	}
	if opts.MaxTotalPaths <= 0 {
		opts.MaxTotalPaths = 200
	}

	targetSinks := resolveTargetSinks(g, opts.ToSink)
	if len(targetSinks) == 0 {
		return nil
	}
	targetSinkSet := make(map[string]bool, len(targetSinks))
	for _, s := range targetSinks {
		targetSinkSet[s] = true
	}

	// Step 1: O(V+E) Backward BFS from target sinks to prune dead-end subgraphs (10x+ speedup).
	canReachSink := backwardReachable(g, targetSinks)
	if len(canReachSink) == 0 {
		return nil
	}

	// Step 2: Select Entrypoints matching From filter.
	entries := selectEntrypoints(g, opts.From, opts.IncludeSystem, canReachSink)
	if len(entries) == 0 {
		return nil
	}

	rawEdgeLimit := opts.MaxDepth*2 + 6
	var allPaths []*AttackPath
	seenSig := make(map[string]bool)

	for _, entryID := range entries {
		// Step 3a: Weighted Dijkstra from entryID -> all reachable target sinks (strictly lowest weight first!)
		shortest := dijkstraToSinks(g, entryID, targetSinkSet, canReachSink, opts.MaxDepth, rawEdgeLimit)
		for _, sinkID := range targetSinks {
			edgePath, ok := shortest[sinkID]
			if !ok || len(edgePath) == 0 {
				continue
			}
			ap := buildAttackPath(g, entryID, sinkID, edgePath)
			if ap == nil {
				continue
			}
			if opts.MinSeverity != SeverityUnset && ap.Severity > opts.MinSeverity {
				continue
			}
			sig := ap.Signature()
			if !seenSig[sig] {
				seenSig[sig] = true
				allPaths = append(allPaths, ap)
			}

			// Step 3b: Optional K-shortest alternative acyclic paths by banning each actionable middle edge (Yen-lite)
			if opts.MaxPathsPerPair > 1 {
				foundForPair := 1
				for i := 0; i < len(edgePath) && foundForPair < opts.MaxPathsPerPair; i++ {
					bannedEdge := edgePath[i]
					if bannedEdge.Immutable || bannedEdge.Weight == 0 {
						continue
					}
					altEdges, altOK := dijkstraToSingleSink(g, entryID, sinkID, canReachSink, opts.MaxDepth, rawEdgeLimit, bannedEdge.ID)
					if !altOK || len(altEdges) == 0 {
						continue
					}
					altAP := buildAttackPath(g, entryID, sinkID, altEdges)
					if altAP == nil {
						continue
					}
					if opts.MinSeverity != SeverityUnset && altAP.Severity > opts.MinSeverity {
						continue
					}
					altSig := altAP.Signature()
					if !seenSig[altSig] {
						seenSig[altSig] = true
						allPaths = append(allPaths, altAP)
						foundForPair++
					}
				}
			}
		}
	}

	sort.SliceStable(allPaths, func(i, j int) bool {
		if allPaths[i].Severity != allPaths[j].Severity {
			return allPaths[i].Severity < allPaths[j].Severity
		}
		if allPaths[i].Score != allPaths[j].Score {
			return allPaths[i].Score > allPaths[j].Score
		}
		if allPaths[i].TotalWeight != allPaths[j].TotalWeight {
			return allPaths[i].TotalWeight < allPaths[j].TotalWeight
		}
		if allPaths[i].AttackHops != allPaths[j].AttackHops {
			return allPaths[i].AttackHops < allPaths[j].AttackHops
		}
		return allPaths[i].Signature() < allPaths[j].Signature()
	})

	if len(allPaths) > opts.MaxTotalPaths {
		allPaths = allPaths[:opts.MaxTotalPaths]
	}
	for i, p := range allPaths {
		p.ID = fmt.Sprintf("PATH-%03d", i+1)
	}
	return allPaths
}

// BlastRadius summarizes all Sinks and compromised identities reachable from a single foothold.
type BlastRadius struct {
	Foothold       *GraphNode    `json:"foothold"`
	ReachableSinks []string      `json:"reachableSinks"`
	CompromisedSAs []string      `json:"compromisedSAs"`
	Paths          []*AttackPath `json:"paths"`
}

// ComputeBlastRadius calculates the compromise blast radius starting from a single Pod, Workload, SA, or Subject.
func ComputeBlastRadius(g *AttackGraph, foothold string, maxDepth int) *BlastRadius {
	if g == nil || strings.TrimSpace(foothold) == "" {
		return nil
	}
	if maxDepth <= 0 {
		maxDepth = 6
	}
	resolved := resolveFootholdNodes(g, foothold)
	if len(resolved) == 0 {
		return nil
	}
	startID := resolved[0]
	br := &BlastRadius{
		Foothold: g.Nodes[startID],
		Paths: FindAttackPaths(g, PathQueryOptions{
			From:            startID,
			MaxDepth:        maxDepth,
			MaxPathsPerPair: 2,
			IncludeSystem:   true,
		}),
	}

	sinkSet := make(map[string]bool)
	saSet := make(map[string]bool)
	for _, p := range br.Paths {
		if p.Sink != nil {
			sinkSet[p.Sink.ID] = true
		}
		for _, n := range p.Nodes {
			if n.Kind == NodeServiceAccount && n.ID != startID {
				saSet[n.Namespace+"/"+n.Name] = true
			}
		}
	}
	for s := range sinkSet {
		br.ReachableSinks = append(br.ReachableSinks, s)
	}
	sort.Strings(br.ReachableSinks)
	for sa := range saSet {
		br.CompromisedSAs = append(br.CompromisedSAs, sa)
	}
	sort.Strings(br.CompromisedSAs)
	return br
}

// BuildChainReachability summarizes per-node minimum sink weights and path counts from discovered AttackPaths
// for feeding into ScoreSubjectsAndWorkloads.
func BuildChainReachability(paths []*AttackPath) *ChainReachability {
	cr := &ChainReachability{
		NodeSinks:     make(map[string]map[string]int),
		NodePathCount: make(map[string]int),
	}
	for _, p := range paths {
		if p == nil || p.Sink == nil {
			continue
		}
		sinkID := p.Sink.ID
		for _, n := range p.Nodes {
			if n == nil || n.Kind == NodeSink {
				continue
			}
			cr.NodePathCount[n.ID]++
			if cr.NodeSinks[n.ID] == nil {
				cr.NodeSinks[n.ID] = make(map[string]int)
			}
			if prev, ok := cr.NodeSinks[n.ID][sinkID]; !ok || p.TotalWeight < prev {
				cr.NodeSinks[n.ID][sinkID] = p.TotalWeight
			}
		}
	}
	return cr
}

func resolveTargetSinks(g *AttackGraph, toFilter string) []string {
	tf := strings.ToLower(strings.TrimSpace(toFilter))
	if tf == "" || tf == "all" || tf == "*" {
		var out []string
		for _, s := range AllSinks {
			if g.Nodes[s] != nil {
				out = append(out, s)
			}
		}
		return out
	}
	if !strings.HasPrefix(tf, "sink:") {
		tf = "sink:" + tf
	}
	if g.Nodes[tf] != nil {
		return []string{tf}
	}
	var out []string
	for _, s := range AllSinks {
		if strings.Contains(s, strings.TrimPrefix(tf, "sink:")) && g.Nodes[s] != nil {
			out = append(out, s)
		}
	}
	return out
}

func backwardReachable(g *AttackGraph, sinks []string) map[string]bool {
	visited := make(map[string]bool, len(sinks)*8)
	queue := make([]string, 0, len(sinks)*8)
	for _, s := range sinks {
		if g.Nodes[s] != nil && !visited[s] {
			visited[s] = true
			queue = append(queue, s)
		}
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for _, e := range g.InEdges[cur] {
			if !visited[e.From] {
				visited[e.From] = true
				queue = append(queue, e.From)
			}
		}
	}
	return visited
}

func selectEntrypoints(g *AttackGraph, fromFilter string, includeSystem bool, canReach map[string]bool) []string {
	ff := strings.TrimSpace(fromFilter)
	lower := strings.ToLower(ff)

	// Explicit foothold filter (e.g. "pod:prod/web-0", "sa:prod/ci", "wl:prod/deployments/api")
	if ff != "" && lower != "all" && lower != "external" && lower != "workloads" {
		cands := resolveFootholdNodes(g, ff)
		var out []string
		for _, id := range cands {
			if canReach[id] {
				out = append(out, id)
			}
		}
		sort.Strings(out)
		return out
	}

	// Track which workloads are already exposed externally and which SAs are already mounted by non-system workloads
	exposedWL := make(map[string]bool)
	mountedSA := make(map[string]bool)
	for _, edges := range g.OutEdges {
		for _, e := range edges {
			if e.Kind == EdgeExposes {
				exposedWL[e.To] = true
			}
			if e.Kind == EdgeMountsToken {
				fromN := g.Nodes[e.From]
				if fromN != nil && (includeSystem || !fromN.IsSystem) {
					mountedSA[e.To] = true
				}
			}
		}
	}

	var entries []string
	for id, n := range g.Nodes {
		if !canReach[id] || n.Kind == NodeSink || n.Kind == NodeBinding || n.Kind == NodeRole || n.Kind == NodeNode || n.Kind == NodeNamespace {
			continue
		}
		if !includeSystem && n.IsSystem {
			continue
		}
		switch lower {
		case "external":
			if n.Kind == NodeExternalEntry {
				entries = append(entries, id)
			}
		case "workloads":
			if n.Kind == NodeWorkload || n.Kind == NodePod {
				entries = append(entries, id)
			}
		default: // "" or "all"
			switch n.Kind {
			case NodeExternalEntry:
				entries = append(entries, id)
			case NodeWorkload, NodePod:
				if !exposedWL[id] {
					entries = append(entries, id)
				}
			case NodeServiceAccount:
				if !mountedSA[id] {
					entries = append(entries, id)
				}
			case NodeSubject:
				// Include Users and directly bound Groups (e.g. system:authenticated)
				entries = append(entries, id)
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func resolveFootholdNodes(g *AttackGraph, raw string) []string {
	q := strings.TrimSpace(raw)
	if g.Nodes[q] != nil {
		return []string{q}
	}
	low := strings.ToLower(q)
	if g.Nodes[low] != nil {
		return []string{low}
	}
	// Support "pod:ns/pod-name" matching a deduplicated Workload's SamplePods or prefix
	if strings.HasPrefix(low, "pod:") {
		target := strings.TrimPrefix(q, "pod:")
		parts := strings.SplitN(target, "/", 2)
		if len(parts) == 2 {
			ns, podName := parts[0], parts[1]
			for id, n := range g.Nodes {
				if n.Namespace != ns {
					continue
				}
				if n.Kind == NodePod && n.Name == podName {
					return []string{id}
				}
				if n.Kind == NodeWorkload {
					for _, sp := range n.SamplePods {
						if sp == podName {
							return []string{id}
						}
					}
					if strings.HasPrefix(podName, n.Name+"-") {
						return []string{id}
					}
				}
			}
		}
	}
	// Support "SA:ns/name" -> "sa:ns/name"
	if strings.HasPrefix(low, "sa:") {
		cand := "sa:" + q[3:]
		if g.Nodes[cand] != nil {
			return []string{cand}
		}
	}
	// Fallback substring match on node ID or DisplayName
	var matches []string
	for id, n := range g.Nodes {
		if strings.Contains(strings.ToLower(id), low) || strings.Contains(strings.ToLower(n.DisplayName()), low) {
			if n.Kind != NodeSink && n.Kind != NodeBinding && n.Kind != NodeRole {
				matches = append(matches, id)
			}
		}
	}
	sort.Strings(matches)
	return matches
}

// Dijkstra priority queue item
type pqItem struct {
	nodeID      string
	weight      int
	attackHops  int
	rawEdges    int
	pathEdges   []*GraphEdge
}

type pathPQ []*pqItem

func (p pathPQ) Len() int { return len(p) }
func (p pathPQ) Less(i, j int) bool {
	if p[i].weight != p[j].weight {
		return p[i].weight < p[j].weight
	}
	if p[i].attackHops != p[j].attackHops {
		return p[i].attackHops < p[j].attackHops
	}
	if p[i].rawEdges != p[j].rawEdges {
		return p[i].rawEdges < p[j].rawEdges
	}
	return p[i].nodeID < p[j].nodeID
}
func (p pathPQ) Swap(i, j int)       { p[i], p[j] = p[j], p[i] }
func (p *pathPQ) Push(x any)         { *p = append(*p, x.(*pqItem)) }
func (p *pathPQ) Pop() any {
	old := *p
	n := len(old)
	item := old[n-1]
	*p = old[:n-1]
	return item
}

func dijkstraToSinks(g *AttackGraph, startID string, targetSinks, canReach map[string]bool, maxAttackHops, maxRawEdges int) map[string][]*GraphEdge {
	bestWeight := make(map[string]int, 64)
	bestWeight[startID] = 0
	found := make(map[string][]*GraphEdge)

	pq := &pathPQ{{nodeID: startID, weight: 0}}
	heap.Init(pq)

	for pq.Len() > 0 {
		cur := heap.Pop(pq).(*pqItem)
		if prev, ok := bestWeight[cur.nodeID]; ok && cur.weight > prev {
			continue
		}
		if targetSinks[cur.nodeID] {
			if _, already := found[cur.nodeID]; !already {
				found[cur.nodeID] = cur.pathEdges
				if len(found) == len(targetSinks) {
					break
				}
			}
			// Allow SinkAdmissionBackdoor -> SinkClusterAdmin continuation!
			if cur.nodeID != SinkAdmissionBackdoor {
				continue
			}
		}
		if cur.rawEdges >= maxRawEdges {
			continue
		}
		for _, e := range g.OutEdges[cur.nodeID] {
			if !canReach[e.To] {
				continue
			}
			nextHops := cur.attackHops
			if e.Weight > 0 {
				nextHops++
			}
			if nextHops > maxAttackHops {
				continue
			}
			// Prevent simple-path cycles
			if edgePathVisits(cur.pathEdges, startID, e.To) {
				continue
			}
			nw := cur.weight + e.Weight
			if prev, ok := bestWeight[e.To]; !ok || nw < prev {
				bestWeight[e.To] = nw
				nextEdges := make([]*GraphEdge, len(cur.pathEdges)+1)
				copy(nextEdges, cur.pathEdges)
				nextEdges[len(cur.pathEdges)] = e
				heap.Push(pq, &pqItem{
					nodeID:     e.To,
					weight:     nw,
					attackHops: nextHops,
					rawEdges:   cur.rawEdges + 1,
					pathEdges:  nextEdges,
				})
			}
		}
	}
	return found
}

func dijkstraToSingleSink(g *AttackGraph, startID, sinkID string, canReach map[string]bool, maxAttackHops, maxRawEdges int, bannedEdgeID string) ([]*GraphEdge, bool) {
	bestWeight := make(map[string]int, 64)
	bestWeight[startID] = 0

	pq := &pathPQ{{nodeID: startID, weight: 0}}
	heap.Init(pq)

	for pq.Len() > 0 {
		cur := heap.Pop(pq).(*pqItem)
		if prev, ok := bestWeight[cur.nodeID]; ok && cur.weight > prev {
			continue
		}
		if cur.nodeID == sinkID {
			return cur.pathEdges, true
		}
		if cur.rawEdges >= maxRawEdges {
			continue
		}
		for _, e := range g.OutEdges[cur.nodeID] {
			if e.ID == bannedEdgeID || !canReach[e.To] {
				continue
			}
			nextHops := cur.attackHops
			if e.Weight > 0 {
				nextHops++
			}
			if nextHops > maxAttackHops {
				continue
			}
			if edgePathVisits(cur.pathEdges, startID, e.To) {
				continue
			}
			nw := cur.weight + e.Weight
			if prev, ok := bestWeight[e.To]; !ok || nw < prev {
				bestWeight[e.To] = nw
				nextEdges := make([]*GraphEdge, len(cur.pathEdges)+1)
				copy(nextEdges, cur.pathEdges)
				nextEdges[len(cur.pathEdges)] = e
				heap.Push(pq, &pqItem{
					nodeID:     e.To,
					weight:     nw,
					attackHops: nextHops,
					rawEdges:   cur.rawEdges + 1,
					pathEdges:  nextEdges,
				})
			}
		}
	}
	return nil, false
}

func edgePathVisits(edges []*GraphEdge, startID, candidate string) bool {
	if candidate == startID {
		return true
	}
	for _, e := range edges {
		if e.To == candidate {
			return true
		}
	}
	return false
}

func buildAttackPath(g *AttackGraph, entryID, sinkID string, edges []*GraphEdge) *AttackPath {
	entryNode := g.Nodes[entryID]
	sinkNode := g.Nodes[sinkID]
	if entryNode == nil || sinkNode == nil || len(edges) == 0 {
		return nil
	}

	nodes := make([]*GraphNode, 0, len(edges)+1)
	nodes = append(nodes, entryNode)
	steps := make([]PathStep, 0, len(edges))

	totalW := 0
	attackHops := 0
	var primitives []string
	var mitres []string
	hasPSAMitigation := false

	for _, e := range edges {
		fromN := g.Nodes[e.From]
		toN := g.Nodes[e.To]
		if fromN == nil || toN == nil {
			return nil
		}
		nodes = append(nodes, toN)
		steps = append(steps, PathStep{FromNode: fromN, Edge: e, ToNode: toN})
		totalW += e.Weight
		if e.Weight > 0 {
			attackHops++
		}
		if e.RuleID != "" {
			primitives = appendUniqueStr(primitives, fmt.Sprintf("%s(%s)", e.RuleID, e.Kind))
		}
		if e.MITRE != "" {
			mitres = appendUniqueStr(mitres, e.MITRE)
		}
		if strings.Contains(e.Evidence, "PSA Restricted") {
			hasPSAMitigation = true
		}
	}

	score, sev := scoreAttackPath(entryNode, sinkNode, totalW, attackHops, hasPSAMitigation)
	summary := fmt.Sprintf("%s -> %s (%d hops, w=%d)", entryNode.DisplayName(), sinkNode.ID, attackHops, totalW)
	if len(primitives) > 0 {
		summary += " via " + strings.Join(primitives, " -> ")
	}

	return &AttackPath{
		Cluster:         g.ClusterName,
		Entry:           entryNode,
		Sink:            sinkNode,
		Nodes:           nodes,
		Edges:           edges,
		Steps:           steps,
		TotalWeight:     totalW,
		AttackHops:      attackHops,
		Score:           score,
		Severity:        sev,
		KeyPrimitives:   primitives,
		MITRETechniques: mitres,
		Summary:         summary,
	}
}

func scoreAttackPath(entry, sink *GraphNode, totalWeight, attackHops int, psaMitigated bool) (int, Severity) {
	base := 78
	switch sink.ID {
	case SinkClusterAdmin:
		base = 96
	case SinkAdmissionBackdoor:
		base = 93
	case SinkNodeEscape:
		base = 90
	case SinkCredentialTheft:
		base = 82
	case SinkCloudIAM:
		base = 78
	}

	score := base
	if entry != nil && entry.Kind == NodeExternalEntry {
		score += 4
	}
	// Weight penalty: easier/shorter paths stay near top
	if totalWeight > 2 {
		score -= (totalWeight - 2) * 3
	}
	if attackHops > 4 {
		score -= (attackHops - 4) * 2
	}
	if psaMitigated {
		score -= 18
	}
	if score > 100 {
		score = 100
	}
	if score < 15 {
		score = 15
	}

	sev := SeverityMedium
	switch {
	case score >= 82:
		sev = SeverityCritical
	case score >= 62:
		sev = SeverityHigh
	case score >= 40:
		sev = SeverityMedium
	default:
		sev = SeverityLow
	}
	// PSA mitigated node-escape should cap at Medium
	if psaMitigated && sink.ID == SinkNodeEscape && sev < SeverityMedium {
		sev = SeverityMedium
	}
	return score, sev
}
