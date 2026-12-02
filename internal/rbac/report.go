package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"k666s/internal/k8s"
)

// AnalyzeOptions configures a complete RBAC governance & multi-hop attack path analysis.
type AnalyzeOptions struct {
	Whitelist       *Whitelist
	From            string
	ToSink          string
	MaxDepth        int
	MaxPathsPerPair int
	MaxTotalPaths   int
	MinSeverity     Severity
	IncludeSystem   bool
	TopChokePoints  int
}

// ClusterSummary summarizes scan stats per cluster in single- or multi-cluster reports.
type ClusterSummary struct {
	Cluster       string `json:"cluster"`
	Nodes         int    `json:"nodes"`
	Pods          int    `json:"pods"`
	GraphNodes    int    `json:"graphNodes"`
	GraphEdges    int    `json:"graphEdges"`
	AttackPaths   int    `json:"attackPaths"`
	CriticalPaths int    `json:"criticalPaths"`
	HighPaths     int    `json:"highPaths"`
	ChokePoints   int    `json:"chokePoints"`
	DurationMs    int64  `json:"durationMs"`
	Error         string `json:"error,omitempty"`
}

// RBACReport is the unified output of the pure-Go RBAC governance & attack path engine.
type RBACReport struct {
	GeneratedAt    time.Time           `json:"generatedAt"`
	ClusterName    string              `json:"clusterName,omitempty"`
	Namespace      string              `json:"namespace"`
	Clusters       []ClusterSummary    `json:"clusters"`
	GraphNodes     int                 `json:"graphNodes"`
	GraphEdges     int                 `json:"graphEdges"`
	Paths          []*AttackPath       `json:"paths"`
	ChokePoints    []*ChokePoint       `json:"chokePoints"`
	SubjectScores  []SubjectRiskScore  `json:"subjectScores"`
	WorkloadScores []WorkloadRiskScore `json:"workloadScores"`
	Warnings       []string            `json:"warnings,omitempty"`
	CriticalPaths  int                 `json:"criticalPaths"`
	HighPaths      int                 `json:"highPaths"`
	MediumPaths    int                 `json:"mediumPaths"`
	LowPaths       int                 `json:"lowPaths"`
	DurationMs     int64               `json:"durationMs"`

	// Live in-memory handles for interactive TUI queries (Who-Can, Matrix, PolicyGen, BlastRadius).
	Graph *AttackGraph `json:"-"`
	Index *IndexedRBAC `json:"-"`
}

// Summary returns a concise English status line for TUI headers and CLI banners.
func (r *RBACReport) Summary() string {
	if r == nil {
		return "No RBAC audit executed yet"
	}
	if len(r.Paths) == 0 {
		return fmt.Sprintf("Clean (%d cluster(s), 0 attack paths, %d graph nodes)", len(r.Clusters), r.GraphNodes)
	}
	return fmt.Sprintf("%d attack path(s) [CRIT:%d HIGH:%d MED:%d] | %d choke point(s) | %dms",
		len(r.Paths), r.CriticalPaths, r.HighPaths, r.MediumPaths, len(r.ChokePoints), r.DurationMs)
}

// ExceedsThreshold reports whether the report contains any attack path at or above threshold.
func (r *RBACReport) ExceedsThreshold(threshold Severity) bool {
	if r == nil {
		return false
	}
	for _, p := range r.Paths {
		if p.Severity <= threshold {
			return true
		}
	}
	return false
}

// Analyze executes the full pure-Go RBAC analysis pipeline:
// BuildAttackGraph -> FindAttackPaths -> ComputeChokePoints (+ Remediation) -> Pod-SA Joint Scoring.
func Analyze(input *RBACInput, opts AnalyzeOptions) *RBACReport {
	start := time.Now()
	if input == nil {
		input = &RBACInput{}
	}
	wl := opts.Whitelist
	if wl == nil {
		wl = DefaultWhitelist()
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 6
	}
	if opts.TopChokePoints <= 0 {
		opts.TopChokePoints = 10
	}

	g := BuildAttackGraph(input, GraphBuildOptions{
		Whitelist:     wl,
		IncludeSystem: opts.IncludeSystem,
	})

	paths := FindAttackPaths(g, PathQueryOptions{
		From:            opts.From,
		ToSink:          opts.ToSink,
		MaxDepth:        opts.MaxDepth,
		MaxPathsPerPair: opts.MaxPathsPerPair,
		MaxTotalPaths:   opts.MaxTotalPaths,
		MinSeverity:     opts.MinSeverity,
		IncludeSystem:   opts.IncludeSystem,
	})

	chokes := ComputeChokePoints(g, paths, opts.TopChokePoints)
	chainReach := BuildChainReachability(paths)
	subScores, wlScores := ScoreSubjectsAndWorkloads(g.Index, chainReach, wl)

	// Write computed risk scores back onto GraphNodes for UI/DOT/Mermaid annotations.
	for _, sc := range subScores {
		if n := g.Nodes[SubjectNodeID(sc.Subject)]; n != nil {
			n.RiskScore = sc.Score
		}
	}
	for _, ws := range wlScores {
		if n := g.Nodes[ws.ID]; n != nil {
			n.RiskScore = ws.Score
		}
	}

	edgeCount := 0
	for _, es := range g.OutEdges {
		edgeCount += len(es)
	}

	rep := &RBACReport{
		GeneratedAt:    time.Now(),
		ClusterName:    input.ClusterName,
		Namespace:      input.Namespace,
		GraphNodes:     len(g.Nodes),
		GraphEdges:     edgeCount,
		Paths:          paths,
		ChokePoints:    chokes,
		SubjectScores:  subScores,
		WorkloadScores: wlScores,
		Warnings:       append([]string(nil), input.Warnings...),
		DurationMs:     time.Since(start).Milliseconds(),
		Graph:          g,
		Index:          g.Index,
	}

	for _, p := range paths {
		switch p.Severity {
		case SeverityCritical:
			rep.CriticalPaths++
		case SeverityHigh:
			rep.HighPaths++
		case SeverityMedium:
			rep.MediumPaths++
		default:
			rep.LowPaths++
		}
	}

	cname := input.ClusterName
	if cname == "" {
		cname = "default"
	}
	rep.Clusters = []ClusterSummary{{
		Cluster:       cname,
		Nodes:         len(input.Nodes),
		Pods:          len(input.Pods),
		GraphNodes:    rep.GraphNodes,
		GraphEdges:    rep.GraphEdges,
		AttackPaths:   len(paths),
		CriticalPaths: rep.CriticalPaths,
		HighPaths:     rep.HighPaths,
		ChokePoints:   len(chokes),
		DurationMs:    rep.DurationMs,
	}}
	return rep
}

// ScanMultiCluster concurrently scans all clusters in a MultiClient and aggregates into one RBACReport.
func ScanMultiCluster(ctx context.Context, mc *k8s.MultiClient, namespace string, inspectSecretMeta bool, opts AnalyzeOptions) *RBACReport {
	start := time.Now()
	merged := &RBACReport{
		GeneratedAt: time.Now(),
		Namespace:   namespace,
	}
	if mc == nil {
		return merged
	}

	var mu sync.Mutex
	errs := mc.ForEachCluster(ctx, 4, 20*time.Second, func(cctx context.Context, cluster string, cl *k8s.Client) error {
		snap, err := cl.FetchRBACSnapshot(cctx, namespace, inspectSecretMeta)
		if err != nil {
			return err
		}
		sub := Analyze(InputFromIRSnapshot(snap), opts)
		mu.Lock()
		defer mu.Unlock()
		merged.Clusters = append(merged.Clusters, sub.Clusters...)
		merged.GraphNodes += sub.GraphNodes
		merged.GraphEdges += sub.GraphEdges
		merged.Paths = append(merged.Paths, sub.Paths...)
		merged.ChokePoints = append(merged.ChokePoints, sub.ChokePoints...)
		merged.SubjectScores = append(merged.SubjectScores, sub.SubjectScores...)
		merged.WorkloadScores = append(merged.WorkloadScores, sub.WorkloadScores...)
		for _, w := range sub.Warnings {
			merged.Warnings = append(merged.Warnings, "["+cluster+"] "+w)
		}
		if merged.Graph == nil || cluster < merged.ClusterName {
			merged.Graph = sub.Graph
			merged.Index = sub.Index
			merged.ClusterName = cluster
		}
		return nil
	})

	for _, ce := range errs {
		merged.Clusters = append(merged.Clusters, ClusterSummary{
			Cluster: ce.Cluster,
			Error:   ce.Err.Error(),
		})
	}

	sort.SliceStable(merged.Clusters, func(i, j int) bool {
		return merged.Clusters[i].Cluster < merged.Clusters[j].Cluster
	})
	sort.SliceStable(merged.Paths, func(i, j int) bool {
		if merged.Paths[i].Severity != merged.Paths[j].Severity {
			return merged.Paths[i].Severity < merged.Paths[j].Severity
		}
		if merged.Paths[i].Score != merged.Paths[j].Score {
			return merged.Paths[i].Score > merged.Paths[j].Score
		}
		return merged.Paths[i].TotalWeight < merged.Paths[j].TotalWeight
	})
	for i, p := range merged.Paths {
		p.ID = fmt.Sprintf("PATH-%03d", i+1)
		switch p.Severity {
		case SeverityCritical:
			merged.CriticalPaths++
		case SeverityHigh:
			merged.HighPaths++
		case SeverityMedium:
			merged.MediumPaths++
		default:
			merged.LowPaths++
		}
	}
	sort.SliceStable(merged.ChokePoints, func(i, j int) bool {
		if merged.ChokePoints[i].CoveredPaths != merged.ChokePoints[j].CoveredPaths {
			return merged.ChokePoints[i].CoveredPaths > merged.ChokePoints[j].CoveredPaths
		}
		return merged.ChokePoints[i].Node.ID < merged.ChokePoints[j].Node.ID
	})
	for i, cp := range merged.ChokePoints {
		cp.Rank = i + 1
	}
	sort.SliceStable(merged.SubjectScores, func(i, j int) bool {
		return merged.SubjectScores[i].Score > merged.SubjectScores[j].Score
	})
	sort.SliceStable(merged.WorkloadScores, func(i, j int) bool {
		return merged.WorkloadScores[i].Score > merged.WorkloadScores[j].Score
	})
	merged.DurationMs = time.Since(start).Milliseconds()
	return merged
}

// RenderPathASCII renders a single multi-hop AttackPath as a clean ASCII chain tree.
func RenderPathASCII(p *AttackPath) string {
	if p == nil || len(p.Steps) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  [1] %s\n", p.Entry.DisplayName())
	for i, st := range p.Steps {
		indent := strings.Repeat("  ", minIntLocal(i+1, 8))
		edgeTag := string(st.Edge.Kind)
		if st.Edge.RuleID != "" {
			edgeTag += " " + st.Edge.RuleID
		}
		if st.Edge.Weight > 0 {
			edgeTag += fmt.Sprintf(" w=%d", st.Edge.Weight)
		}
		if st.Edge.MITRE != "" {
			edgeTag += " " + strings.SplitN(st.Edge.MITRE, " ", 2)[0]
		}
		chokeMark := ""
		if p.ChokePointID != "" && st.ToNode.ID == p.ChokePointID {
			chokeMark = "  <-- * CHOKE POINT"
		}
		fmt.Fprintf(&b, "%s└─(%s)─> [%d] %s%s\n", indent, edgeTag, i+2, st.ToNode.DisplayName(), chokeMark)
	}
	return b.String()
}

// RenderMarkdown renders a complete human-readable RBAC Governance & Attack Path Markdown report.
func RenderMarkdown(rep *RBACReport) string {
	if rep == nil {
		return "# k666s RBAC Governance Report\n\nNo scan data.\n"
	}
	var b strings.Builder
	b.WriteString("# k666s RBAC Governance & Multi-Hop Attack Path Report\n\n")
	fmt.Fprintf(&b, "- **Generated At**: %s\n", rep.GeneratedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Namespace Scope**: `%s`\n", rep.Namespace)
	fmt.Fprintf(&b, "- **Summary**: %s\n\n", rep.Summary())

	if len(rep.Clusters) > 0 {
		b.WriteString("## Clusters\n\n")
		b.WriteString("| Cluster | Nodes | Pods | Graph Vertices | Graph Edges | Attack Paths | Critical | Choke Points | Duration |\n")
		b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, c := range rep.Clusters {
			if c.Error != "" {
				fmt.Fprintf(&b, "| %s | - | - | - | - | - | - | - | ERROR: %s |\n", c.Cluster, c.Error)
				continue
			}
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %dms |\n",
				c.Cluster, c.Nodes, c.Pods, c.GraphNodes, c.GraphEdges, c.AttackPaths, c.CriticalPaths, c.ChokePoints, c.DurationMs)
		}
		b.WriteString("\n")
	}

	if len(rep.ChokePoints) > 0 {
		b.WriteString("## Top Choke Points (Greedy Min-Cut Remediation Roadmap)\n\n")
		b.WriteString("| Rank | Target | Covered Paths | Cumulative Cut | Severed Entries | Action | Command |\n")
		b.WriteString("| ---: | :--- | :--- | ---: | ---: | :--- | :--- |\n")
		for _, cp := range rep.ChokePoints {
			act, cmd := "-", "-"
			if cp.Remediation != nil {
				act = cp.Remediation.ActionType
				cmd = "`" + strings.ReplaceAll(cp.Remediation.KubectlCmd, "|", "\\|") + "`"
			}
			fmt.Fprintf(&b, "| #%d | `%s` | %d/%d (%.1f%%) | %.1f%% | %d | %s | %s |\n",
				cp.Rank, cp.Node.DisplayName(), cp.CoveredPaths, cp.TotalPaths, cp.CoveragePct,
				cp.CumulativeCoveragePct, cp.SeveredEntries, act, cmd)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Multi-Hop Attack Paths\n\n")
	if len(rep.Paths) == 0 {
		b.WriteString("No escalation paths detected.\n\n")
	} else {
		for _, p := range rep.Paths {
			fmt.Fprintf(&b, "### %s [%s | Score: %d | Hops: %d | Weight: %d]\n\n", p.ID, p.Severity.String(), p.Score, p.AttackHops, p.TotalWeight)
			fmt.Fprintf(&b, "- **Entry**: `%s` -> **Target Sink**: `%s`\n", p.Entry.DisplayName(), p.Sink.ID)
			if p.ChokePointLabel != "" {
				fmt.Fprintf(&b, "- **Key Choke Point**: `%s`\n", p.ChokePointLabel)
			}
			if len(p.MITRETechniques) > 0 {
				fmt.Fprintf(&b, "- **MITRE ATT&CK**: %s\n", strings.Join(p.MITRETechniques, ", "))
			}
			b.WriteString("\n```text\n")
			b.WriteString(RenderPathASCII(p))
			b.WriteString("```\n\n")
		}
	}

	if len(rep.Paths) > 0 {
		b.WriteString("## Attack Path Graph (Mermaid)\n\n```mermaid\n")
		b.WriteString(RenderMermaid(rep))
		b.WriteString("```\n\n")
	}

	return b.String()
}

// RenderDOT renders discovered attack paths in Graphviz DOT format (no external dot binary required).
func RenderDOT(rep *RBACReport) string {
	var b strings.Builder
	b.WriteString("digraph k666s_rbac_attack_graph {\n")
	b.WriteString("  rankdir=LR;\n")
	b.WriteString("  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\"];\n")

	if rep == nil || len(rep.Paths) == 0 {
		b.WriteString("}\n")
		return b.String()
	}

	chokeSet := make(map[string]bool)
	for _, cp := range rep.ChokePoints {
		if cp.Node != nil {
			chokeSet[cp.Node.ID] = true
		}
	}

	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n == nil || seenNodes[n.ID] {
				continue
			}
			seenNodes[n.ID] = true
			fill := dotNodeColor(n, chokeSet[n.ID])
			lbl := strings.ReplaceAll(n.DisplayName(), `"`, `'`)
			if chokeSet[n.ID] {
				lbl += "\\n[CHOKE POINT]"
			}
			fmt.Fprintf(&b, "  %q [label=%q, fillcolor=%q];\n", n.ID, lbl, fill)
		}
		for _, e := range p.Edges {
			ek := e.From + "->" + e.To + "|" + string(e.Kind)
			if seenEdges[ek] {
				continue
			}
			seenEdges[ek] = true
			lbl := string(e.Kind)
			if e.RuleID != "" {
				lbl += " (" + e.RuleID + ")"
			}
			fmt.Fprintf(&b, "  %q -> %q [label=%q];\n", e.From, e.To, lbl)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// RenderMermaid renders discovered attack paths as a Mermaid flowchart LR diagram.
func RenderMermaid(rep *RBACReport) string {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	if rep == nil || len(rep.Paths) == 0 {
		return b.String()
	}

	chokeSet := make(map[string]bool)
	for _, cp := range rep.ChokePoints {
		if cp.Node != nil {
			chokeSet[cp.Node.ID] = true
		}
	}

	idMap := make(map[string]string)
	mermaidID := func(raw string) string {
		if mid, ok := idMap[raw]; ok {
			return mid
		}
		mid := fmt.Sprintf("N%d", len(idMap)+1)
		idMap[raw] = mid
		return mid
	}

	seenNodes := make(map[string]bool)
	seenEdges := make(map[string]bool)

	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n == nil || seenNodes[n.ID] {
				continue
			}
			seenNodes[n.ID] = true
			mid := mermaidID(n.ID)
			lbl := strings.ReplaceAll(n.DisplayName(), `"`, `'`)
			if chokeSet[n.ID] {
				lbl += " [CHOKE POINT]"
			}
			fmt.Fprintf(&b, "  %s[\"%s\"]\n", mid, lbl)
		}
		for _, e := range p.Edges {
			ek := e.From + "->" + e.To + "|" + string(e.Kind)
			if seenEdges[ek] {
				continue
			}
			seenEdges[ek] = true
			lbl := string(e.Kind)
			if e.RuleID != "" {
				lbl += " " + e.RuleID
			}
			if e.Weight > 0 {
				lbl += fmt.Sprintf(" w=%d", e.Weight)
			}
			fmt.Fprintf(&b, "  %s -->|\"%s\"| %s\n", mermaidID(e.From), lbl, mermaidID(e.To))
		}
	}
	return b.String()
}

// RenderSARIF exports the RBACReport in SARIF v2.1.0 format for GitHub Code Scanning & CI/CD gates.
func RenderSARIF(rep *RBACReport) ([]byte, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription sarifMsg          `json:"shortDescription"`
		FullDescription  sarifMsg          `json:"fullDescription"`
		Properties       map[string]any    `json:"properties,omitempty"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string         `json:"ruleId"`
		Level      string         `json:"level"`
		Message    sarifMsg       `json:"message"`
		Locations  []sarifLoc     `json:"locations,omitempty"`
		Properties map[string]any `json:"properties,omitempty"`
	}

	rules := make([]sarifRule, 0, len(RiskDictionary))
	for _, d := range RiskDictionary {
		rules = append(rules, sarifRule{
			ID:               d.ID,
			Name:             d.Category,
			ShortDescription: sarifMsg{Text: d.Title},
			FullDescription:  sarifMsg{Text: d.Description},
			Properties: map[string]any{
				"mitre":     d.MITRE,
				"severity":  d.Severity.String(),
				"baseScore": d.BaseScore,
			},
		})
	}

	var results []sarifResult
	if rep != nil {
		for _, p := range rep.Paths {
			ruleID := "RBAC-001"
			for _, e := range p.Edges {
				if e.RuleID != "" {
					ruleID = e.RuleID
					break
				}
			}
			level := "warning"
			if p.Severity == SeverityCritical {
				level = "error"
			} else if p.Severity >= SeverityLow {
				level = "note"
			}
			uri := "k8s://" + p.Cluster + "/" + p.Entry.ID
			results = append(results, sarifResult{
				RuleID:  ruleID,
				Level:   level,
				Message: sarifMsg{Text: fmt.Sprintf("[%s] %s (score=%d, hops=%d, weight=%d, chokePoint=%s)", p.ID, p.Summary, p.Score, p.AttackHops, p.TotalWeight, p.ChokePointLabel)},
				Locations: []sarifLoc{{
					PhysicalLocation: sarifPhysLoc{
						ArtifactLocation: sarifArtifactLoc{URI: uri},
					},
				}},
				Properties: map[string]any{
					"pathId":          p.ID,
					"score":           p.Score,
					"severity":        p.Severity.String(),
					"hops":            p.AttackHops,
					"totalWeight":     p.TotalWeight,
					"entry":           p.Entry.ID,
					"sink":            p.Sink.ID,
					"chokePoint":      p.ChokePointID,
					"mitreTechniques": p.MITRETechniques,
				},
			})
		}
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "k666s-rbac",
						"informationUri": "https://github.com/k666s/k666s",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// ExportReport writes an RBACReport to disk in md, json, dot, mermaid, or sarif format.
func ExportReport(rep *RBACReport, format, outPath string) (string, error) {
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if fmtLower == "" || fmtLower == "table" {
		fmtLower = "md"
	}
	if outPath == "" {
		ext := fmtLower
		if ext == "mermaid" {
			ext = "mmd"
		}
		if ext == "markdown" {
			ext = "md"
		}
		outPath = fmt.Sprintf("k666s-rbac-report-%s.%s", time.Now().Format("20060102-150405"), ext)
	}

	var data []byte
	var err error
	switch fmtLower {
	case "json":
		data, err = json.MarshalIndent(rep, "", "  ")
	case "dot":
		data = []byte(RenderDOT(rep))
	case "mermaid", "mmd":
		data = []byte(RenderMermaid(rep))
	case "sarif":
		data, err = RenderSARIF(rep)
	default:
		data = []byte(RenderMarkdown(rep))
	}
	if err != nil {
		return "", err
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		return "", err
	}
	return outPath, nil
}

func dotNodeColor(n *GraphNode, isChoke bool) string {
	if isChoke {
		return "#fab387" // peach highlight for Choke Point
	}
	switch n.Kind {
	case NodeSink:
		return "#f38ba8"
	case NodeExternalEntry:
		return "#f9e2af"
	case NodeBinding:
		return "#cba6f7"
	case NodeRole:
		return "#89b4fa"
	case NodeServiceAccount, NodeSubject:
		return "#94e2d5"
	default:
		return "#cdd6f4"
	}
}

func minIntLocal(a, b int) int {
	if a < b {
		return a
	}
	return b
}
