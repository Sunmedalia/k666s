package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

type rbacTabKind int

const (
	rbacTabPaths rbacTabKind = iota
	rbacTabChokes
	rbacTabMatrix
	rbacTabRisky
)

var rbacTabLabels = []string{
	"Attack Paths",
	"Choke Points",
	"Who-Can & Matrix",
	"Risky Pods & SAs",
}

type rbacAuditView struct {
	report    *rbac.RBACReport
	matrix    *rbac.AccessMatrix
	activeTab rbacTabKind
	scanning  bool
	cursors   [4]int
	offsets   [4]int
	hopCursor int // selected node index within currently selected AttackPath (stepped with f/b)
}

func newRBACAuditView() rbacAuditView {
	return rbacAuditView{}
}

func (v *rbacAuditView) setReport(rep *rbac.RBACReport) {
	v.report = rep
	v.scanning = false
	v.matrix = nil
	if rep != nil && rep.Index != nil {
		v.matrix = rbac.BuildAccessMatrix(rep.Index, rbac.MatrixOptions{
			Namespace:     rep.Namespace,
			OnlyRisky:     false,
			ExpandGroups:  true,
			IncludeSystem: false,
		})
	}
	v.clampCursors()
}

func (v *rbacAuditView) nextTab(delta int) {
	n := len(rbacTabLabels)
	v.activeTab = rbacTabKind((int(v.activeTab) + delta + n) % n)
	v.hopCursor = 0
}

func (v *rbacAuditView) stepHop(delta int) {
	p := v.selectedPath()
	if p == nil || len(p.Nodes) == 0 {
		v.hopCursor = 0
		return
	}
	n := len(p.Nodes)
	v.hopCursor = (v.hopCursor + delta + n) % n
}

func (v *rbacAuditView) criticalBadgeCount() int {
	if v.report == nil {
		return 0
	}
	return v.report.CriticalPaths
}

func (v *rbacAuditView) activeLen() int {
	if v.report == nil {
		return 0
	}
	switch v.activeTab {
	case rbacTabPaths:
		return len(v.report.Paths)
	case rbacTabChokes:
		return len(v.report.ChokePoints)
	case rbacTabMatrix:
		if v.matrix == nil {
			return 0
		}
		return len(v.matrix.Rows)
	case rbacTabRisky:
		return len(v.riskyRows())
	default:
		return 0
	}
}

func (v *rbacAuditView) clampCursors() {
	lens := [4]int{}
	if v.report != nil {
		lens[0] = len(v.report.Paths)
		lens[1] = len(v.report.ChokePoints)
		if v.matrix != nil {
			lens[2] = len(v.matrix.Rows)
		}
		lens[3] = len(v.riskyRows())
	}
	for i := 0; i < 4; i++ {
		if lens[i] == 0 {
			v.cursors[i] = 0
			v.offsets[i] = 0
		} else if v.cursors[i] >= lens[i] {
			v.cursors[i] = lens[i] - 1
		}
	}
	if p := v.selectedPath(); p != nil && v.hopCursor >= len(p.Nodes) {
		v.hopCursor = 0
	}
}

func (v *rbacAuditView) move(delta, visibleRows int) {
	n := v.activeLen()
	if n == 0 {
		return
	}
	idx := int(v.activeTab)
	cur := v.cursors[idx]
	if delta == -1 && cur == 0 {
		cur = n - 1
	} else if delta == 1 && cur == n-1 {
		cur = 0
	} else {
		cur += delta
		if cur < 0 {
			cur = 0
		}
		if cur >= n {
			cur = n - 1
		}
	}
	v.cursors[idx] = cur
	if v.activeTab == rbacTabPaths {
		v.hopCursor = 0
	}
	if visibleRows < 1 {
		visibleRows = 1
	}
	if cur < v.offsets[idx] {
		v.offsets[idx] = cur
	}
	if cur >= v.offsets[idx]+visibleRows {
		v.offsets[idx] = cur - visibleRows + 1
	}
}

func (v *rbacAuditView) selectedPath() *rbac.AttackPath {
	if v.report == nil || len(v.report.Paths) == 0 {
		return nil
	}
	i := v.cursors[rbacTabPaths]
	if i < 0 || i >= len(v.report.Paths) {
		return nil
	}
	return v.report.Paths[i]
}

func (v *rbacAuditView) selectedChokePoint() *rbac.ChokePoint {
	if v.report == nil || len(v.report.ChokePoints) == 0 {
		return nil
	}
	if v.activeTab == rbacTabChokes {
		i := v.cursors[rbacTabChokes]
		if i >= 0 && i < len(v.report.ChokePoints) {
			return v.report.ChokePoints[i]
		}
	}
	// When on Attack Paths tab, resolve the choke point associated with the selected path.
	if v.activeTab == rbacTabPaths {
		if p := v.selectedPath(); p != nil {
			if p.ChokePointID != "" {
				for _, cp := range v.report.ChokePoints {
					if cp.Node != nil && cp.Node.ID == p.ChokePointID {
						return cp
					}
				}
			}
			for _, cp := range v.report.ChokePoints {
				if cp.Node != nil && p.ContainsNode(cp.Node.ID) {
					return cp
				}
			}
		}
	}
	return nil
}

type riskyItemRow struct {
	kind       k8s.ResourceKind
	namespace  string
	name       string
	entityType string
	score      int
	severity   rbac.Severity
	paths      int
	sinks      string
	exposure   string
	breakdown  []rbac.ScoreFactor
}

func (v *rbacAuditView) riskyRows() []riskyItemRow {
	if v.report == nil {
		return nil
	}
	var out []riskyItemRow
	for _, ws := range v.report.WorkloadScores {
		if ws.IsSystem || ws.Score == 0 {
			continue
		}
		exp := "internal"
		if ws.ExposedExternally {
			exp = "EXTERNAL"
		}
		if ws.EscapeProfile.CanEscape {
			exp += "+ESCAPE"
		}
		out = append(out, riskyItemRow{
			kind:       ws.Kind,
			namespace:  ws.Namespace,
			name:       ws.Name,
			entityType: ws.Kind.DisplayName(),
			score:      ws.Score,
			severity:   ws.Severity,
			paths:      ws.PathCount,
			sinks:      strings.Join(ws.ReachableSinks, ","),
			exposure:   exp,
			breakdown:  ws.Breakdown,
		})
	}
	for _, sc := range v.report.SubjectScores {
		if sc.IsSystem || sc.Score == 0 {
			continue
		}
		rk := k8s.KindServiceAccounts
		if sc.Subject.Kind != rbacv1.ServiceAccountKind {
			rk = ""
		}
		exp := "dormant"
		if sc.MountedByPods > 0 {
			exp = fmt.Sprintf("%d pod(s)", sc.MountedByPods)
			if sc.ExposedExternally {
				exp += "+EXT"
			}
		} else if sc.ExposedExternally {
			exp = "EXTERNAL"
		}
		out = append(out, riskyItemRow{
			kind:       rk,
			namespace:  sc.Subject.Namespace,
			name:       sc.Subject.Name,
			entityType: sc.Subject.Kind,
			score:      sc.Score,
			severity:   sc.Severity,
			paths:      sc.PathCount,
			sinks:      strings.Join(sc.ReachableSinks, ","),
			exposure:   exp,
			breakdown:  sc.Breakdown,
		})
	}
	// Sort by score descending
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].score > out[i].score {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// selectedJumpTarget resolves the currently focused K8s resource across all 4 RBAC Audit tabs.
func (v *rbacAuditView) selectedJumpTarget() *k8s.ResourceRef {
	switch v.activeTab {
	case rbacTabPaths:
		p := v.selectedPath()
		if p == nil || len(p.Nodes) == 0 {
			return nil
		}
		// Jump to the hop highlighted by hopCursor if navigable; otherwise find the first navigable node.
		idx := v.hopCursor
		if idx < 0 || idx >= len(p.Nodes) {
			idx = 0
		}
		if ref := graphNodeToRef(p.Nodes[idx]); ref != nil {
			return ref
		}
		for _, n := range p.Nodes {
			if ref := graphNodeToRef(n); ref != nil {
				return ref
			}
		}
	case rbacTabChokes:
		if cp := v.selectedChokePoint(); cp != nil {
			return graphNodeToRef(cp.Node)
		}
	case rbacTabMatrix:
		if v.matrix != nil && len(v.matrix.Rows) > 0 {
			i := v.cursors[rbacTabMatrix]
			if i >= 0 && i < len(v.matrix.Rows) {
				sub := v.matrix.Rows[i].Subject
				if sub.Kind == rbacv1.ServiceAccountKind {
					return &k8s.ResourceRef{Kind: k8s.KindServiceAccounts, Namespace: sub.Namespace, Name: sub.Name}
				}
			}
		}
	case rbacTabRisky:
		rows := v.riskyRows()
		i := v.cursors[rbacTabRisky]
		if i >= 0 && i < len(rows) && rows[i].kind != "" {
			return &k8s.ResourceRef{Kind: rows[i].kind, Namespace: rows[i].namespace, Name: rows[i].name}
		}
	}
	return nil
}

func graphNodeToRef(n *rbac.GraphNode) *k8s.ResourceRef {
	if n == nil || n.ResourceKind == "" || n.Name == "" {
		return nil
	}
	ns := n.Namespace
	if !n.ResourceKind.IsNamespaced() {
		ns = ""
	}
	return &k8s.ResourceRef{
		Kind:      n.ResourceKind,
		Namespace: ns,
		Name:      n.Name,
	}
}

func (v *rbacAuditView) render(width, height int, focused bool, currentCtx, namespace string) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 34 || innerH < 10 {
		return ""
	}

	var lines []string
	statusStr := "Press 'r' to rescan"
	if v.scanning {
		statusStr = "Analyzing RBAC attack graph..."
	} else if v.report != nil {
		statusStr = v.report.Summary()
	}

	headerLine := styleTitle.Render(" RBAC Governance & Attack Paths") + "  " +
		stylePillOn.Render("ctx: "+currentCtx) + " " +
		stylePillOff.Render("ns: "+namespace) + "  " +
		styleMuted.Render(statusStr)
	lines = append(lines, headerLine)

	var tabs []string
	for i, lbl := range rbacTabLabels {
		count := 0
		if v.report != nil {
			switch rbacTabKind(i) {
			case rbacTabPaths:
				count = len(v.report.Paths)
			case rbacTabChokes:
				count = len(v.report.ChokePoints)
			case rbacTabMatrix:
				if v.matrix != nil {
					count = len(v.matrix.Rows)
				}
			case rbacTabRisky:
				count = len(v.riskyRows())
			}
		}
		txt := fmt.Sprintf("%s (%d)", lbl, count)
		if rbacTabKind(i) == v.activeTab {
			tabs = append(tabs, styleTabActive.Render(" "+txt+" "))
		} else {
			tabs = append(tabs, styleTabInactive.Render(" "+txt+" "))
		}
	}
	tabLine := " " + strings.Join(tabs, " ") + "  " + styleMuted.Render("[h/l: Tab | W: Who-Can | R: Remediate | E: Export]")
	lines = append(lines, tabLine)
	lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

	remH := maxInt(innerH-len(lines), 4)
	var tabLines []string
	switch v.activeTab {
	case rbacTabPaths:
		tabLines = v.renderPathsTab(innerW, remH, focused)
	case rbacTabChokes:
		tabLines = v.renderChokesTab(innerW, remH, focused)
	case rbacTabMatrix:
		tabLines = v.renderMatrixTab(innerW, remH, focused)
	case rbacTabRisky:
		tabLines = v.renderRiskyTab(innerW, remH, focused)
	}
	lines = append(lines, tabLines...)

	for len(lines) < innerH {
		lines = append(lines, "")
	}
	if len(lines) > innerH {
		lines = lines[:innerH]
	}

	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}

func (v *rbacAuditView) renderPathsTab(w, h int, focused bool) []string {
	if v.report == nil {
		return []string{"", styleMuted.Render("  Building pure-Go in-memory RBAC Attack Graph...")}
	}
	if len(v.report.Paths) == 0 {
		return []string{
			"",
			"  " + styleOK.Render("OK: No multi-hop RBAC privilege escalation paths detected."),
			"",
			styleMuted.Render(fmt.Sprintf("  Graph Stats: %d vertices, %d directed edges analyzed in %dms.", v.report.GraphNodes, v.report.GraphEdges, v.report.DurationMs)),
			styleMuted.Render("  Tip: Press 'W' to run instant Who-Can queries or 'h/l' to inspect Access Matrix & Risk Scores."),
		}
	}

	detailH := maxInt(h*48/100, 8)
	listH := maxInt(h-detailH-2, 3)
	idx := int(rbacTabPaths)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	var lines []string
	primW := maxInt(w-74, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("SEV", 6)+" "+
			padTrunc("SCORE", 5)+" "+
			padTrunc("HOPS", 4)+" "+
			padTrunc("ENTRY", 30)+" "+
			padTrunc("TARGET SINK", 22)+" "+
			padTrunc("KEY PRIMITIVE / CHOKE", primW),
	))

	end := minInt(len(v.report.Paths), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		p := v.report.Paths[i]
		prim := strings.Join(p.KeyPrimitives, " -> ")
		if p.ChokePointLabel != "" {
			prim += " [" + p.ChokePointLabel + "]"
		}
		sevShort := shortSevLabel(p.Severity)
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			padTrunc(sevShort, 6),
			padTrunc(fmt.Sprintf("%d", p.Score), 5),
			padTrunc(fmt.Sprintf("%d", p.AttackHops), 4),
			padTrunc(p.Entry.DisplayName(), 30),
			padTrunc(p.Sink.ID, 22),
			padTrunc(prim, primW),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForRBACSeverity(p.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if sel := v.selectedPath(); sel != nil {
		lines = append(lines, " "+styleTitle.Render("Selected Attack Chain Detail")+
			"  "+styleMuted.Render("(Enter: Jump Node | f/b: Step Hop | R: Preview Remediation Patch)"))

		hopLimit := maxInt(detailH-3, 3)
		for i, n := range sel.Nodes {
			if i >= hopLimit {
				lines = append(lines, "  "+styleMuted.Render(fmt.Sprintf("... (%d more hop(s))", len(sel.Nodes)-hopLimit)))
				break
			}
			chokeTag := ""
			if sel.ChokePointID != "" && n.ID == sel.ChokePointID {
				chokeTag = "  <-- * CHOKE POINT"
			}
			var hopLine string
			if i == 0 {
				hopLine = fmt.Sprintf("  [1] %s%s", n.DisplayName(), chokeTag)
			} else {
				e := sel.Edges[i-1]
				indent := strings.Repeat("  ", minInt(i, 4))
				eLabel := string(e.Kind)
				if e.RuleID != "" {
					eLabel += ", " + e.RuleID
				}
				if e.Weight > 0 {
					eLabel += fmt.Sprintf(", w=%d", e.Weight)
				}
				hopLine = fmt.Sprintf("%s└─(%s)─> [%d] %s%s", indent, eLabel, i+1, n.DisplayName(), chokeTag)
			}
			hopLine = padTrunc(hopLine, w-1)
			if i == v.hopCursor {
				lines = append(lines, styleSelectedRow.Render(hopLine))
			} else if chokeTag != "" {
				lines = append(lines, styleWarn.Render(hopLine))
			} else if n.Kind == rbac.NodeSink {
				lines = append(lines, styleErr.Render(hopLine))
			} else {
				lines = append(lines, styleText.Render(hopLine))
			}
		}

		if cp := v.selectedChokePoint(); cp != nil && cp.Remediation != nil {
			lines = append(lines, " "+styleOK.Render("Minimal Remediation: ")+
				styleText.Render(padTrunc(cp.Remediation.KubectlCmd+"  (Press R)", maxInt(w-23, 20))))
		}
	}
	return lines
}

func (v *rbacAuditView) renderChokesTab(w, h int, focused bool) []string {
	if v.report == nil || len(v.report.ChokePoints) == 0 {
		return []string{"", "  " + styleOK.Render("OK: No actionable RBAC choke points detected.")}
	}

	detailH := 7
	listH := maxInt(h-detailH-2, 3)
	idx := int(rbacTabChokes)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	var lines []string
	actW := maxInt(w-78, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("RANK", 5)+" "+
			padTrunc("CHOKE POINT TARGET", 32)+" "+
			padTrunc("PATHS CUT", 14)+" "+
			padTrunc("CUM%", 7)+" "+
			padTrunc("SEVERED", 8)+" "+
			padTrunc("REMEDIATION ACTION", actW),
	))

	end := minInt(len(v.report.ChokePoints), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		cp := v.report.ChokePoints[i]
		act := "-"
		if cp.Remediation != nil {
			act = cp.Remediation.ActionType
		}
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			padTrunc(fmt.Sprintf("#%d", cp.Rank), 5),
			padTrunc(cp.Node.DisplayName(), 32),
			padTrunc(fmt.Sprintf("%d/%d (%.0f%%)", cp.CoveredPaths, cp.TotalPaths, cp.CoveragePct), 14),
			padTrunc(fmt.Sprintf("%.0f%%", cp.CumulativeCoveragePct), 7),
			padTrunc(fmt.Sprintf("%d", cp.SeveredEntries), 8),
			padTrunc(act, actW),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else if cp.Rank <= 3 {
			lines = append(lines, styleWarn.Render(row))
		} else {
			lines = append(lines, styleText.Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if cp := v.selectedChokePoint(); cp != nil {
		lines = append(lines, " "+styleTitle.Render(fmt.Sprintf("Choke Point #%d: %s", cp.Rank, cp.Node.DisplayName()))+
			"  "+styleMuted.Render("(R: Preview/Export/Dry-Run Patch | Enter: Jump to Resource)"))
		lines = append(lines, " "+styleSubTitle.Render("Sinks Cut: ")+styleText.Render(strings.Join(cp.ReachableSinks, ", ")))
		if cp.Remediation != nil {
			lines = append(lines, " "+styleOK.Render("Command:   ")+styleText.Render(padTrunc(cp.Remediation.KubectlCmd, maxInt(w-13, 20))))
			lines = append(lines, " "+styleMuted.Render("Safety:    "+padTrunc(cp.Remediation.SafetyNotes, maxInt(w-13, 20))))
		}
	}
	return lines
}

func (v *rbacAuditView) renderMatrixTab(w, h int, focused bool) []string {
	var lines []string
	lines = append(lines, " "+styleMuted.Render("Press 'W' to run reverse Who-Can lookup | Legend: G=get L=list W=watch C=create U=update P=patch D=delete *=all"))
	if v.matrix == nil || len(v.matrix.Rows) == 0 {
		lines = append(lines, "", "  "+styleMuted.Render("No non-system RBAC matrix rows available. Press 'W' to query any verb/resource."))
		return lines
	}

	cols := []string{"secrets", "pods", "pods/exec", "sa/token", "deployments", "roles", "bindings", "nodes/proxy"}
	subW := minInt(maxInt(w-len(cols)*10-8, 22), 34)
	hdr := " " + padTrunc("SUBJECT", subW) + " " + padTrunc("SEV", 5)
	for _, c := range cols {
		hdr += " " + padTrunc(c, 9)
	}
	lines = append(lines, styleTableHeader.Render(hdr))

	listH := maxInt(h-3, 3)
	idx := int(rbacTabMatrix)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	end := minInt(len(v.matrix.Rows), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		r := v.matrix.Rows[i]
		row := " " + padTrunc(string(r.Subject.Key), subW) + " " + padTrunc(shortSevLabel(r.MaxSeverity), 5)
		for _, c := range cols {
			val := "-"
			if cell, ok := r.Cells[c]; ok {
				val = cell.Compact
			}
			row += " " + padTrunc(val, 9)
		}
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForRBACSeverity(r.MaxSeverity).Render(row))
		}
	}
	return lines
}

func (v *rbacAuditView) renderRiskyTab(w, h int, focused bool) []string {
	rows := v.riskyRows()
	if len(rows) == 0 {
		return []string{"", "  " + styleOK.Render("OK: No elevated non-system Pods or ServiceAccounts detected.")}
	}

	detailH := 6
	listH := maxInt(h-detailH-2, 3)
	idx := int(rbacTabRisky)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	var lines []string
	sinkW := maxInt(w-76, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("SCORE", 6)+" "+
			padTrunc("SEV", 6)+" "+
			padTrunc("TYPE", 14)+" "+
			padTrunc("TARGET", 26)+" "+
			padTrunc("EXPOSURE", 14)+" "+
			padTrunc("PATHS", 5)+" "+
			padTrunc("REACHABLE SINKS", sinkW),
	))

	end := minInt(len(rows), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		r := rows[i]
		target := r.name
		if r.namespace != "" {
			target = r.namespace + "/" + r.name
		}
		sinks := r.sinks
		if sinks == "" {
			sinks = "-"
		}
		row := fmt.Sprintf(" %s %s %s %s %s %s %s",
			padTrunc(fmt.Sprintf("%d/100", r.score), 6),
			padTrunc(shortSevLabel(r.severity), 6),
			padTrunc(r.entityType, 14),
			padTrunc(target, 26),
			padTrunc(r.exposure, 14),
			padTrunc(fmt.Sprintf("%d", r.paths), 5),
			padTrunc(sinks, sinkW),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForRBACSeverity(r.severity).Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if v.cursors[idx] >= 0 && v.cursors[idx] < len(rows) {
		sel := rows[v.cursors[idx]]
		lines = append(lines, " "+styleTitle.Render(fmt.Sprintf("Joint Risk Score Breakdown: %d/100 [%s]", sel.score, sel.severity.String()))+
			"  "+styleMuted.Render("(Enter: Jump to Resource)"))
		for bi, f := range sel.breakdown {
			if bi >= 4 {
				break
			}
			lines = append(lines, "   "+styleSubTitle.Render(padTrunc(f.Name, 18))+" "+
				styleWarn.Render(padTrunc(f.Impact, 7))+" "+
				styleText.Render(padTrunc(f.Detail, maxInt(w-30, 20))))
		}
	}
	return lines
}

func shortSevLabel(s rbac.Severity) string {
	switch s {
	case rbac.SeverityCritical:
		return "CRIT"
	case rbac.SeverityHigh:
		return "HIGH"
	case rbac.SeverityMedium:
		return "MED"
	case rbac.SeverityLow:
		return "LOW"
	default:
		return "INFO"
	}
}

func styleForRBACSeverity(sev rbac.Severity) lipgloss.Style {
	switch sev {
	case rbac.SeverityCritical:
		return lipgloss.NewStyle().Foreground(colorRed)
	case rbac.SeverityHigh:
		return lipgloss.NewStyle().Foreground(colorYellow)
	case rbac.SeverityMedium:
		return lipgloss.NewStyle().Foreground(colorPeach)
	default:
		return styleText
	}
}
