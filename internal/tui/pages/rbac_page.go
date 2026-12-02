package pages

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// RBACTabKind identifies the 4 RBAC Audit sub-tabs.
type RBACTabKind int

const (
	RBACTabPaths RBACTabKind = iota
	RBACTabChokes
	RBACTabMatrix
	RBACTabRisky
)

var rbacTabLabels = []string{
	"Attack Paths",
	"Choke Points",
	"Who-Can & Matrix",
	"Risky Pods & SAs",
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

// RBACPage is the modular router.Page for RBAC Governance & Multi-Hop Attack Paths.
type RBACPage struct {
	ctx       *appctx.Context
	report    *rbac.RBACReport
	matrix    *rbac.AccessMatrix
	risky     []riskyItemRow
	activeTab RBACTabKind
	scanning  bool
	cursors   [4]int
	offsets   [4]int
	hopCursor int

	width   int
	height  int
	focused bool
}

func NewRBACPage(ctx *appctx.Context) *RBACPage {
	return &RBACPage{
		ctx:     ctx,
		focused: true,
		width:   96,
		height:  30,
	}
}

func (p *RBACPage) Init() tea.Cmd                      { return nil }
func (p *RBACPage) ID() string                         { return "rbac" }
func (p *RBACPage) Title() string                      { return "RBAC Audit" }
func (p *RBACPage) Breadcrumb() string                 { return "RBAC Audit" }
func (p *RBACPage) SetSize(w, h int)                   { p.width = w; p.height = h }
func (p *RBACPage) SetFocused(f bool)                  { p.focused = f }
func (p *RBACPage) CapturingInput() bool               { return false }
func (p *RBACPage) OnEnter(ctx *appctx.Context) tea.Cmd { p.ctx = ctx; return nil }
func (p *RBACPage) OnLeave() tea.Cmd                   { return nil }

func (p *RBACPage) ActiveTab() RBACTabKind         { return p.activeTab }
func (p *RBACPage) SetActiveTab(t RBACTabKind)     { p.activeTab = t; p.hopCursor = 0 }
func (p *RBACPage) HopCursor() int                 { return p.hopCursor }
func (p *RBACPage) Report() *rbac.RBACReport       { return p.report }
func (p *RBACPage) SetScanning(v bool)             { p.scanning = v }
func (p *RBACPage) ClearReport()                   { p.report = nil; p.matrix = nil; p.risky = nil }

// SetReport updates the RBAC report and precomputes sorted Risky Pods & SAs rows once (avoiding per-frame O(N^2) sorts).
func (p *RBACPage) SetReport(rep *rbac.RBACReport, prebuiltMatrix *rbac.AccessMatrix) {
	p.report = rep
	p.scanning = false
	p.matrix = prebuiltMatrix
	if p.matrix == nil && rep != nil && rep.Index != nil {
		p.matrix = rbac.BuildAccessMatrix(rep.Index, rbac.MatrixOptions{
			Namespace:     rep.Namespace,
			OnlyRisky:     false,
			ExpandGroups:  true,
			IncludeSystem: false,
		})
	}
	p.risky = buildRiskyRows(rep)
	p.clampCursors()
}

func (p *RBACPage) CriticalBadgeCount() int {
	if p.report == nil {
		return 0
	}
	return p.report.CriticalPaths
}

func (p *RBACPage) HelpBindings(_ bool) []key.Binding {
	return []key.Binding{
		keys.Hint("h/l", "Tab"),
		keys.Hint("j/k", "Select"),
		keys.Hint("f/b", "Hop"),
		keys.Hint("W", "Who-Can"),
		keys.Hint("I", "Can-I"),
		keys.Hint("R", "Remediate"),
		keys.Hint("G", "GenPolicy"),
		keys.Hint("E", "Export"),
		keys.Hint("Enter", "Jump"),
		keys.Hint("r", "Rescan"),
		keys.Hint("?", "Help"),
	}
}

func (p *RBACPage) NextTab(delta int) {
	n := len(rbacTabLabels)
	p.activeTab = RBACTabKind((int(p.activeTab) + delta + n) % n)
	p.hopCursor = 0
}

func (p *RBACPage) StepHop(delta int) {
	ap := p.SelectedPath()
	if ap == nil || len(ap.Nodes) == 0 {
		p.hopCursor = 0
		return
	}
	n := len(ap.Nodes)
	p.hopCursor = (p.hopCursor + delta + n) % n
}

func (p *RBACPage) activeLen() int {
	if p.report == nil {
		return 0
	}
	switch p.activeTab {
	case RBACTabPaths:
		return len(p.report.Paths)
	case RBACTabChokes:
		return len(p.report.ChokePoints)
	case RBACTabMatrix:
		if p.matrix == nil {
			return 0
		}
		return len(p.matrix.Rows)
	case RBACTabRisky:
		return len(p.risky)
	default:
		return 0
	}
}

func (p *RBACPage) clampCursors() {
	lens := [4]int{}
	if p.report != nil {
		lens[0] = len(p.report.Paths)
		lens[1] = len(p.report.ChokePoints)
		if p.matrix != nil {
			lens[2] = len(p.matrix.Rows)
		}
		lens[3] = len(p.risky)
	}
	for i := 0; i < 4; i++ {
		if lens[i] == 0 {
			p.cursors[i] = 0
			p.offsets[i] = 0
		} else if p.cursors[i] >= lens[i] {
			p.cursors[i] = lens[i] - 1
		}
	}
	if ap := p.SelectedPath(); ap != nil && p.hopCursor >= len(ap.Nodes) {
		p.hopCursor = 0
	}
}

func (p *RBACPage) move(delta, visibleRows int) {
	n := p.activeLen()
	if n == 0 {
		return
	}
	idx := int(p.activeTab)
	cur := p.cursors[idx]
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
	p.cursors[idx] = cur
	if p.activeTab == RBACTabPaths {
		p.hopCursor = 0
	}
	if visibleRows < 1 {
		visibleRows = 1
	}
	if cur < p.offsets[idx] {
		p.offsets[idx] = cur
	}
	if cur >= p.offsets[idx]+visibleRows {
		p.offsets[idx] = cur - visibleRows + 1
	}
}

func (p *RBACPage) SelectedPath() *rbac.AttackPath {
	if p.report == nil || len(p.report.Paths) == 0 {
		return nil
	}
	i := p.cursors[RBACTabPaths]
	if i < 0 || i >= len(p.report.Paths) {
		return nil
	}
	return p.report.Paths[i]
}

func (p *RBACPage) SelectedChokePoint() *rbac.ChokePoint {
	if p.report == nil || len(p.report.ChokePoints) == 0 {
		return nil
	}
	if p.activeTab == RBACTabChokes {
		i := p.cursors[RBACTabChokes]
		if i >= 0 && i < len(p.report.ChokePoints) {
			return p.report.ChokePoints[i]
		}
	}
	if p.activeTab == RBACTabPaths {
		if ap := p.SelectedPath(); ap != nil {
			if ap.ChokePointID != "" {
				for _, cp := range p.report.ChokePoints {
					if cp.Node != nil && cp.Node.ID == ap.ChokePointID {
						return cp
					}
				}
			}
			for _, cp := range p.report.ChokePoints {
				if cp.Node != nil && ap.ContainsNode(cp.Node.ID) {
					return cp
				}
			}
		}
	}
	return nil
}

func (p *RBACPage) SelectedJumpTarget() *k8s.ResourceRef {
	switch p.activeTab {
	case RBACTabPaths:
		ap := p.SelectedPath()
		if ap == nil || len(ap.Nodes) == 0 {
			return nil
		}
		idx := p.hopCursor
		if idx < 0 || idx >= len(ap.Nodes) {
			idx = 0
		}
		if ref := graphNodeToRef(ap.Nodes[idx]); ref != nil {
			return ref
		}
		for _, n := range ap.Nodes {
			if ref := graphNodeToRef(n); ref != nil {
				return ref
			}
		}
	case RBACTabChokes:
		if cp := p.SelectedChokePoint(); cp != nil {
			return graphNodeToRef(cp.Node)
		}
	case RBACTabMatrix:
		if p.matrix != nil && len(p.matrix.Rows) > 0 {
			i := p.cursors[RBACTabMatrix]
			if i >= 0 && i < len(p.matrix.Rows) {
				sub := p.matrix.Rows[i].Subject
				if sub.Kind == rbacv1.ServiceAccountKind {
					return &k8s.ResourceRef{Kind: k8s.KindServiceAccounts, Namespace: sub.Namespace, Name: sub.Name}
				}
			}
		}
	case RBACTabRisky:
		i := p.cursors[RBACTabRisky]
		if i >= 0 && i < len(p.risky) && p.risky[i].kind != "" {
			return &k8s.ResourceRef{Kind: p.risky[i].kind, Namespace: p.risky[i].namespace, Name: p.risky[i].name}
		}
	}
	return nil
}

func (p *RBACPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return p, nil
	}
	visRows := styles.MaxInt(p.height-14, 4)
	ns := "default"
	if p.ctx != nil && p.ctx.Namespace != "" {
		ns = p.ctx.Namespace
	}

	switch km.String() {
	case "h", "left":
		p.NextTab(-1)
	case "l", "right":
		p.NextTab(1)
	case "j", "down":
		p.move(1, visRows)
	case "k", "up":
		p.move(-1, visRows)
	case "pgdown":
		p.move(styles.MaxInt(visRows/2, 3), visRows)
	case "pgup":
		p.move(-styles.MaxInt(visRows/2, 3), visRows)
	case "f":
		if p.activeTab == RBACTabPaths {
			p.StepHop(1)
		}
	case "b":
		if p.activeTab == RBACTabPaths {
			p.StepHop(-1)
		}
	case "W":
		return p, appctx.EmitCmd(p.ctx, appctx.OpenWhoCanModalMsg{DefaultNS: ns})
	case "I":
		if ref := p.SelectedJumpTarget(); ref != nil && ref.Kind == k8s.KindServiceAccounts {
			return p, appctx.EmitCmd(p.ctx, appctx.OpenCanIModalMsg{SANamespace: ref.Namespace, SAName: ref.Name, DefaultNS: ref.Namespace})
		}
		return p, appctx.EmitCmd(p.ctx, appctx.OpenCanIModalMsg{DefaultNS: ns})
	case "R":
		cp := p.SelectedChokePoint()
		if cp == nil {
			return p, toastCmd(p.ctx, "Select a Choke Point or Attack Path with a remediation plan", true)
		}
		plan := cp.Remediation
		if plan == nil && p.report != nil && p.report.Graph != nil {
			plan = rbac.SynthesizeRemediation(p.report.Graph, cp, p.report.Paths)
		}
		if plan == nil {
			return p, toastCmd(p.ctx, "No automated remediation plan available for this node", true)
		}
		return p, appctx.EmitCmd(p.ctx, appctx.OpenRemediationModalMsg{ChokePoint: cp, Plan: plan})
	case "G":
		ref := p.SelectedJumpTarget()
		if ref == nil {
			return p, toastCmd(p.ctx, "Select a ServiceAccount, Role, or Binding to generate least-privilege policy", true)
		}
		return p, appctx.EmitCmd(p.ctx, appctx.OpenPolicyPreviewMsg{
			Detail: &k8s.ResourceDetail{Kind: ref.Kind, Namespace: ref.Namespace, Name: ref.Name},
		})
	case "E":
		if p.report == nil {
			return p, toastCmd(p.ctx, "No RBAC report loaded to export", true)
		}
		return p, appctx.EmitCmd(p.ctx, appctx.ExportRBACReportMsg{Report: p.report})
	case "enter":
		if ref := p.SelectedJumpTarget(); ref != nil {
			return p, appctx.EmitCmd(p.ctx, appctx.JumpRelationMsg{Ref: ref})
		}
	}
	return p, nil
}

func (p *RBACPage) View() string {
	innerW := p.width - 2
	innerH := p.height - 2
	if innerW < 34 || innerH < 10 {
		return ""
	}

	currentCtx := "offline"
	namespace := "all"
	if p.ctx != nil {
		currentCtx = p.ctx.CurrentContextName()
		if p.ctx.Namespace != "" {
			namespace = p.ctx.Namespace
		}
	}

	var lines []string
	statusStr := "Press 'r' to rescan"
	if p.scanning {
		statusStr = "Analyzing RBAC attack graph..."
	} else if p.report != nil {
		statusStr = p.report.Summary()
	}

	headerLine := styles.Title.Render(" RBAC Governance & Attack Paths") + "  " +
		styles.PillOn.Render("ctx: "+currentCtx) + " " +
		styles.PillOff.Render("ns: "+namespace) + "  " +
		styles.Muted.Render(statusStr)
	lines = append(lines, headerLine)

	var tabs []string
	for i, lbl := range rbacTabLabels {
		count := 0
		if p.report != nil {
			switch RBACTabKind(i) {
			case RBACTabPaths:
				count = len(p.report.Paths)
			case RBACTabChokes:
				count = len(p.report.ChokePoints)
			case RBACTabMatrix:
				if p.matrix != nil {
					count = len(p.matrix.Rows)
				}
			case RBACTabRisky:
				count = len(p.risky)
			}
		}
		txt := fmt.Sprintf("%s (%d)", lbl, count)
		if RBACTabKind(i) == p.activeTab {
			tabs = append(tabs, styles.TabActive.Render(" "+txt+" "))
		} else {
			tabs = append(tabs, styles.TabInactive.Render(" "+txt+" "))
		}
	}
	tabLine := " " + strings.Join(tabs, " ") + "  " + styles.Muted.Render("[h/l: Tab | W: Who-Can | R: Remediate | E: Export]")
	lines = append(lines, tabLine)
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))

	remH := styles.MaxInt(innerH-len(lines), 4)
	var tabLines []string
	switch p.activeTab {
	case RBACTabPaths:
		tabLines = p.renderPathsTab(innerW, remH)
	case RBACTabChokes:
		tabLines = p.renderChokesTab(innerW, remH)
	case RBACTabMatrix:
		tabLines = p.renderMatrixTab(innerW, remH)
	case RBACTabRisky:
		tabLines = p.renderRiskyTab(innerW, remH)
	}
	lines = append(lines, tabLines...)

	for len(lines) < innerH {
		lines = append(lines, "")
	}
	if len(lines) > innerH {
		lines = lines[:innerH]
	}

	box := styles.Panel
	if p.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}

func (p *RBACPage) renderPathsTab(w, h int) []string {
	if p.report == nil {
		return []string{"", styles.Muted.Render("  Building pure-Go in-memory RBAC Attack Graph...")}
	}
	if len(p.report.Paths) == 0 {
		return []string{
			"",
			"  " + styles.OK.Render("OK: No multi-hop RBAC privilege escalation paths detected."),
			"",
			styles.Muted.Render(fmt.Sprintf("  Graph Stats: %d vertices, %d directed edges analyzed in %dms.", p.report.GraphNodes, p.report.GraphEdges, p.report.DurationMs)),
			styles.Muted.Render("  Tip: Press 'W' to run instant Who-Can queries or 'h/l' to inspect Access Matrix & Risk Scores."),
		}
	}

	detailH := styles.MaxInt(h*48/100, 8)
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(RBACTabPaths)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	var lines []string
	primW := styles.MaxInt(w-74, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("SEV", 6)+" "+
			styles.PadTrunc("SCORE", 5)+" "+
			styles.PadTrunc("HOPS", 4)+" "+
			styles.PadTrunc("ENTRY", 30)+" "+
			styles.PadTrunc("TARGET SINK", 22)+" "+
			styles.PadTrunc("KEY PRIMITIVE / CHOKE", primW),
	))

	end := styles.MinInt(len(p.report.Paths), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		ap := p.report.Paths[i]
		prim := strings.Join(ap.KeyPrimitives, " -> ")
		if ap.ChokePointLabel != "" {
			prim += " [" + ap.ChokePointLabel + "]"
		}
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			styles.PadTrunc(shortRBACSevLabel(ap.Severity), 6),
			styles.PadTrunc(fmt.Sprintf("%d", ap.Score), 5),
			styles.PadTrunc(fmt.Sprintf("%d", ap.AttackHops), 4),
			styles.PadTrunc(ap.Entry.DisplayName(), 30),
			styles.PadTrunc(ap.Sink.ID, 22),
			styles.PadTrunc(prim, primW),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForRBACSeverity(ap.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if sel := p.SelectedPath(); sel != nil {
		lines = append(lines, " "+styles.Title.Render("Selected Attack Chain Detail")+
			"  "+styles.Muted.Render("(Enter: Jump Node | f/b: Step Hop | R: Preview Remediation Patch)"))

		hopLimit := styles.MaxInt(detailH-3, 3)
		for i, n := range sel.Nodes {
			if i >= hopLimit {
				lines = append(lines, "  "+styles.Muted.Render(fmt.Sprintf("... (%d more hop(s))", len(sel.Nodes)-hopLimit)))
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
				indent := strings.Repeat("  ", styles.MinInt(i, 4))
				eLabel := string(e.Kind)
				if e.RuleID != "" {
					eLabel += ", " + e.RuleID
				}
				if e.Weight > 0 {
					eLabel += fmt.Sprintf(", w=%d", e.Weight)
				}
				hopLine = fmt.Sprintf("%s└─(%s)─> [%d] %s%s", indent, eLabel, i+1, n.DisplayName(), chokeTag)
			}
			hopLine = styles.PadTrunc(hopLine, w-1)
			if i == p.hopCursor {
				lines = append(lines, styles.SelectedRow.Render(hopLine))
			} else if chokeTag != "" {
				lines = append(lines, styles.Warn.Render(hopLine))
			} else if n.Kind == rbac.NodeSink {
				lines = append(lines, styles.Err.Render(hopLine))
			} else {
				lines = append(lines, styles.Text.Render(hopLine))
			}
		}

		if cp := p.SelectedChokePoint(); cp != nil && cp.Remediation != nil {
			lines = append(lines, " "+styles.OK.Render("Minimal Remediation: ")+
				styles.Text.Render(styles.PadTrunc(cp.Remediation.KubectlCmd+"  (Press R)", styles.MaxInt(w-23, 20))))
		}
	}
	return lines
}

func (p *RBACPage) renderChokesTab(w, h int) []string {
	if p.report == nil || len(p.report.ChokePoints) == 0 {
		return []string{"", "  " + styles.OK.Render("OK: No actionable RBAC choke points detected.")}
	}

	detailH := 7
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(RBACTabChokes)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	var lines []string
	actW := styles.MaxInt(w-78, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("RANK", 5)+" "+
			styles.PadTrunc("CHOKE POINT TARGET", 32)+" "+
			styles.PadTrunc("PATHS CUT", 14)+" "+
			styles.PadTrunc("CUM%", 7)+" "+
			styles.PadTrunc("SEVERED", 8)+" "+
			styles.PadTrunc("REMEDIATION ACTION", actW),
	))

	end := styles.MinInt(len(p.report.ChokePoints), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		cp := p.report.ChokePoints[i]
		act := "-"
		if cp.Remediation != nil {
			act = cp.Remediation.ActionType
		}
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			styles.PadTrunc(fmt.Sprintf("#%d", cp.Rank), 5),
			styles.PadTrunc(cp.Node.DisplayName(), 32),
			styles.PadTrunc(fmt.Sprintf("%d/%d (%.0f%%)", cp.CoveredPaths, cp.TotalPaths, cp.CoveragePct), 14),
			styles.PadTrunc(fmt.Sprintf("%.0f%%", cp.CumulativeCoveragePct), 7),
			styles.PadTrunc(fmt.Sprintf("%d", cp.SeveredEntries), 8),
			styles.PadTrunc(act, actW),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else if cp.Rank <= 3 {
			lines = append(lines, styles.Warn.Render(row))
		} else {
			lines = append(lines, styles.Text.Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if cp := p.SelectedChokePoint(); cp != nil {
		lines = append(lines, " "+styles.Title.Render(fmt.Sprintf("Choke Point #%d: %s", cp.Rank, cp.Node.DisplayName()))+
			"  "+styles.Muted.Render("(R: Preview/Export/Dry-Run Patch | Enter: Jump to Resource)"))
		lines = append(lines, " "+styles.SubTitle.Render("Sinks Cut: ")+styles.Text.Render(strings.Join(cp.ReachableSinks, ", ")))
		if cp.Remediation != nil {
			lines = append(lines, " "+styles.OK.Render("Command:   ")+styles.Text.Render(styles.PadTrunc(cp.Remediation.KubectlCmd, styles.MaxInt(w-13, 20))))
			lines = append(lines, " "+styles.Muted.Render("Safety:    "+styles.PadTrunc(cp.Remediation.SafetyNotes, styles.MaxInt(w-13, 20))))
		}
	}
	return lines
}

func (p *RBACPage) renderMatrixTab(w, h int) []string {
	var lines []string
	lines = append(lines, " "+styles.Muted.Render("Press 'W' to run reverse Who-Can lookup | Legend: G=get L=list W=watch C=create U=update P=patch D=delete *=all"))
	if p.matrix == nil || len(p.matrix.Rows) == 0 {
		lines = append(lines, "", "  "+styles.Muted.Render("No non-system RBAC matrix rows available. Press 'W' to query any verb/resource."))
		return lines
	}

	cols := []string{"secrets", "pods", "pods/exec", "sa/token", "deployments", "roles", "bindings", "nodes/proxy"}
	subW := styles.MinInt(styles.MaxInt(w-len(cols)*10-8, 22), 34)
	hdr := " " + styles.PadTrunc("SUBJECT", subW) + " " + styles.PadTrunc("SEV", 5)
	for _, c := range cols {
		hdr += " " + styles.PadTrunc(c, 9)
	}
	lines = append(lines, styles.TableHeader.Render(hdr))

	listH := styles.MaxInt(h-3, 3)
	idx := int(RBACTabMatrix)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	end := styles.MinInt(len(p.matrix.Rows), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		r := p.matrix.Rows[i]
		row := " " + styles.PadTrunc(string(r.Subject.Key), subW) + " " + styles.PadTrunc(shortRBACSevLabel(r.MaxSeverity), 5)
		for _, c := range cols {
			val := "-"
			if cell, ok := r.Cells[c]; ok {
				val = cell.Compact
			}
			row += " " + styles.PadTrunc(val, 9)
		}
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForRBACSeverity(r.MaxSeverity).Render(row))
		}
	}
	return lines
}

func (p *RBACPage) renderRiskyTab(w, h int) []string {
	rows := p.risky
	if len(rows) == 0 {
		return []string{"", "  " + styles.OK.Render("OK: No elevated non-system Pods or ServiceAccounts detected.")}
	}

	detailH := 6
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(RBACTabRisky)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	var lines []string
	sinkW := styles.MaxInt(w-76, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("SCORE", 6)+" "+
			styles.PadTrunc("SEV", 6)+" "+
			styles.PadTrunc("TYPE", 14)+" "+
			styles.PadTrunc("TARGET", 26)+" "+
			styles.PadTrunc("EXPOSURE", 14)+" "+
			styles.PadTrunc("PATHS", 5)+" "+
			styles.PadTrunc("REACHABLE SINKS", sinkW),
	))

	end := styles.MinInt(len(rows), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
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
			styles.PadTrunc(fmt.Sprintf("%d/100", r.score), 6),
			styles.PadTrunc(shortRBACSevLabel(r.severity), 6),
			styles.PadTrunc(r.entityType, 14),
			styles.PadTrunc(target, 26),
			styles.PadTrunc(r.exposure, 14),
			styles.PadTrunc(fmt.Sprintf("%d", r.paths), 5),
			styles.PadTrunc(sinks, sinkW),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForRBACSeverity(r.severity).Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if p.cursors[idx] >= 0 && p.cursors[idx] < len(rows) {
		sel := rows[p.cursors[idx]]
		lines = append(lines, " "+styles.Title.Render(fmt.Sprintf("Joint Risk Score Breakdown: %d/100 [%s]", sel.score, sel.severity.String()))+
			"  "+styles.Muted.Render("(Enter: Jump to Resource)"))
		for bi, f := range sel.breakdown {
			if bi >= 4 {
				break
			}
			lines = append(lines, "   "+styles.SubTitle.Render(styles.PadTrunc(f.Name, 18))+" "+
				styles.Warn.Render(styles.PadTrunc(f.Impact, 7))+" "+
				styles.Text.Render(styles.PadTrunc(f.Detail, styles.MaxInt(w-30, 20))))
		}
	}
	return lines
}

func buildRiskyRows(rep *rbac.RBACReport) []riskyItemRow {
	if rep == nil {
		return nil
	}
	var out []riskyItemRow
	for _, ws := range rep.WorkloadScores {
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
	for _, sc := range rep.SubjectScores {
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
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		return out[i].name < out[j].name
	})
	return out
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

func shortRBACSevLabel(s rbac.Severity) string {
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
		return lipgloss.NewStyle().Foreground(styles.ColorRed)
	case rbac.SeverityHigh:
		return lipgloss.NewStyle().Foreground(styles.ColorYellow)
	case rbac.SeverityMedium:
		return lipgloss.NewStyle().Foreground(styles.ColorPeach)
	default:
		return styles.Text
	}
}
