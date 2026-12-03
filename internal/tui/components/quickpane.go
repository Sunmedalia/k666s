package components

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// QuickPane is the bottom split-pane inspector (Left: Images/Command/Config/Evidence | Right: Relations).
type QuickPane struct {
	ctx        *appctx.Context
	open       bool
	loading    bool
	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	detail     *k8s.ResourceDetail
	finding    *diag.Finding

	activeSide int // 0 = left (Images & Command / Config / Evidence), 1 = right (Relations)
	leftVP     viewport.Model
	vpReady    bool
	lastLeftW  int

	relCursor int
	relOffset int

	width   int
	height  int
	focused bool
}

// NewQuickPane returns a closed QuickPane model.
func NewQuickPane(ctx *appctx.Context) *QuickPane {
	return &QuickPane{ctx: ctx}
}

func (qp *QuickPane) Init() tea.Cmd       { return nil }
func (qp *QuickPane) IsOpen() bool        { return qp.open }
func (qp *QuickPane) ActiveSide() int     { return qp.activeSide }
func (qp *QuickPane) SetActiveSide(side int) {
	if side != 1 {
		qp.activeSide = 0
		return
	}
	qp.activeSide = 1
}
func (qp *QuickPane) RelCursor() int      { return qp.relCursor }
func (qp *QuickPane) Detail() *k8s.ResourceDetail { return qp.detail }
func (qp *QuickPane) Finding() *diag.Finding      { return qp.finding }
func (qp *QuickPane) SetFocused(f bool)           { qp.focused = f }
func (qp *QuickPane) SetSize(w, h int)            { qp.width = w; qp.height = h }

// OpenFor prepares QuickPane for a newly selected resource while async detail loads.
func (qp *QuickPane) OpenFor(kind k8s.ResourceKind, ns, name string) {
	qp.open = true
	qp.targetKind = kind
	qp.targetNS = ns
	qp.targetName = name
	qp.loading = true
	qp.detail = nil
	qp.finding = nil
	qp.activeSide = 0
	qp.relCursor = 0
	qp.relOffset = 0
	if qp.vpReady {
		qp.leftVP.GotoTop()
		qp.leftVP.SetContent(styles.Muted.Render(" Loading Image, Command & Args..."))
	}
}

// OpenForFinding prepares QuickPane with diagnostic Finding evidence and causal chain relations.
func (qp *QuickPane) OpenForFinding(f *diag.Finding) {
	if f == nil {
		return
	}
	cp := *f
	qp.open = true
	qp.targetKind = cp.Kind
	qp.targetNS = cp.Namespace
	qp.targetName = cp.Name
	qp.loading = true
	qp.detail = nil
	qp.finding = &cp
	qp.activeSide = 0
	qp.relCursor = 0
	qp.relOffset = 0
	if qp.vpReady {
		qp.leftVP.GotoTop()
		qp.rebuildLeft(qp.lastLeftW)
	}
}

// MatchesTarget returns true if QuickPane is currently showing (kind, ns, name).
func (qp *QuickPane) MatchesTarget(kind k8s.ResourceKind, ns, name string) bool {
	return qp.open && qp.targetKind == kind && qp.targetNS == ns && qp.targetName == name
}

// SetDetail populates QuickPane with loaded detail data.
func (qp *QuickPane) SetDetail(d *k8s.ResourceDetail) {
	qp.detail = d
	qp.loading = false
	qp.relCursor = 0
	qp.relOffset = 0
	if qp.vpReady {
		qp.leftVP.GotoTop()
		qp.rebuildLeft(qp.lastLeftW)
	}
}

// SetLoadError marks loading finished with error display.
func (qp *QuickPane) SetLoadError() {
	qp.loading = false
	qp.rebuildLeft(qp.lastLeftW)
}

// Close collapses QuickPane and clears target state.
func (qp *QuickPane) Close() {
	qp.open = false
	qp.loading = false
	qp.detail = nil
	qp.finding = nil
	qp.targetKind = ""
	qp.targetNS = ""
	qp.targetName = ""
	qp.activeSide = 0
	qp.relCursor = 0
	qp.relOffset = 0
}

func (qp *QuickPane) effectiveRelations() []k8s.ResourceRef {
	seen := make(map[string]bool)
	var out []k8s.ResourceRef
	add := func(r k8s.ResourceRef) {
		k := string(r.Kind) + "|" + r.Namespace + "|" + r.Name
		if seen[k] || r.Name == "" {
			return
		}
		seen[k] = true
		out = append(out, r)
	}
	if qp.finding != nil {
		for _, r := range qp.finding.Related {
			add(r)
		}
	}
	if qp.detail != nil {
		for _, r := range qp.detail.Relations {
			add(r)
		}
	}
	return out
}

func (qp *QuickPane) moveRel(delta int) {
	rels := qp.effectiveRelations()
	if len(rels) == 0 {
		return
	}
	n := len(rels)
	if delta == -1 && qp.relCursor == 0 {
		qp.relCursor = n - 1
	} else if delta == 1 && qp.relCursor == n-1 {
		qp.relCursor = 0
	} else {
		qp.relCursor += delta
		if qp.relCursor < 0 {
			qp.relCursor = 0
		}
		if qp.relCursor >= n {
			qp.relCursor = n - 1
		}
	}
}

// SelectedRelation returns the currently highlighted related resource.
func (qp *QuickPane) SelectedRelation() *k8s.ResourceRef {
	rels := qp.effectiveRelations()
	if qp.relCursor < 0 || qp.relCursor >= len(rels) {
		return nil
	}
	r := rels[qp.relCursor]
	return &r
}

// Update handles keyboard navigation when QuickPane holds focus.
func (qp *QuickPane) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return qp, nil
	}
	switch km.String() {
	case " ", "esc":
		qp.Close()
		return qp, appctx.EmitCmd(qp.ctx, appctx.CloseQuickPaneMsg{})
	case "left", "h":
		qp.activeSide = 0
		return qp, nil
	case "right", "l":
		qp.activeSide = 1
		return qp, nil
	case "up", "k":
		if qp.activeSide == 1 {
			qp.moveRel(-1)
			return qp, nil
		}
		var cmd tea.Cmd
		qp.leftVP, cmd = qp.leftVP.Update(msg)
		return qp, cmd
	case "down", "j":
		if qp.activeSide == 1 {
			qp.moveRel(1)
			return qp, nil
		}
		var cmd tea.Cmd
		qp.leftVP, cmd = qp.leftVP.Update(msg)
		return qp, cmd
	case "g":
		if qp.activeSide == 1 {
			qp.relCursor = 0
			qp.relOffset = 0
		} else {
			qp.leftVP.GotoTop()
		}
		return qp, nil
	case "G":
		if qp.activeSide == 1 {
			if n := len(qp.effectiveRelations()); n > 0 {
				qp.relCursor = n - 1
			}
		} else {
			qp.leftVP.GotoBottom()
		}
		return qp, nil
	case "enter":
		if qp.activeSide == 1 {
			if rel := qp.SelectedRelation(); rel != nil {
				return qp, appctx.EmitCmd(qp.ctx, appctx.JumpRelationMsg{Ref: rel})
			}
			return qp, nil
		}
		if d := qp.detail; d != nil {
			return qp, appctx.EmitCmd(qp.ctx, appctx.OpenDetailMsg{Kind: d.Kind, Namespace: d.Namespace, Name: d.Name, Detail: d})
		}
		return qp, nil
	case "d":
		if d := qp.detail; d != nil {
			return qp, appctx.EmitCmd(qp.ctx, appctx.OpenDetailMsg{Kind: d.Kind, Namespace: d.Namespace, Name: d.Name, Detail: d})
		}
		return qp, nil
	case "L":
		if d := qp.detail; d != nil && d.Kind.SupportsLogs() {
			return qp, appctx.EmitCmd(qp.ctx, appctx.OpenLogsMsg{Kind: d.Kind, Namespace: d.Namespace, Name: d.Name})
		}
		return qp, nil
	case "y":
		if d := qp.detail; d != nil {
			return qp, appctx.EmitCmd(qp.ctx, appctx.OpenYAMLMsg{Kind: d.Kind, Namespace: d.Namespace, Name: d.Name, RawObj: d.RawObject})
		}
		return qp, nil
	default:
		if qp.activeSide == 0 {
			var cmd tea.Cmd
			qp.leftVP, cmd = qp.leftVP.Update(msg)
			return qp, cmd
		}
		return qp, nil
	}
}

// HelpBindings returns contextual footer key hints for the currently focused QuickPane block.
func (qp *QuickPane) HelpBindings() []key.Binding {
	if qp.activeSide == 1 {
		return []key.Binding{
			keys.Hint("j/k", "Select"),
			keys.Hint("Enter", "Jump"),
			keys.Hint("Tab", "NextPane"),
			keys.Hint("Shift+Tab", "PrevPane"),
			keys.Hint("h/<-", "LeftPane"),
			keys.Hint("d", "Details"),
			keys.Hint("y", "YAML"),
			keys.Hint("Space/Esc", "Close"),
		}
	}
	h := []key.Binding{
		keys.Hint("j/k", "Scroll"),
		keys.Hint("Tab", "Relations"),
		keys.Hint("Shift+Tab", "Main"),
		keys.Hint("l/->", "Relations"),
		keys.Hint("Enter/d", "Details"),
	}
	if qp.detail != nil && qp.detail.Kind.SupportsLogs() {
		h = append(h, keys.Hint("L", "Logs"))
	}
	h = append(h,
		keys.Hint("y", "YAML"),
		keys.Hint("Space/Esc", "Close"),
	)
	return h
}

func (qp *QuickPane) rebuildLeft(leftW int) {
	if !qp.vpReady {
		return
	}
	if leftW < 20 {
		leftW = 20
	}
	qp.lastLeftW = leftW
	if qp.finding != nil {
		qp.leftVP.SetContent(buildQuickFindingBody(qp.finding, qp.detail, leftW))
		return
	}
	if qp.loading {
		qp.leftVP.SetContent(styles.Muted.Render(" Loading Image, Command & Args..."))
		return
	}
	if qp.detail == nil {
		qp.leftVP.SetContent(styles.Err.Render(" Failed to load details"))
		return
	}
	qp.leftVP.SetContent(buildQuickLeftBody(qp.detail, leftW))
}

// View renders the split bottom quick inspect panel.
func (qp *QuickPane) View() string {
	innerW := qp.width - 2
	innerH := qp.height - 2
	if innerW < 30 || innerH < 5 {
		return ""
	}

	id := qp.targetName
	if qp.targetNS != "" {
		id = qp.targetNS + "/" + qp.targetName
	}
	titleLeft := styles.Title.Render(fmt.Sprintf(" Quick Inspect [%s] %s", qp.targetKind.DisplayName(), id))
	if qp.detail != nil {
		titleLeft += "  " + styles.HealthStyle(qp.detail.Health).Render("● "+qp.detail.Status)
	}

	leftW := styles.MaxInt((innerW-3)*56/100, 24)
	rightW := styles.MaxInt(innerW-3-leftW, 20)
	vpH := styles.MaxInt(innerH-4, 2)

	needRebuild := false
	if !qp.vpReady {
		qp.leftVP = viewport.New(leftW, vpH)
		qp.vpReady = true
		needRebuild = true
	} else {
		if qp.leftVP.Width != leftW {
			qp.leftVP.Width = leftW
			needRebuild = true
		}
		if qp.leftVP.Height != vpH {
			qp.leftVP.Height = vpH
		}
	}
	if needRebuild {
		qp.rebuildLeft(leftW)
	}

	leftBadge := "CMD/IMAGE"
	if qp.finding != nil {
		leftBadge = "EVIDENCE"
	} else if qp.detail != nil && len(qp.detail.Containers) == 0 {
		leftBadge = "CONFIG"
	} else if qp.targetKind == k8s.KindIngresses {
		leftBadge = "CONFIG"
	}

	hint := styles.Muted.Render("Tab:Focus  Space:Close")
	if qp.focused {
		badge := leftBadge
		detailHint := "j/k:Scroll  Tab/->:Relations  Space:Close"
		shortHint := "Tab:Relations"
		if qp.activeSide == 1 {
			badge = "RELATIONS"
			detailHint = "j/k:Pick  Enter:Jump  Tab:Next  Space:Close"
			shortHint = "Tab:Next"
		}
		fullHint := styles.PillOn.Render(badge) + " " + styles.Muted.Render(detailHint)
		if lipgloss.Width(titleLeft)+lipgloss.Width(fullHint)+2 <= innerW {
			hint = fullHint
		} else {
			hint = styles.PillOn.Render(badge) + " " + styles.Muted.Render(shortHint)
		}
	}
	topBar := styles.JoinLeftRight(titleLeft, hint, innerW)

	leftTitle := "Images & Command"
	rels := qp.effectiveRelations()
	rightCount := len(rels)
	if qp.finding != nil {
		leftTitle = "Diagnostic Evidence"
	} else if qp.detail != nil {
		if len(qp.detail.Containers) > 0 {
			leftTitle = fmt.Sprintf("Images & Command (%d)", len(qp.detail.Containers))
		} else if qp.detail.Kind == k8s.KindIngresses {
			leftTitle = "Ingress Config"
		} else {
			leftTitle = "Config & Summary"
		}
	} else if qp.targetKind == k8s.KindIngresses {
		leftTitle = "Ingress Config"
	}
	rightTitle := fmt.Sprintf("Relations (%d)", rightCount)
	if qp.finding != nil {
		rightTitle = fmt.Sprintf("Causal Chain & Relations (%d)", rightCount)
	}

	leftFocused := qp.focused && qp.activeSide == 0
	rightFocused := qp.focused && qp.activeSide == 1
	leftHdrStyle := styles.SubTitle
	rightHdrStyle := styles.SubTitle
	leftRuleStyle := styles.Muted
	rightRuleStyle := styles.Muted
	leftPctStyle := styles.Muted
	rightBadgeStyle := styles.Muted
	if leftFocused {
		leftHdrStyle = styles.TabActive
		leftRuleStyle = lipgloss.NewStyle().Foreground(styles.ColorPrimary)
		leftPctStyle = styles.KeyHint
	} else if rightFocused {
		rightHdrStyle = styles.TabActive
		rightRuleStyle = lipgloss.NewStyle().Foreground(styles.ColorPrimary)
		rightBadgeStyle = styles.KeyHint
	}
	leftPct := leftPctStyle.Render(fmt.Sprintf("%3.0f%%", qp.leftVP.ScrollPercent()*100))
	rightBadge := rightBadgeStyle.Render("Enter:Jump")
	if rightCount > 0 {
		rightBadge = rightBadgeStyle.Render(fmt.Sprintf("%d/%d Enter:Jump", qp.relCursor+1, rightCount))
	}

	leftSub := styles.JoinLeftRight(leftHdrStyle.Render(" "+leftTitle+" "), leftPct, leftW)
	rightSub := styles.JoinLeftRight(rightHdrStyle.Render(" "+rightTitle+" "), rightBadge, rightW)

	leftCol := leftSub + "\n" + leftRuleStyle.Render(strings.Repeat("─", leftW)) + "\n" + qp.leftVP.View()
	rightBody := qp.renderRightRelations(rightW, vpH, rightFocused)
	rightCol := rightSub + "\n" + rightRuleStyle.Render(strings.Repeat("─", rightW)) + "\n" + rightBody

	divLines := make([]string, vpH+2)
	for i := range divLines {
		divLines[i] = styles.Muted.Render(" │ ")
	}
	divider := strings.Join(divLines, "\n")

	splitBody := lipgloss.JoinHorizontal(lipgloss.Top, leftCol, divider, rightCol)
	full := topBar + "\n" + styles.Muted.Render(strings.Repeat("─", innerW)) + "\n" + splitBody

	box := styles.Panel
	if qp.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(full)
}

func (qp *QuickPane) renderRightRelations(width, height int, active bool) string {
	var lines []string
	rels := qp.effectiveRelations()
	if qp.loading && len(rels) == 0 {
		lines = append(lines, styles.Muted.Render(" Loading Relations..."))
	} else if qp.detail == nil && len(rels) == 0 {
		lines = append(lines, styles.Err.Render(" Failed to load relations"))
	} else if len(rels) == 0 {
		lines = append(lines, styles.Muted.Render(" No directly related resources"))
	} else {
		if qp.relCursor >= len(rels) {
			qp.relCursor = len(rels) - 1
		}
		if qp.relCursor < 0 {
			qp.relCursor = 0
		}

		relW := styles.MinInt(16, styles.MaxInt(width*28/100, 10))
		kindW := styles.MinInt(14, styles.MaxInt(width*24/100, 8))
		targetW := styles.MaxInt(width-relW-kindW-4, 12)

		lines = append(lines, " "+styles.TableHeader.Render(
			styles.PadTrunc("RELATION", relW)+" "+
				styles.PadTrunc("KIND", kindW)+" "+
				styles.PadTrunc("TARGET", targetW),
		))

		listH := styles.MaxInt(height-1, 1)
		if qp.relCursor < qp.relOffset {
			qp.relOffset = qp.relCursor
		}
		needed := 0
		for i := qp.relCursor; i >= qp.relOffset; i-- {
			h := relationRowHeight(rels[i], relW, kindW, targetW)
			if needed+h > listH && i < qp.relCursor {
				qp.relOffset = i + 1
				break
			}
			needed += h
		}
		if qp.relOffset < 0 {
			qp.relOffset = 0
		}

		used := 0
		for i := qp.relOffset; i < len(rels) && used < listH; i++ {
			r := rels[i]
			rowLines := renderWrappedRelationRow(r, relW, kindW, targetW, width, i == qp.relCursor && active)
			for _, rl := range rowLines {
				if used >= listH {
					break
				}
				lines = append(lines, rl)
				used++
			}
		}
	}

	for len(lines) < height {
		lines = append(lines, strings.Repeat(" ", width))
	}
	return strings.Join(lines[:height], "\n")
}

func relationRowHeight(r k8s.ResourceRef, relW, kindW, targetW int) int {
	target := r.Name
	if r.Namespace != "" {
		target = r.Namespace + "/" + r.Name
	}
	if r.Status != "" {
		target += " (" + r.Status + ")"
	}
	h := len(styles.WrapCellLines(r.Relation, relW))
	if kh := len(styles.WrapCellLines(string(r.Kind), kindW)); kh > h {
		h = kh
	}
	if th := len(styles.WrapCellLines(target, targetW)); th > h {
		h = th
	}
	return h
}

func renderWrappedRelationRow(r k8s.ResourceRef, relW, kindW, targetW, totalW int, selected bool) []string {
	target := r.Name
	if r.Namespace != "" {
		target = r.Namespace + "/" + r.Name
	}
	if r.Status != "" {
		target += " (" + r.Status + ")"
	}
	c0 := styles.WrapCellLines(r.Relation, relW)
	c1 := styles.WrapCellLines(string(r.Kind), kindW)
	c2 := styles.WrapCellLines(target, targetW)
	maxH := styles.MaxInt(len(c0), styles.MaxInt(len(c1), len(c2)))
	out := make([]string, 0, maxH)
	for li := 0; li < maxH; li++ {
		prefix := " "
		if li == 0 && selected {
			prefix = ">"
		}
		s0, s1, s2 := "", "", ""
		if li < len(c0) {
			s0 = c0[li]
		}
		if li < len(c1) {
			s1 = c1[li]
		}
		if li < len(c2) {
			s2 = c2[li]
		}
		row := styles.PadRightExact(fmt.Sprintf("%s%s %s %s", prefix, styles.PadRightExact(s0, relW), styles.PadRightExact(s1, kindW), styles.PadRightExact(s2, targetW)), totalW)
		if selected {
			out = append(out, styles.SelectedRow.Render(row))
		} else {
			out = append(out, styles.HealthStyle(r.Health).Render(row))
		}
	}
	return out
}

func buildQuickLeftBody(d *k8s.ResourceDetail, width int) string {
	var b strings.Builder
	if len(d.Containers) > 0 {
		for idx, c := range d.Containers {
			if idx > 0 {
				b.WriteString("\n")
			}
			role := ""
			if c.IsInit {
				role = "[Init] "
			}
			st := c.State
			if c.StateReason != "" {
				st += "(" + c.StateReason + ")"
			}
			b.WriteString(fmt.Sprintf(" %s  %s\n",
				styles.HealthStyle(c.Health).Render("● "+role+c.Name),
				styles.Muted.Render(st),
			))
			for _, line := range styles.WrapLabeledField("  Image:   ", c.Image, width, styles.KeyHint, styles.Text) {
				b.WriteString(line + "\n")
			}
			cmdStr := "(default entrypoint)"
			if len(c.Command) > 0 {
				cmdStr = styles.FormatShellSlice(c.Command)
			}
			for _, line := range styles.WrapLabeledField("  Command: ", cmdStr, width, styles.KeyHint, styles.Text) {
				b.WriteString(line + "\n")
			}
			if len(c.Args) > 0 {
				for _, line := range styles.WrapLabeledField("  Args:    ", styles.FormatShellSlice(c.Args), width, styles.KeyHint, styles.Text) {
					b.WriteString(line + "\n")
				}
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}

	if len(d.Sections) > 0 {
		for sIdx, sec := range d.Sections {
			if len(sec.Items) == 0 || sec.Title == "Labels" {
				continue
			}
			if sIdx > 0 {
				b.WriteString("\n")
			}
			b.WriteString(styles.SubTitle.Render(" "+sec.Title) + "\n")
			for _, kv := range sec.Items {
				valStyle := styles.Text
				if kv.Level != k8s.HealthOK {
					valStyle = styles.HealthStyle(kv.Level)
				}
				if len(kv.Key)+4 > width/2 {
					for _, kl := range styles.WrapCellLines(kv.Key+":", styles.MaxInt(width-2, 16)) {
						b.WriteString("  " + styles.KeyHint.Render(kl) + "\n")
					}
					for _, line := range styles.WrapLabeledField("    ", kv.Value, width, styles.Muted, valStyle) {
						b.WriteString(line + "\n")
					}
					continue
				}
				label := "  " + kv.Key + ": "
				if len(label) < 16 {
					label = "  " + styles.PadRightExact(kv.Key+":", 14) + " "
				}
				for _, line := range styles.WrapLabeledField(label, kv.Value, width, styles.KeyHint, valStyle) {
					b.WriteString(line + "\n")
				}
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}
	return styles.Muted.Render(" No container image/command for this resource")
}

func diagSeverityStyle(sev diag.Severity) lipgloss.Style {
	switch sev {
	case diag.SeverityCritical:
		return lipgloss.NewStyle().Foreground(styles.ColorRed)
	case diag.SeverityWarning:
		return lipgloss.NewStyle().Foreground(styles.ColorYellow)
	default:
		return styles.Text
	}
}

func buildQuickFindingBody(f *diag.Finding, d *k8s.ResourceDetail, width int) string {
	var b strings.Builder
	sevSt := diagSeverityStyle(f.Severity).Bold(true)
	hdr := fmt.Sprintf(" %s  %s", sevSt.Render("["+f.Severity.String()+"] "+f.RuleID), styles.Title.Render(f.Title))
	b.WriteString(hdr + "\n")
	if f.Pillar != "" || f.Category != "" {
		b.WriteString(fmt.Sprintf("  %s %s / %s\n", styles.Muted.Render("Pillar:"), f.Pillar, f.Category))
	}
	if f.Container != "" {
		b.WriteString(fmt.Sprintf("  %s %s\n", styles.Muted.Render("Container:"), f.Container))
	}
	for _, line := range styles.WrapLabeledField("  Root Cause: ", f.RootCause, width, styles.SubTitle, styles.Text) {
		b.WriteString(line + "\n")
	}
	if len(f.Evidence) > 0 {
		for _, line := range styles.WrapLabeledField("  Evidence:   ", strings.Join(f.Evidence, " | "), width, styles.KeyHint, styles.Text) {
			b.WriteString(line + "\n")
		}
	}
	for _, line := range styles.WrapLabeledField("  Suggestion: ", f.Suggestion, width, styles.OK, styles.Text) {
		b.WriteString(line + "\n")
	}
	if f.Explanation != nil && f.Explanation.Summary != "" {
		for _, line := range styles.WrapLabeledField("  AI Explain: ", f.Explanation.Summary, width, styles.TabActive, styles.Text) {
			b.WriteString(line + "\n")
		}
	}
	if d != nil {
		b.WriteString("\n" + styles.Muted.Render(strings.Repeat("─", styles.MaxInt(width-2, 16))) + "\n")
		b.WriteString(buildQuickLeftBody(d, width))
	}
	return strings.TrimRight(b.String(), "\n")
}
