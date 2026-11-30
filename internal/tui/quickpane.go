package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
)

type quickPane struct {
	open       bool
	loading    bool
	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	detail     *k8s.ResourceDetail

	activeSide int // 0 = left (Image & Command), 1 = right (Relations)
	leftVP     viewport.Model
	rightVP    viewport.Model
	vpReady    bool
	lastLeftW  int
	lastRightW int
}

func (qp *quickPane) openFor(kind k8s.ResourceKind, ns, name string) {
	qp.open = true
	qp.targetKind = kind
	qp.targetNS = ns
	qp.targetName = name
	qp.loading = true
	qp.detail = nil
	qp.activeSide = 0
	if qp.vpReady {
		qp.leftVP.GotoTop()
		qp.rightVP.GotoTop()
		qp.leftVP.SetContent(styleMuted.Render(" Loading Image, Command & Args..."))
		qp.rightVP.SetContent(styleMuted.Render(" Loading Relations..."))
	}
}

func (qp *quickPane) matchesTarget(kind k8s.ResourceKind, ns, name string) bool {
	return qp.open && qp.targetKind == kind && qp.targetNS == ns && qp.targetName == name
}

func (qp *quickPane) setDetail(d *k8s.ResourceDetail) {
	qp.detail = d
	qp.loading = false
	if qp.vpReady {
		qp.leftVP.GotoTop()
		qp.rightVP.GotoTop()
		qp.rebuildContent(qp.lastLeftW, qp.lastRightW)
	}
}

func (qp *quickPane) close() {
	qp.open = false
	qp.loading = false
	qp.detail = nil
	qp.targetKind = ""
	qp.targetNS = ""
	qp.targetName = ""
	qp.activeSide = 0
}

func (qp *quickPane) activeVP() *viewport.Model {
	if qp.activeSide == 1 {
		return &qp.rightVP
	}
	return &qp.leftVP
}

func (qp *quickPane) rebuildContent(leftW, rightW int) {
	if !qp.vpReady {
		return
	}
	if leftW < 20 {
		leftW = 20
	}
	if rightW < 20 {
		rightW = 20
	}
	qp.lastLeftW = leftW
	qp.lastRightW = rightW
	if qp.loading {
		qp.leftVP.SetContent(styleMuted.Render(" Loading Image, Command & Args..."))
		qp.rightVP.SetContent(styleMuted.Render(" Loading Relations..."))
		return
	}
	if qp.detail == nil {
		qp.leftVP.SetContent(styleErr.Render(" Failed to load details"))
		qp.rightVP.SetContent(styleErr.Render(" Failed to load relations"))
		return
	}
	qp.leftVP.SetContent(buildQuickLeftBody(qp.detail, leftW))
	qp.rightVP.SetContent(buildQuickRightBody(qp.detail, rightW))
}

func (qp *quickPane) render(width, height int, focused bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 30 || innerH < 5 {
		return ""
	}

	id := qp.targetName
	if qp.targetNS != "" {
		id = qp.targetNS + "/" + qp.targetName
	}
	titleLeft := styleTitle.Render(fmt.Sprintf(" Quick Inspect [%s] %s", qp.targetKind.DisplayName(), id))
	if qp.detail != nil {
		titleLeft += "  " + healthStyle(qp.detail.Health).Render("● "+qp.detail.Status)
	}

	// Left: ~56% (Image & Command need horizontal breathing room); Right: ~44% (Relations)
	// Layout inside innerW: leftW + " │ " (3 chars) + rightW = innerW
	leftW := maxInt((innerW-3)*56/100, 24)
	rightW := maxInt(innerW-3-leftW, 20)
	vpH := maxInt(innerH-4, 2) // topBar + rule + subHeader + divider

	needRebuild := false
	if !qp.vpReady {
		qp.leftVP = viewport.New(leftW, vpH)
		qp.rightVP = viewport.New(rightW, vpH)
		qp.vpReady = true
		needRebuild = true
	} else {
		if qp.leftVP.Width != leftW || qp.rightVP.Width != rightW {
			qp.leftVP.Width = leftW
			qp.rightVP.Width = rightW
			needRebuild = true
		}
		if qp.leftVP.Height != vpH || qp.rightVP.Height != vpH {
			qp.leftVP.Height = vpH
			qp.rightVP.Height = vpH
		}
	}
	if needRebuild {
		qp.rebuildContent(leftW, rightW)
	}

	hint := styleMuted.Render("Tab:Focus  Space:Close")
	if focused {
		hint = stylePillOn.Render("FOCUSED") + " " + styleMuted.Render("<-/->:Left/Right  Up/Dn:Scroll  Space:Close")
	}
	topBar := joinLeftRight(titleLeft, hint, innerW)

	// Sub-headers for Left (Containers) & Right (Relations)
	leftCount := 0
	rightCount := 0
	leftTitle := "Summary"
	if qp.detail != nil {
		rightCount = len(qp.detail.Relations)
		if len(qp.detail.Containers) > 0 {
			leftCount = len(qp.detail.Containers)
			leftTitle = fmt.Sprintf("Images & Command (%d)", leftCount)
		}
	} else {
		leftTitle = "Images & Command"
	}
	rightTitle := fmt.Sprintf("Relations (%d)", rightCount)

	leftHdrStyle := styleSubTitle
	rightHdrStyle := styleSubTitle
	if focused && qp.activeSide == 0 {
		leftHdrStyle = styleTabActive
	} else if focused && qp.activeSide == 1 {
		rightHdrStyle = styleTabActive
	}
	leftPct := styleMuted.Render(fmt.Sprintf("%3.0f%%", qp.leftVP.ScrollPercent()*100))
	rightPct := styleMuted.Render(fmt.Sprintf("%3.0f%%", qp.rightVP.ScrollPercent()*100))

	leftSub := joinLeftRight(leftHdrStyle.Render(" "+leftTitle+" "), leftPct, leftW)
	rightSub := joinLeftRight(rightHdrStyle.Render(" "+rightTitle+" "), rightPct, rightW)

	leftCol := leftSub + "\n" + styleMuted.Render(strings.Repeat("─", leftW)) + "\n" + qp.leftVP.View()
	rightCol := rightSub + "\n" + styleMuted.Render(strings.Repeat("─", rightW)) + "\n" + qp.rightVP.View()

	divLines := make([]string, vpH+2)
	for i := range divLines {
		divLines[i] = styleMuted.Render(" │ ")
	}
	divider := strings.Join(divLines, "\n")

	splitBody := lipgloss.JoinHorizontal(lipgloss.Top, leftCol, divider, rightCol)
	full := topBar + "\n" + styleMuted.Render(strings.Repeat("─", innerW)) + "\n" + splitBody

	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(full)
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
				healthStyle(c.Health).Render("● "+role+c.Name),
				styleMuted.Render(st),
			))
			for _, line := range wrapLabeledField("  Image:   ", c.Image, width, styleKeyHint, styleText) {
				b.WriteString(line + "\n")
			}
			cmdStr := "(default entrypoint)"
			if len(c.Command) > 0 {
				cmdStr = formatShellSlice(c.Command)
			}
			for _, line := range wrapLabeledField("  Command: ", cmdStr, width, styleKeyHint, styleText) {
				b.WriteString(line + "\n")
			}
			if len(c.Args) > 0 {
				for _, line := range wrapLabeledField("  Args:    ", formatShellSlice(c.Args), width, styleKeyHint, styleText) {
					b.WriteString(line + "\n")
				}
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}

	// Non-container resource fallback: concise Summary fields
	if len(d.Sections) > 0 {
		for _, kv := range d.Sections[0].Items {
			for _, line := range wrapLabeledField(" "+padTrunc(kv.Key+":", 14)+" ", kv.Value, width, styleMuted, styleText) {
				b.WriteString(line + "\n")
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}
	return styleMuted.Render(" No container image/command for this resource")
}

func buildQuickRightBody(d *k8s.ResourceDetail, width int) string {
	if len(d.Relations) == 0 {
		return styleMuted.Render(" No directly related resources")
	}
	var b strings.Builder
	relW := minInt(16, maxInt(width*28/100, 10))
	kindW := minInt(14, maxInt(width*24/100, 8))
	targetW := maxInt(width-relW-kindW-4, 12)

	b.WriteString(" " + styleTableHeader.Render(
		padTrunc("RELATION", relW)+" "+
			padTrunc("KIND", kindW)+" "+
			padTrunc("TARGET", targetW),
	) + "\n")
	for _, r := range d.Relations {
		target := r.Name
		if r.Namespace != "" {
			target = r.Namespace + "/" + r.Name
		}
		if r.Status != "" {
			target += " (" + r.Status + ")"
		}
		row := fmt.Sprintf(" %s %s %s",
			padTrunc(r.Relation, relW),
			padTrunc(string(r.Kind), kindW),
			padTrunc(target, targetW),
		)
		b.WriteString(healthStyle(r.Health).Render(row) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// wrapLabeledField renders a prefix label + multi-line space-wrapped value with clean hanging indent.
// It splits on whitespace first (never splitting CLI flags like --advertise-address at hyphens),
// and only hard-wraps individual tokens that exceed the available line width.
func wrapLabeledField(label, value string, totalWidth int, labelStyle, valStyle interface{ Render(...string) string }) []string {
	prefixLen := len(label)
	valW := maxInt(totalWidth-prefixLen, 14)
	parts := wrapSpacesOnly(value, valW)
	indent := strings.Repeat(" ", prefixLen)

	out := make([]string, 0, len(parts))
	for i, p := range parts {
		if i == 0 {
			out = append(out, labelStyle.Render(label)+valStyle.Render(p))
		} else {
			out = append(out, indent+valStyle.Render(p))
		}
	}
	return out
}

func wrapSpacesOnly(s string, maxW int) []string {
	if maxW < 4 || len(s) == 0 {
		return []string{s}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur := ""
	flush := func() {
		if cur != "" {
			lines = append(lines, cur)
			cur = ""
		}
	}
	for _, w := range words {
		if len(w) > maxW {
			flush()
			for len(w) > maxW {
				cut := maxW
				if slash := strings.LastIndexByte(w[:maxW], '/'); slash > maxW/3 {
					cut = slash + 1
				}
				lines = append(lines, w[:cut])
				w = w[cut:]
			}
			cur = w
			continue
		}
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= maxW {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	flush()
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func formatShellSlice(items []string) string {
	out := make([]string, len(items))
	for i, s := range items {
		if strings.ContainsAny(s, " \t\n") {
			out[i] = fmt.Sprintf("%q", s)
		} else {
			out[i] = s
		}
	}
	return strings.Join(out, " ")
}
