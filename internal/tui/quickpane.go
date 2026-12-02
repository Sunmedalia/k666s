package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/k8s"
)

type quickPane struct {
	open       bool
	loading    bool
	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	detail     *k8s.ResourceDetail
	finding    *diag.Finding

	activeSide int // 0 = left (Images & Command), 1 = right (Relations)
	leftVP     viewport.Model
	vpReady    bool
	lastLeftW  int

	relCursor int
	relOffset int
}

func (qp *quickPane) openFor(kind k8s.ResourceKind, ns, name string) {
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
		qp.leftVP.SetContent(styleMuted.Render(" Loading Image, Command & Args..."))
	}
}

func (qp *quickPane) openForFinding(f *diag.Finding) {
	if f == nil {
		return
	}
	cp := *f
	qp.open = true
	qp.targetKind = f.Kind
	qp.targetNS = f.Namespace
	qp.targetName = f.Name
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

func (qp *quickPane) matchesTarget(kind k8s.ResourceKind, ns, name string) bool {
	return qp.open && qp.targetKind == kind && qp.targetNS == ns && qp.targetName == name
}

func (qp *quickPane) setDetail(d *k8s.ResourceDetail) {
	qp.detail = d
	qp.loading = false
	qp.relCursor = 0
	qp.relOffset = 0
	if qp.vpReady {
		qp.leftVP.GotoTop()
		qp.rebuildLeft(qp.lastLeftW)
	}
}

func (qp *quickPane) close() {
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

func (qp *quickPane) effectiveRelations() []k8s.ResourceRef {
	var out []k8s.ResourceRef
	seen := make(map[string]bool)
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

func (qp *quickPane) moveRel(delta int) {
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

func (qp *quickPane) selectedRelation() *k8s.ResourceRef {
	rels := qp.effectiveRelations()
	if qp.relCursor < 0 || qp.relCursor >= len(rels) {
		return nil
	}
	r := rels[qp.relCursor]
	return &r
}

func (qp *quickPane) rebuildLeft(leftW int) {
	if !qp.vpReady {
		return
	}
	if leftW < 20 {
		leftW = 20
	}
	qp.lastLeftW = leftW
	if qp.finding != nil {
		body := buildQuickFindingBody(qp.finding, qp.detail, leftW)
		qp.leftVP.SetContent(body)
		return
	}
	if qp.loading {
		qp.leftVP.SetContent(styleMuted.Render(" Loading Image, Command & Args..."))
		return
	}
	if qp.detail == nil {
		qp.leftVP.SetContent(styleErr.Render(" Failed to load details"))
		return
	}
	qp.leftVP.SetContent(buildQuickLeftBody(qp.detail, leftW))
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

	// Left: ~56% (Image & Command); Right: ~44% (Interactive Relations)
	leftW := maxInt((innerW-3)*56/100, 24)
	rightW := maxInt(innerW-3-leftW, 20)
	vpH := maxInt(innerH-4, 2)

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

	hint := styleMuted.Render("Tab:Focus  Space:Close")
	if focused {
		if qp.activeSide == 1 {
			hint = stylePillOn.Render("RELATIONS") + " " + styleMuted.Render("Up/Dn:Pick  Enter:Jump  <-:Left  Space:Close")
		} else {
			hint = stylePillOn.Render("CMD/IMAGE") + " " + styleMuted.Render("Up/Dn:Scroll  ->:Relations  Space:Close")
		}
	}
	topBar := joinLeftRight(titleLeft, hint, innerW)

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

	leftHdrStyle := styleSubTitle
	rightHdrStyle := styleSubTitle
	if focused && qp.activeSide == 0 {
		leftHdrStyle = styleTabActive
	} else if focused && qp.activeSide == 1 {
		rightHdrStyle = styleTabActive
	}
	leftPct := styleMuted.Render(fmt.Sprintf("%3.0f%%", qp.leftVP.ScrollPercent()*100))
	rightBadge := styleMuted.Render("Enter:Jump")
	if rightCount > 0 {
		rightBadge = styleMuted.Render(fmt.Sprintf("%d/%d Enter:Jump", qp.relCursor+1, rightCount))
	}

	leftSub := joinLeftRight(leftHdrStyle.Render(" "+leftTitle+" "), leftPct, leftW)
	rightSub := joinLeftRight(rightHdrStyle.Render(" "+rightTitle+" "), rightBadge, rightW)

	leftCol := leftSub + "\n" + styleMuted.Render(strings.Repeat("─", leftW)) + "\n" + qp.leftVP.View()
	rightBody := qp.renderRightRelations(rightW, vpH, focused && qp.activeSide == 1)
	rightCol := rightSub + "\n" + styleMuted.Render(strings.Repeat("─", rightW)) + "\n" + rightBody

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

func (qp *quickPane) renderRightRelations(width, height int, active bool) string {
	var lines []string
	rels := qp.effectiveRelations()
	if qp.loading && len(rels) == 0 {
		lines = append(lines, styleMuted.Render(" Loading Relations..."))
	} else if qp.detail == nil && len(rels) == 0 {
		lines = append(lines, styleErr.Render(" Failed to load relations"))
	} else if len(rels) == 0 {
		lines = append(lines, styleMuted.Render(" No directly related resources"))
	} else {
		if qp.relCursor >= len(rels) {
			qp.relCursor = len(rels) - 1
		}
		if qp.relCursor < 0 {
			qp.relCursor = 0
		}

		relW := minInt(16, maxInt(width*28/100, 10))
		kindW := minInt(14, maxInt(width*24/100, 8))
		targetW := maxInt(width-relW-kindW-4, 12)

		lines = append(lines, " "+styleTableHeader.Render(
			padTrunc("RELATION", relW)+" "+
				padTrunc("KIND", kindW)+" "+
				padTrunc("TARGET", targetW),
		))

		listH := maxInt(height-1, 1)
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
	h := len(wrapCellLines(r.Relation, relW))
	if kh := len(wrapCellLines(string(r.Kind), kindW)); kh > h {
		h = kh
	}
	if th := len(wrapCellLines(target, targetW)); th > h {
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
	c0 := wrapCellLines(r.Relation, relW)
	c1 := wrapCellLines(string(r.Kind), kindW)
	c2 := wrapCellLines(target, targetW)
	maxH := maxInt(len(c0), maxInt(len(c1), len(c2)))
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
		row := padRightExact(fmt.Sprintf("%s%s %s %s", prefix, padRightExact(s0, relW), padRightExact(s1, kindW), padRightExact(s2, targetW)), totalW)
		if selected {
			out = append(out, styleSelectedRow.Render(row))
		} else {
			out = append(out, healthStyle(r.Health).Render(row))
		}
	}
	return out
}

func buildQuickFindingBody(f *diag.Finding, d *k8s.ResourceDetail, width int) string {
	var b strings.Builder
	sevSt := styleForDiagSeverity(f.Severity).Bold(true)
	hdr := fmt.Sprintf(" %s  %s", sevSt.Render("["+f.Severity.String()+"] "+f.RuleID), styleTitle.Render(f.Title))
	b.WriteString(hdr + "\n")
	if f.Pillar != "" || f.Category != "" {
		b.WriteString(fmt.Sprintf("  %s %s / %s\n", styleMuted.Render("Pillar:"), f.Pillar, f.Category))
	}
	if f.Container != "" {
		b.WriteString(fmt.Sprintf("  %s %s\n", styleMuted.Render("Container:"), f.Container))
	}
	for _, line := range wrapLabeledField("  Root Cause: ", f.RootCause, width, styleSubTitle, styleText) {
		b.WriteString(line + "\n")
	}
	if len(f.Evidence) > 0 {
		for _, line := range wrapLabeledField("  Evidence:   ", strings.Join(f.Evidence, " | "), width, styleKeyHint, styleText) {
			b.WriteString(line + "\n")
		}
	}
	for _, line := range wrapLabeledField("  Suggestion: ", f.Suggestion, width, styleOK, styleText) {
		b.WriteString(line + "\n")
	}
	if f.Explanation != nil && f.Explanation.Summary != "" {
		for _, line := range wrapLabeledField("  AI Explain: ", f.Explanation.Summary, width, styleTabActive, styleText) {
			b.WriteString(line + "\n")
		}
	}
	if d != nil {
		b.WriteString("\n" + styleMuted.Render(strings.Repeat("─", maxInt(width-2, 16))) + "\n")
		b.WriteString(buildQuickLeftBody(d, width))
	}
	return strings.TrimRight(b.String(), "\n")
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

	if len(d.Sections) > 0 {
		for sIdx, sec := range d.Sections {
			if len(sec.Items) == 0 || sec.Title == "Labels" {
				continue
			}
			if sIdx > 0 {
				b.WriteString("\n")
			}
			b.WriteString(styleSubTitle.Render(" "+sec.Title) + "\n")
			for _, kv := range sec.Items {
				valStyle := styleText
				if kv.Level != k8s.HealthOK {
					valStyle = healthStyle(kv.Level)
				}
				if len(kv.Key)+4 > width/2 {
					for _, kl := range wrapCellLines(kv.Key+":", maxInt(width-2, 16)) {
						b.WriteString("  " + styleKeyHint.Render(kl) + "\n")
					}
					for _, line := range wrapLabeledField("    ", kv.Value, width, styleMuted, valStyle) {
						b.WriteString(line + "\n")
					}
					continue
				}
				label := "  " + kv.Key + ": "
				if len(label) < 16 {
					label = "  " + padRightExact(kv.Key+":", 14) + " "
				}
				for _, line := range wrapLabeledField(label, kv.Value, width, styleKeyHint, valStyle) {
					b.WriteString(line + "\n")
				}
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}
	return styleMuted.Render(" No container image/command for this resource")
}

// wrapLabeledField renders a prefix label + multi-line space-wrapped value with clean hanging indent.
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
		rs := []rune(w)
		if len(rs) > maxW {
			flush()
			for len(rs) > maxW {
				cut := maxW
				for j := maxW - 1; j > maxW/3; j-- {
					if rs[j] == '/' {
						cut = j + 1
						break
					}
				}
				lines = append(lines, string(rs[:cut]))
				rs = rs[cut:]
			}
			cur = string(rs)
			continue
		}
		if cur == "" {
			cur = w
		} else if len([]rune(cur))+1+len(rs) <= maxW {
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
