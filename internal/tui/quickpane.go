package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/x/ansi"
	"k666s/internal/k8s"
)

type quickPane struct {
	open       bool
	loading    bool
	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	detail     *k8s.ResourceDetail
	vp         viewport.Model
	vpReady    bool
	lastWidth  int
}

func (qp *quickPane) openFor(kind k8s.ResourceKind, ns, name string) {
	qp.open = true
	qp.targetKind = kind
	qp.targetNS = ns
	qp.targetName = name
	qp.loading = true
	qp.detail = nil
	if qp.vpReady {
		qp.vp.GotoTop()
		qp.vp.SetContent(styleMuted.Render("  Loading Image, Command, Args, and Relations..."))
	}
}

func (qp *quickPane) matchesTarget(kind k8s.ResourceKind, ns, name string) bool {
	return qp.open && qp.targetKind == kind && qp.targetNS == ns && qp.targetName == name
}

func (qp *quickPane) setDetail(d *k8s.ResourceDetail) {
	qp.detail = d
	qp.loading = false
	if qp.vpReady {
		qp.vp.GotoTop()
		qp.rebuildContent(qp.lastWidth)
	}
}

func (qp *quickPane) close() {
	qp.open = false
	qp.loading = false
	qp.detail = nil
	qp.targetKind = ""
	qp.targetNS = ""
	qp.targetName = ""
}

func (qp *quickPane) rebuildContent(contentW int) {
	if !qp.vpReady {
		return
	}
	if contentW < 24 {
		contentW = 24
	}
	qp.lastWidth = contentW
	if qp.loading {
		qp.vp.SetContent(styleMuted.Render("  Loading Image, Command, Args, and Relations..."))
		return
	}
	if qp.detail == nil {
		qp.vp.SetContent(styleErr.Render("  Failed to load resource details"))
		return
	}
	qp.vp.SetContent(buildQuickPaneBody(qp.detail, contentW))
}

func (qp *quickPane) render(width, height int, focused bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 4 {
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

	vpW := maxInt(innerW-2, 20)
	vpH := maxInt(innerH-2, 2)
	needRebuild := false
	if !qp.vpReady {
		qp.vp = viewport.New(vpW, vpH)
		qp.vpReady = true
		needRebuild = true
	} else {
		if qp.vp.Width != vpW {
			qp.vp.Width = vpW
			needRebuild = true
		}
		if qp.vp.Height != vpH {
			qp.vp.Height = vpH
		}
	}
	if needRebuild {
		qp.rebuildContent(vpW)
	}

	pct := styleMuted.Render(fmt.Sprintf("%3.0f%%", qp.vp.ScrollPercent()*100))
	hint := styleMuted.Render("Tab:Focus/Scroll  Space:Close")
	if focused {
		hint = stylePillOn.Render("FOCUSED") + " " + styleMuted.Render("Up/Dn/PgUp/PgDn:Scroll  Space:Close")
	}
	topBar := joinLeftRight(titleLeft, hint+"  "+pct, innerW)

	body := topBar + "\n" + styleMuted.Render(strings.Repeat("─", innerW)) + "\n" + qp.vp.View()
	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(body)
}

func buildQuickPaneBody(d *k8s.ResourceDetail, width int) string {
	var b strings.Builder

	// 1. Containers: Full multi-line wrapped Image, Command, and Args (NEVER truncated)
	if len(d.Containers) > 0 {
		b.WriteString(styleSubTitle.Render(fmt.Sprintf(" Containers (%d) — Image & Command", len(d.Containers))) + "\n")
		for _, c := range d.Containers {
			role := ""
			if c.IsInit {
				role = "[Init] "
			}
			st := c.State
			if c.StateReason != "" {
				st += "(" + c.StateReason + ")"
			}
			b.WriteString(fmt.Sprintf("  %s  %s\n",
				healthStyle(c.Health).Render("● "+role+c.Name),
				styleMuted.Render(st),
			))
			for _, line := range wrapLabeledField("    Image:   ", c.Image, width, styleKeyHint, styleText) {
				b.WriteString(line + "\n")
			}
			cmdStr := "(default entrypoint)"
			if len(c.Command) > 0 {
				cmdStr = formatShellSlice(c.Command)
			}
			for _, line := range wrapLabeledField("    Command: ", cmdStr, width, styleKeyHint, styleText) {
				b.WriteString(line + "\n")
			}
			if len(c.Args) > 0 {
				for _, line := range wrapLabeledField("    Args:    ", formatShellSlice(c.Args), width, styleKeyHint, styleText) {
					b.WriteString(line + "\n")
				}
			}
		}
		b.WriteString("\n")
	}

	// 2. Relations
	b.WriteString(styleSubTitle.Render(fmt.Sprintf(" Relations (%d)", len(d.Relations))) + "\n")
	if len(d.Relations) == 0 {
		b.WriteString(styleMuted.Render("  No directly related resources\n"))
	} else {
		relW := 18
		kindW := 16
		targetW := 32
		statusW := maxInt(width-relW-kindW-targetW-6, 12)
		b.WriteString("  " + styleTableHeader.Render(
			padTrunc("RELATION", relW)+" "+
				padTrunc("KIND", kindW)+" "+
				padTrunc("TARGET", targetW)+" "+
				padTrunc("STATUS", statusW),
		) + "\n")
		for _, r := range d.Relations {
			target := r.Name
			if r.Namespace != "" {
				target = r.Namespace + "/" + r.Name
			}
			row := fmt.Sprintf("  %s %s %s %s",
				padTrunc(r.Relation, relW),
				padTrunc(string(r.Kind), kindW),
				padTrunc(target, targetW),
				padTrunc(r.Status, statusW),
			)
			b.WriteString(healthStyle(r.Health).Render(row) + "\n")
		}
	}

	// Fallback summary info if resource has neither containers nor relations
	if len(d.Containers) == 0 && len(d.Relations) == 0 && len(d.Sections) > 0 {
		b.WriteString("\n" + styleSubTitle.Render(" Summary") + "\n")
		for _, kv := range d.Sections[0].Items {
			for _, line := range wrapLabeledField("  "+padTrunc(kv.Key+":", 16)+" ", kv.Value, width, styleMuted, styleText) {
				b.WriteString(line + "\n")
			}
		}
	}

	return strings.TrimRight(b.String(), "\n")
}

// wrapLabeledField renders a prefix label + multi-line wrapped value with clean hanging indent.
func wrapLabeledField(label, value string, totalWidth int, labelStyle, valStyle interface{ Render(...string) string }) []string {
	prefixLen := len(label)
	valW := maxInt(totalWidth-prefixLen, 16)
	wrapped := ansi.Hardwrap(value, valW, true)
	parts := strings.Split(wrapped, "\n")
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
