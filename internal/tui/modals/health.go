package modals

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/diag"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

var healthExportFormats = []struct {
	label  string
	format string
}{
	{"Markdown (.md)", "md"},
	{"JSON (.json)", "json"},
	{"Interactive HTML (.html)", "html"},
	{"SARIF v2.1.0 (.sarif)", "sarif"},
	{"JUnit XML (.xml)", "junit"},
}

func (h *Host) OpenHealthExport() {
	h.kind = KindHealthExport
	h.title = "Export Diagnostics Report"
	h.options = make([]string, len(healthExportFormats))
	for i, f := range healthExportFormats {
		h.options[i] = f.label
	}
	h.filter = ""
	h.cursor = 0
	h.inputErr = ""
}

func (h *Host) OpenHealthJump(f *diag.Finding) {
	h.kind = KindHealthJump
	h.title = "Causal Chain Jump Target"
	h.cursor = 0
	h.inputErr = ""
	h.healthRefs = nil
	if f != nil {
		h.healthRefs = append(h.healthRefs, k8s.ResourceRef{
			Relation:  "Primary Target",
			Kind:      f.Kind,
			Namespace: f.Namespace,
			Name:      f.Name,
			Status:    f.Title,
		})
		h.healthRefs = append(h.healthRefs, f.Related...)
	}
}

func (h *Host) OpenHealthIgnore(f *diag.Finding) {
	if f == nil {
		return
	}
	cp := *f
	h.kind = KindHealthIgnore
	h.title = fmt.Sprintf("Mute / Ignore Finding (%s)", f.RuleID)
	h.healthFinding = &cp
	h.healthSnippet = diag.BuildExcludeSnippet(cp)
	h.inputErr = ""
}

func (h *Host) OpenHealthExplain(f *diag.Finding, loading bool, outText, errText string) {
	h.kind = KindHealthExplain
	if f != nil {
		cp := *f
		h.healthFinding = &cp
		h.title = fmt.Sprintf("AI Root-Cause Explain (%s %s)", f.RuleID, f.TargetID())
	} else {
		h.title = "AI Root-Cause Explain"
	}
	h.healthExplaining = loading
	h.healthExplainOut = outText
	h.healthExplainErr = errText
	h.inputErr = ""
}

func (h *Host) SetHealthExplainResult(ruleID, targetID, container, title, outText, errText string) bool {
	if h.kind != KindHealthExplain {
		return false
	}
	if h.healthFinding != nil {
		if h.healthFinding.RuleID != ruleID || h.healthFinding.TargetID() != targetID {
			return false
		}
		if container != "" && h.healthFinding.Container != "" && h.healthFinding.Container != container {
			return false
		}
		if title != "" && h.healthFinding.Title != "" && h.healthFinding.Title != title {
			return false
		}
	}
	h.healthExplaining = false
	h.healthExplainOut = outText
	h.healthExplainErr = errText
	return true
}

func (h *Host) handleHealthExportKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyUp:
		if len(healthExportFormats) > 0 {
			h.cursor = (h.cursor - 1 + len(healthExportFormats)) % len(healthExportFormats)
		}
	case tea.KeyDown:
		if len(healthExportFormats) > 0 {
			h.cursor = (h.cursor + 1) % len(healthExportFormats)
		}
	case tea.KeyEnter:
		idx := h.cursor
		if idx < 0 || idx >= len(healthExportFormats) {
			idx = 0
		}
		fmtName := healthExportFormats[idx].format
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.ExportHealthReportMsg{Format: fmtName}),
		)
	case tea.KeyRunes:
		switch msg.String() {
		case "k":
			h.cursor = (h.cursor - 1 + len(healthExportFormats)) % len(healthExportFormats)
		case "j":
			h.cursor = (h.cursor + 1) % len(healthExportFormats)
		case "q":
			h.Close()
			return h.closeModalCmd()
		}
	}
	return nil
}

func (h *Host) renderHealthExport(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW/2, 46), 64)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	for i, opt := range h.options {
		row := styles.PadTrunc("  "+opt, boxW-6)
		if i == h.cursor {
			b.WriteString(styles.SelectedRow.Render(row) + "\n")
		} else {
			b.WriteString(styles.Text.Render(row) + "\n")
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Up/Down: Pick Format  |  Enter: Export to File  |  Esc: Cancel"))
	return boxW, b.String()
}

func (h *Host) handleHealthJumpKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyUp:
		if len(h.healthRefs) > 0 {
			h.cursor = (h.cursor - 1 + len(h.healthRefs)) % len(h.healthRefs)
		}
	case tea.KeyDown:
		if len(h.healthRefs) > 0 {
			h.cursor = (h.cursor + 1) % len(h.healthRefs)
		}
	case tea.KeyEnter:
		if len(h.healthRefs) > 0 && h.cursor >= 0 && h.cursor < len(h.healthRefs) {
			ref := h.healthRefs[h.cursor]
			h.Close()
			return tea.Batch(
				h.closeModalCmd(),
				h.emit(appctx.OpenDetailMsg{
					Kind:      ref.Kind,
					Namespace: ref.Namespace,
					Name:      ref.Name,
				}),
			)
		}
		h.Close()
		return h.closeModalCmd()
	case tea.KeyRunes:
		switch msg.String() {
		case "k":
			if len(h.healthRefs) > 0 {
				h.cursor = (h.cursor - 1 + len(h.healthRefs)) % len(h.healthRefs)
			}
		case "j":
			if len(h.healthRefs) > 0 {
				h.cursor = (h.cursor + 1) % len(h.healthRefs)
			}
		case "q":
			h.Close()
			return h.closeModalCmd()
		}
	}
	return nil
}

func (h *Host) renderHealthJump(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW*65/100, 56), 88)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	if len(h.healthRefs) == 0 {
		b.WriteString(styles.Muted.Render("  No related resources available\n"))
	} else {
		if h.cursor >= len(h.healthRefs) {
			h.cursor = len(h.healthRefs) - 1
		}
		for i, r := range h.healthRefs {
			tgt := r.Name
			if r.Namespace != "" {
				tgt = r.Namespace + "/" + r.Name
			}
			row := styles.PadTrunc(fmt.Sprintf("  %-18s %-16s %s", r.Relation, string(r.Kind), tgt), boxW-6)
			if i == h.cursor {
				b.WriteString(styles.SelectedRow.Render(row) + "\n")
			} else {
				b.WriteString(styles.HealthStyle(r.Health).Render(row) + "\n")
			}
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Up/Down: Select  |  Enter: Open Details  |  Esc: Cancel"))
	return boxW, b.String()
}

func (h *Host) handleHealthIgnoreKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyEnter:
		if h.healthFinding != nil {
			f := *h.healthFinding
			h.Close()
			return tea.Batch(
				h.closeModalCmd(),
				h.emit(appctx.MuteHealthFindingMsg{Finding: f}),
			)
		}
		h.Close()
		return h.closeModalCmd()
	case tea.KeyRunes:
		if msg.String() == "q" {
			h.Close()
			return h.closeModalCmd()
		}
	}
	return nil
}

func (h *Host) renderHealthIgnore(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW*70/100, 58), 86)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n")
	b.WriteString(styles.Muted.Render("Spinach YAML snippet for .k666s-diag.yaml:") + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	for _, ln := range strings.Split(strings.TrimRight(h.healthSnippet, "\n"), "\n") {
		b.WriteString(styles.Text.Render(styles.PadTrunc(" "+ln, boxW-6)) + "\n")
	}
	b.WriteString("\n" + styles.PillOn.Render("Enter: Mute for This Session") + "   " + styles.PillOff.Render("Esc: Close"))
	return boxW, b.String()
}

func (h *Host) handleHealthExplainKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "enter", "q":
		h.Close()
		return h.closeModalCmd()
	}
	return nil
}

func (h *Host) renderHealthExplain(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW*72/100, 58), 90)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	switch {
	case h.healthExplaining:
		b.WriteString("\n  " + styles.Warn.Render("Generating anonymized AI root-cause explanation...") + "\n")
	case h.healthExplainErr != "":
		for _, ln := range styles.WrapSpacesOnly(h.healthExplainErr, boxW-8) {
			b.WriteString("  " + styles.Warn.Render(ln) + "\n")
		}
	case h.healthExplainOut != "":
		for _, rawLn := range strings.Split(h.healthExplainOut, "\n") {
			if strings.TrimSpace(rawLn) == "" {
				b.WriteString("\n")
				continue
			}
			for _, wl := range styles.WrapSpacesOnly(rawLn, boxW-8) {
				b.WriteString("  " + styles.Text.Render(wl) + "\n")
			}
		}
	default:
		b.WriteString("  " + styles.Muted.Render("No explanation output.") + "\n")
	}
	b.WriteString("\n" + styles.Muted.Render("Esc / Enter: Close"))
	return boxW, b.String()
}
