package modals

import (
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

func (h *Host) handleConfirmKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "n", "N":
		h.Close()
		return h.closeModalCmd()
	case "d", "D":
		if h.confirm.ActionType == "quarantine" {
			h.confirm.QuarDetachLabels = !h.confirm.QuarDetachLabels
		}
		return nil
	case "c", "C":
		if h.confirm.ActionType == "quarantine" {
			h.confirm.QuarCNINativeDeny = !h.confirm.QuarCNINativeDeny
		}
		return nil
	case "y", "Y":
		act := h.confirm
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.ExecuteConfirmActionMsg{Action: act}),
		)
	case "enter":
		// Require explicit 'y' for external plugin execution to avoid accidental double-Enter triggers.
		if h.confirm.ActionType == "plugin" {
			return nil
		}
		act := h.confirm
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.ExecuteConfirmActionMsg{Action: act}),
		)
	}
	return nil
}

func (h *Host) renderConfirm(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW/2, 54), 80)
	confirmHint := "y / Enter: Confirm"
	if h.confirm.ActionType == "plugin" {
		confirmHint = "y: Confirm"
	}
	var b strings.Builder
	b.WriteString(styles.Err.Render("! "+h.title) + "\n\n")
	b.WriteString(styles.Text.Render(h.confirm.Message) + "\n")
	if h.confirm.ActionType == "quarantine" {
		b.WriteString("\n" + styles.SubTitle.Render("Containment Safeguards (Additive NetworkPolicy Defense):") + "\n")
		dMark := "[ ]"
		if h.confirm.QuarDetachLabels {
			dMark = "[x]"
		}
		cMark := "[ ]"
		if h.confirm.QuarCNINativeDeny {
			cMark = "[x]"
		}
		b.WriteString(styles.Text.Render("  "+dMark+" (d) Detach business labels (backup/restore; bypasses label-based Allow NetworkPolicies)") + "\n")
		b.WriteString(styles.Text.Render("  "+cMark+" (c) Apply CNI-native explicit Deny (Calico/Cilium CRD)") + "\n")
		if h.confirm.QuarPreviewWarning != "" {
			b.WriteString("\n" + styles.Warn.Render("WARN: "+h.confirm.QuarPreviewWarning) + "\n")
		}
	}
	b.WriteString("\n" + styles.PillWarn.Render(confirmHint) + "   " + styles.PillOff.Render("n / Esc: Cancel"))
	return boxW, b.String()
}

func (h *Host) handleScaleKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyBackspace:
		if len(h.input) > 0 {
			h.input = h.input[:len(h.input)-1]
		}
	case tea.KeyEnter:
		v, err := strconv.Atoi(strings.TrimSpace(h.input))
		if err != nil || v < 0 {
			h.inputErr = "Enter a valid non-negative integer"
			return nil
		}
		kind, ns, name := h.targetKind, h.targetNS, h.targetName
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.ScaleWorkloadMsg{
				Kind:      kind,
				Namespace: ns,
				Name:      name,
				Replicas:  int32(v),
			}),
		)
	case tea.KeyRunes:
		for _, r := range msg.Runes {
			if r >= '0' && r <= '9' {
				h.input += string(r)
			}
		}
	}
	return nil
}

func (h *Host) renderScale() (int, string) {
	boxW := 54
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	b.WriteString(styles.Text.Render("New Replicas: ") + styles.TabActive.Render(h.input+"_") + "\n")
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Apply  |  Esc: Cancel"))
	return boxW, b.String()
}
