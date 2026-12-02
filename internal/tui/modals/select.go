package modals

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

func (h *Host) filteredOptions() []string {
	if h.filter == "" {
		return h.options
	}
	q := strings.ToLower(h.filter)
	var out []string
	for _, o := range h.options {
		if strings.Contains(strings.ToLower(o), q) {
			out = append(out, o)
		}
	}
	return out
}

func (h *Host) selectedOption() string {
	opts := h.filteredOptions()
	if h.cursor >= 0 && h.cursor < len(opts) {
		return opts[h.cursor]
	}
	return ""
}

func (h *Host) handleSelectKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyUp:
		opts := h.filteredOptions()
		if len(opts) > 0 {
			h.cursor = (h.cursor - 1 + len(opts)) % len(opts)
		}
	case tea.KeyDown:
		opts := h.filteredOptions()
		if len(opts) > 0 {
			h.cursor = (h.cursor + 1) % len(opts)
		}
	case tea.KeyBackspace:
		if len(h.filter) > 0 {
			rs := []rune(h.filter)
			h.filter = string(rs[:len(rs)-1])
			h.cursor = 0
		}
	case tea.KeyEnter:
		chosen := h.selectedOption()
		mk := h.kind
		ns, name := h.targetNS, h.targetName
		h.Close()
		if chosen == "" {
			return h.closeModalCmd()
		}
		switch mk {
		case KindSelectNamespace:
			return tea.Batch(h.closeModalCmd(), h.emit(appctx.SwitchNamespaceMsg{Namespace: chosen}))
		case KindSelectContext:
			return tea.Batch(h.closeModalCmd(), h.emit(appctx.SwitchContextMsg{ContextName: chosen}))
		case KindSelectContainer:
			return tea.Batch(h.closeModalCmd(), h.emit(appctx.LaunchExecContainerMsg{Namespace: ns, PodName: name, Container: chosen}))
		case KindSelectSkin:
			return tea.Batch(h.closeModalCmd(), h.emit(appctx.SwitchSkinMsg{SkinName: chosen}))
		}
		return h.closeModalCmd()
	case tea.KeyRunes, tea.KeySpace:
		h.filter += msg.String()
		h.cursor = 0
	}
	return nil
}

func (h *Host) renderSelect(termW, termH int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW/2, 42), 64)
	opts := h.filteredOptions()
	if h.cursor >= len(opts) {
		h.cursor = styles.MaxInt(0, len(opts)-1)
	}
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n")
	b.WriteString(styles.Muted.Render("Filter: ") + styles.TabActive.Render(h.filter+"_") + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	maxItems := styles.MinInt(styles.MaxInt(termH-14, 6), 16)
	start := 0
	if h.cursor >= maxItems {
		start = h.cursor - maxItems + 1
	}
	end := styles.MinInt(len(opts), start+maxItems)
	if len(opts) == 0 {
		b.WriteString(styles.Muted.Render("  No matching options\n"))
	} else {
		for i := start; i < end; i++ {
			row := styles.PadTrunc("  "+opts[i], boxW-6)
			if i == h.cursor {
				b.WriteString(styles.SelectedRow.Render(row) + "\n")
			} else {
				b.WriteString(styles.Text.Render(row) + "\n")
			}
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Select  |  Esc: Cancel"))
	return boxW, b.String()
}
