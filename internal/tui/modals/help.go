package modals

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

func (h *Host) handleHelpKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "?", "q", "enter":
		h.Close()
		return h.closeModalCmd()
	}
	return nil
}

func (h *Host) renderHelp(termW, termH int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW-10, 62), 96)
	lines := strings.Split(keys.FullHelpText, "\n")
	maxH := styles.MaxInt(termH-8, 12)
	if len(lines) > maxH {
		lines = lines[:maxH]
	}
	content := styles.Title.Render("k666s Keyboard Shortcuts") + "  " +
		styles.Muted.Render("(Esc / ? to close)") + "\n\n" +
		strings.Join(lines, "\n")
	return boxW, content
}
