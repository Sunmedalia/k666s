package tui

import (
	"k666s/internal/tui/styles"
)

// ApplyPalette updates the active TUI theme palette globally across all pages and components.
func ApplyPalette(p styles.Palette) {
	styles.ApplyPalette(p)
}
