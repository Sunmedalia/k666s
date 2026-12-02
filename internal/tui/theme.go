package tui

import (
	"k666s/internal/config"
	"k666s/internal/tui/styles"
)

// ApplyPalette updates the active TUI theme palette globally across all pages and components.
func ApplyPalette(p styles.Palette) {
	styles.ApplyPalette(p)
}

// ApplyTheme updates both TUI styles and internal/format highlighters from *config.Theme.
func ApplyTheme(t *config.Theme) {
	styles.ApplyTheme(t)
}
