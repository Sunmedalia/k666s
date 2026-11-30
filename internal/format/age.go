package format

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// ProgressBar renders a sleek colored gauge bar for CPU/Memory/Pod utilization.
func ProgressBar(ratio float64, width int) string {
	if width < 4 {
		width = 4
	}
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	filled := int(ratio*float64(width) + 0.5)
	if filled > width {
		filled = width
	}
	fillColor := lipgloss.Color("#a6e3a1")
	if ratio >= 0.85 {
		fillColor = lipgloss.Color("#f38ba8")
	} else if ratio >= 0.65 {
		fillColor = lipgloss.Color("#f9e2af")
	}
	barFill := lipgloss.NewStyle().Foreground(fillColor).Render(strings.Repeat("█", filled))
	barEmpty := lipgloss.NewStyle().Foreground(lipgloss.Color("#313244")).Render(strings.Repeat("░", width-filled))
	pct := fmt.Sprintf(" %3.0f%%", ratio*100)
	return barFill + barEmpty + lipgloss.NewStyle().Foreground(lipgloss.Color("#a6adc8")).Render(pct)
}
