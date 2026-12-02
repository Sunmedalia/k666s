package format

import (
	"fmt"
	"strings"
)

// ProgressBar renders a sleek colored gauge bar for CPU/Memory/Pod utilization using the active Theme.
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
	p := currentPalette()
	fillStyle := p.barOK
	if ratio >= 0.85 {
		fillStyle = p.barErr
	} else if ratio >= 0.65 {
		fillStyle = p.barWarn
	}
	barFill := fillStyle.Render(strings.Repeat("█", filled))
	barEmpty := p.barEmpty.Render(strings.Repeat("░", width-filled))
	pct := fmt.Sprintf(" %3.0f%%", ratio*100)
	return barFill + barEmpty + p.barSubtext.Render(pct)
}
