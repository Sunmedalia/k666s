package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"k666s/internal/k8s"
)

// Theme colors (Catppuccin Mocha inspired: crisp, calm, high-contrast).
var (
	colorPrimary   = lipgloss.Color("#89b4fa") // soft blue
	colorAccent    = lipgloss.Color("#cba6f7") // mauve
	colorCyan      = lipgloss.Color("#89dceb") // sky cyan
	colorGreen     = lipgloss.Color("#a6e3a1") // healthy green
	colorYellow    = lipgloss.Color("#f9e2af") // warning yellow
	colorRed       = lipgloss.Color("#f38ba8") // error red
	colorPeach     = lipgloss.Color("#fab387") // orange
	colorText      = lipgloss.Color("#cdd6f4") // main text
	colorSubtext   = lipgloss.Color("#a6adc8") // secondary text
	colorMuted     = lipgloss.Color("#6c7086") // dim text
	colorBorder    = lipgloss.Color("#45475a") // subtle border
	colorSurface   = lipgloss.Color("#1e1e2e") // panel bg
	colorSelectBg  = lipgloss.Color("#313244") // active row bg
	colorBadgeText = lipgloss.Color("#11111b") // dark text on bright pill

	styleBrand = lipgloss.NewStyle().
			Background(colorPrimary).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	styleReadOnly = lipgloss.NewStyle().
			Background(colorYellow).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	stylePFBadge = lipgloss.NewStyle().
			Background(colorAccent).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	styleHeaderBg = lipgloss.NewStyle().
			Background(lipgloss.Color("#181825")).
			Foreground(colorText)

	styleFooterBg = lipgloss.NewStyle().
			Background(lipgloss.Color("#181825")).
			Foreground(colorSubtext)

	styleKeyHint = lipgloss.NewStyle().
			Foreground(colorPrimary).
			Bold(true)

	styleKeyDesc = lipgloss.NewStyle().
			Foreground(colorSubtext)

	stylePanel = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorBorder)

	stylePanelFocus = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorPrimary)

	styleTitle = lipgloss.NewStyle().
			Foreground(colorPrimary).
			Bold(true)

	styleSubTitle = lipgloss.NewStyle().
			Foreground(colorAccent).
			Bold(true)

	styleMuted = lipgloss.NewStyle().
			Foreground(colorMuted)

	styleText = lipgloss.NewStyle().
			Foreground(colorText)

	styleOK = lipgloss.NewStyle().
		Foreground(colorGreen).
		Bold(true)

	styleWarn = lipgloss.NewStyle().
			Foreground(colorYellow).
			Bold(true)

	styleErr = lipgloss.NewStyle().
			Foreground(colorRed).
			Bold(true)

	styleTableHeader = lipgloss.NewStyle().
				Foreground(colorCyan).
				Bold(true)

	styleSelectedRow = lipgloss.NewStyle().
				Background(colorSelectBg).
				Foreground(lipgloss.Color("#ffffff")).
				Bold(true)

	styleTabActive = lipgloss.NewStyle().
			Background(colorPrimary).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	styleTabInactive = lipgloss.NewStyle().
				Background(lipgloss.Color("#313244")).
				Foreground(colorSubtext).
				Padding(0, 1)

	stylePillOn = lipgloss.NewStyle().
			Background(colorGreen).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	stylePillOff = lipgloss.NewStyle().
			Background(lipgloss.Color("#313244")).
			Foreground(colorSubtext).
			Padding(0, 1)

	stylePillWarn = lipgloss.NewStyle().
			Background(colorYellow).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	styleModalBox = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorPrimary).
			Background(colorSurface).
			Padding(1, 2)

	styleToastOK = lipgloss.NewStyle().
			Background(colorGreen).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)

	styleToastErr = lipgloss.NewStyle().
			Background(colorRed).
			Foreground(colorBadgeText).
			Bold(true).
			Padding(0, 1)
)

func healthStyle(h k8s.HealthLevel) lipgloss.Style {
	switch h {
	case k8s.HealthOK:
		return styleOK
	case k8s.HealthWarn:
		return styleWarn
	case k8s.HealthError:
		return styleErr
	default:
		return styleMuted
	}
}

// padTrunc truncates or right-pads a string to exact visual terminal width (CJK-safe).
func padTrunc(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	w := runewidth.StringWidth(s)
	if w == width {
		return s
	}
	if w < width {
		return s + strings.Repeat(" ", width-w)
	}
	if width == 1 {
		return "…"
	}
	return runewidth.Truncate(s, width, "…")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
