package styles

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"k666s/internal/k8s"
)

// Palette defines semantic color tokens for the entire TUI.
type Palette struct {
	Name        string
	Primary     lipgloss.Color
	Accent      lipgloss.Color
	Cyan        lipgloss.Color
	Green       lipgloss.Color
	Yellow      lipgloss.Color
	Red         lipgloss.Color
	Peach       lipgloss.Color
	Text        lipgloss.Color
	Subtext     lipgloss.Color
	Muted       lipgloss.Color
	Border      lipgloss.Color
	Surface     lipgloss.Color
	HeaderBg    lipgloss.Color
	SelectBg    lipgloss.Color
	SelectFg    lipgloss.Color
	BadgeText   lipgloss.Color
	Whitespace  lipgloss.Color
}

// DefaultPalette returns Catppuccin Mocha inspired high-contrast tokens.
func DefaultPalette() Palette {
	return Palette{
		Name:       "catppuccin-mocha",
		Primary:    lipgloss.Color("#89b4fa"),
		Accent:     lipgloss.Color("#cba6f7"),
		Cyan:       lipgloss.Color("#89dceb"),
		Green:      lipgloss.Color("#a6e3a1"),
		Yellow:     lipgloss.Color("#f9e2af"),
		Red:        lipgloss.Color("#f38ba8"),
		Peach:      lipgloss.Color("#fab387"),
		Text:       lipgloss.Color("#cdd6f4"),
		Subtext:    lipgloss.Color("#a6adc8"),
		Muted:      lipgloss.Color("#6c7086"),
		Border:     lipgloss.Color("#45475a"),
		Surface:    lipgloss.Color("#1e1e2e"),
		HeaderBg:   lipgloss.Color("#181825"),
		SelectBg:   lipgloss.Color("#313244"),
		SelectFg:   lipgloss.Color("#ffffff"),
		BadgeText:  lipgloss.Color("#11111b"),
		Whitespace: lipgloss.Color("#11111b"),
	}
}

// Active holds the currently active semantic palette and prebuilt Lipgloss styles.
// Swapping Active via ApplyPalette updates all TUI pages/components immediately.
var (
	ActivePalette Palette

	ColorPrimary    lipgloss.Color
	ColorAccent     lipgloss.Color
	ColorCyan       lipgloss.Color
	ColorGreen      lipgloss.Color
	ColorYellow     lipgloss.Color
	ColorRed        lipgloss.Color
	ColorPeach      lipgloss.Color
	ColorText       lipgloss.Color
	ColorSubtext    lipgloss.Color
	ColorMuted      lipgloss.Color
	ColorBorder     lipgloss.Color
	ColorSurface    lipgloss.Color
	ColorSelectBg   lipgloss.Color
	ColorBadgeText  lipgloss.Color
	ColorWhitespace lipgloss.Color

	Brand       lipgloss.Style
	ReadOnly    lipgloss.Style
	HeaderBg    lipgloss.Style
	FooterBg    lipgloss.Style
	KeyHint     lipgloss.Style
	KeyDesc     lipgloss.Style
	Panel       lipgloss.Style
	PanelFocus  lipgloss.Style
	Title       lipgloss.Style
	SubTitle    lipgloss.Style
	Muted       lipgloss.Style
	Text        lipgloss.Style
	OK          lipgloss.Style
	Warn        lipgloss.Style
	Err         lipgloss.Style
	TableHeader lipgloss.Style
	SelectedRow lipgloss.Style
	TabActive   lipgloss.Style
	TabInactive lipgloss.Style
	PillOn      lipgloss.Style
	PillOff     lipgloss.Style
	PillWarn    lipgloss.Style
	ModalBox    lipgloss.Style
	ToastOK     lipgloss.Style
	ToastErr    lipgloss.Style
)

func init() {
	ApplyPalette(DefaultPalette())
}

// ApplyPalette rebuilds all shared TUI styles from the given semantic Palette.
func ApplyPalette(p Palette) {
	ActivePalette = p

	ColorPrimary = p.Primary
	ColorAccent = p.Accent
	ColorCyan = p.Cyan
	ColorGreen = p.Green
	ColorYellow = p.Yellow
	ColorRed = p.Red
	ColorPeach = p.Peach
	ColorText = p.Text
	ColorSubtext = p.Subtext
	ColorMuted = p.Muted
	ColorBorder = p.Border
	ColorSurface = p.Surface
	ColorSelectBg = p.SelectBg
	ColorBadgeText = p.BadgeText
	ColorWhitespace = p.Whitespace

	Brand = lipgloss.NewStyle().
		Background(p.Primary).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)

	ReadOnly = lipgloss.NewStyle().
		Background(p.Yellow).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)

	HeaderBg = lipgloss.NewStyle().
		Background(p.HeaderBg).
		Foreground(p.Text)

	FooterBg = lipgloss.NewStyle().
		Background(p.HeaderBg).
		Foreground(p.Subtext)

	KeyHint = lipgloss.NewStyle().
		Foreground(p.Primary).
		Bold(true)

	KeyDesc = lipgloss.NewStyle().
		Foreground(p.Subtext)

	Panel = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(p.Border)

	PanelFocus = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(p.Primary)

	Title = lipgloss.NewStyle().
		Foreground(p.Primary).
		Bold(true)

	SubTitle = lipgloss.NewStyle().
		Foreground(p.Accent).
		Bold(true)

	Muted = lipgloss.NewStyle().
		Foreground(p.Muted)

	Text = lipgloss.NewStyle().
		Foreground(p.Text)

	OK = lipgloss.NewStyle().
		Foreground(p.Green).
		Bold(true)

	Warn = lipgloss.NewStyle().
		Foreground(p.Yellow).
		Bold(true)

	Err = lipgloss.NewStyle().
		Foreground(p.Red).
		Bold(true)

	TableHeader = lipgloss.NewStyle().
		Foreground(p.Cyan).
		Bold(true)

	SelectedRow = lipgloss.NewStyle().
		Background(p.SelectBg).
		Foreground(p.SelectFg).
		Bold(true)

	TabActive = lipgloss.NewStyle().
		Background(p.Primary).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)

	TabInactive = lipgloss.NewStyle().
		Background(p.SelectBg).
		Foreground(p.Subtext).
		Padding(0, 1)

	PillOn = lipgloss.NewStyle().
		Background(p.Green).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)

	PillOff = lipgloss.NewStyle().
		Background(p.SelectBg).
		Foreground(p.Subtext).
		Padding(0, 1)

	PillWarn = lipgloss.NewStyle().
		Background(p.Yellow).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)

	ModalBox = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(p.Primary).
		Background(p.Surface).
		Padding(1, 2)

	ToastOK = lipgloss.NewStyle().
		Background(p.Green).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)

	ToastErr = lipgloss.NewStyle().
		Background(p.Red).
		Foreground(p.BadgeText).
		Bold(true).
		Padding(0, 1)
}

// HealthStyle maps a Kubernetes resource HealthLevel to its semantic style.
func HealthStyle(h k8s.HealthLevel) lipgloss.Style {
	switch h {
	case k8s.HealthOK:
		return OK
	case k8s.HealthWarn:
		return Warn
	case k8s.HealthError:
		return Err
	default:
		return Muted
	}
}

// PadTrunc truncates or right-pads a string to exact visual terminal width.
func PadTrunc(s string, width int) string {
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

// PadRightExact pads or trims s to exact visual width without appending an ellipsis.
func PadRightExact(s string, width int) string {
	if width <= 0 {
		return ""
	}
	w := runewidth.StringWidth(s)
	if w == width {
		return s
	}
	if w > width {
		return runewidth.Truncate(s, width, "")
	}
	return s + strings.Repeat(" ", width-w)
}

// WrapCellLines wraps cell text across lines of visual width w without truncating with ellipsis.
func WrapCellLines(s string, w int) []string {
	if w <= 0 {
		return []string{""}
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	if len(s) == 0 {
		return []string{""}
	}
	if runewidth.StringWidth(s) <= w {
		return []string{s}
	}
	rs := []rune(s)
	var lines []string
	for len(rs) > 0 {
		curW := 0
		fit := 0
		for fit < len(rs) {
			rw := runewidth.RuneWidth(rs[fit])
			if rw < 0 {
				rw = 0
			}
			if curW+rw > w && fit > 0 {
				break
			}
			curW += rw
			fit++
		}
		if fit >= len(rs) {
			lines = append(lines, string(rs))
			break
		}
		cut := fit
		for j := fit; j > fit/2; j-- {
			if rs[j-1] == ' ' || rs[j-1] == '/' || rs[j-1] == '-' {
				cut = j
				break
			}
		}
		part := strings.TrimRight(string(rs[:cut]), " ")
		lines = append(lines, part)
		rs = rs[cut:]
		for len(rs) > 0 && rs[0] == ' ' {
			rs = rs[1:]
		}
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

// WrapLabeledField renders a prefix label + multi-line space-wrapped value with hanging indent.
func WrapLabeledField(label, value string, totalWidth int, labelStyle, valStyle interface{ Render(...string) string }) []string {
	prefixLen := len(label)
	valW := MaxInt(totalWidth-prefixLen, 14)
	parts := WrapSpacesOnly(value, valW)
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

// WrapSpacesOnly wraps words preferring spaces and '/' path separators.
func WrapSpacesOnly(s string, maxW int) []string {
	if maxW < 4 || len(s) == 0 {
		return []string{s}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur := ""
	flush := func() {
		if cur != "" {
			lines = append(lines, cur)
			cur = ""
		}
	}
	for _, w := range words {
		rs := []rune(w)
		if len(rs) > maxW {
			flush()
			for len(rs) > maxW {
				cut := maxW
				for j := maxW - 1; j > maxW/3; j-- {
					if rs[j] == '/' {
						cut = j + 1
						break
					}
				}
				lines = append(lines, string(rs[:cut]))
				rs = rs[cut:]
			}
			cur = string(rs)
			continue
		}
		if cur == "" {
			cur = w
		} else if len([]rune(cur))+1+len(rs) <= maxW {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	flush()
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

// FormatShellSlice quotes whitespace-containing command arguments cleanly.
func FormatShellSlice(items []string) string {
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

// JoinLeftRight aligns left and right strings on a single terminal row.
func JoinLeftRight(left, right string, width int) string {
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	gap := width - lw - rw - 2
	if gap < 1 {
		return " " + left
	}
	return " " + left + strings.Repeat(" ", gap) + right + " "
}

func MaxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func MinInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
