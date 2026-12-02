package format

import (
	"sync/atomic"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/config"
)

type formatPalette struct {
	name string

	// YAML styles
	lineNum  lipgloss.Style
	yamlKey  lipgloss.Style
	yamlStr  lipgloss.Style
	yamlNum  lipgloss.Style
	yamlBool lipgloss.Style
	yamlComm lipgloss.Style
	yamlPunc lipgloss.Style
	searchHl lipgloss.Style

	// Log styles
	logTS            lipgloss.Style
	logSys           lipgloss.Style
	logSysAdd        lipgloss.Style
	logSysDel        lipgloss.Style
	logError         lipgloss.Style
	logWarn          lipgloss.Style
	logInfo          lipgloss.Style
	logDebug         lipgloss.Style
	logOK            lipgloss.Style
	jsonKey          lipgloss.Style
	jsonVal          lipgloss.Style
	textColor        lipgloss.Color
	podPalette       []lipgloss.Color
	containerPalette []lipgloss.Color

	// Secret / ConfigMap styles
	masked lipgloss.Style
	binary lipgloss.Style

	// ProgressBar styles
	barOK      lipgloss.Style
	barWarn    lipgloss.Style
	barErr     lipgloss.Style
	barEmpty   lipgloss.Style
	barSubtext lipgloss.Style
}

var activeFormat atomic.Pointer[formatPalette]

func init() {
	ApplyTheme(config.DefaultTheme())
}

func currentPalette() *formatPalette {
	if p := activeFormat.Load(); p != nil {
		return p
	}
	ApplyTheme(config.DefaultTheme())
	return activeFormat.Load()
}

// ActiveThemeName returns the name of the currently applied format theme.
func ActiveThemeName() string {
	return currentPalette().name
}

// ApplyTheme updates all YAML, Log, Secret, and ProgressBar styles atomically from *config.Theme.
func ApplyTheme(t *config.Theme) {
	if t == nil {
		t = config.DefaultTheme()
	}
	podCols := make([]lipgloss.Color, 0, len(t.PodPalette))
	for _, c := range t.PodPalette {
		podCols = append(podCols, lipgloss.Color(c))
	}
	contCols := make([]lipgloss.Color, 0, len(t.ContainerPalette))
	for _, c := range t.ContainerPalette {
		contCols = append(contCols, lipgloss.Color(c))
	}
	p := &formatPalette{
		name:             t.Name,
		lineNum:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.LineNum)),
		yamlKey:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Primary)).Bold(true),
		yamlStr:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Green)),
		yamlNum:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Peach)),
		yamlBool:         lipgloss.NewStyle().Foreground(lipgloss.Color(t.Accent)),
		yamlComm:         lipgloss.NewStyle().Foreground(lipgloss.Color(t.Muted)).Italic(true),
		yamlPunc:         lipgloss.NewStyle().Foreground(lipgloss.Color(t.Punc)),
		searchHl:         lipgloss.NewStyle().Background(lipgloss.Color(t.SearchBg)).Foreground(lipgloss.Color(t.SearchFg)).Bold(true),
		logTS:            lipgloss.NewStyle().Foreground(lipgloss.Color(t.Muted)),
		logSys:           lipgloss.NewStyle().Foreground(lipgloss.Color(t.Yellow)).Italic(true),
		logSysAdd:        lipgloss.NewStyle().Foreground(lipgloss.Color(t.Green)).Bold(true),
		logSysDel:        lipgloss.NewStyle().Foreground(lipgloss.Color(t.Red)).Bold(true),
		logError:         lipgloss.NewStyle().Foreground(lipgloss.Color(t.Red)).Bold(true),
		logWarn:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Yellow)),
		logInfo:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Text)),
		logDebug:         lipgloss.NewStyle().Foreground(lipgloss.Color(t.Debug)),
		logOK:            lipgloss.NewStyle().Foreground(lipgloss.Color(t.Green)),
		jsonKey:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Primary)),
		jsonVal:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Text)),
		textColor:        lipgloss.Color(t.Text),
		podPalette:       podCols,
		containerPalette: contCols,
		masked:           lipgloss.NewStyle().Foreground(lipgloss.Color(t.Yellow)).Italic(true),
		binary:           lipgloss.NewStyle().Foreground(lipgloss.Color(t.Accent)).Italic(true),
		barOK:            lipgloss.NewStyle().Foreground(lipgloss.Color(t.Green)),
		barWarn:          lipgloss.NewStyle().Foreground(lipgloss.Color(t.Yellow)),
		barErr:           lipgloss.NewStyle().Foreground(lipgloss.Color(t.Red)),
		barEmpty:         lipgloss.NewStyle().Foreground(lipgloss.Color(t.SelectBg)),
		barSubtext:       lipgloss.NewStyle().Foreground(lipgloss.Color(t.Subtext)),
	}
	activeFormat.Store(p)
}
