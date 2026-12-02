package format

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
	"k666s/internal/k8s/logstream"
)

// JSONViewMode controls how structured JSON log lines are rendered.
type JSONViewMode int

const (
	JSONModeRaw JSONViewMode = iota
	JSONModeCompact
	JSONModePretty
)

func (m JSONViewMode) Label() string {
	switch m {
	case JSONModeCompact:
		return "COMPACT"
	case JSONModePretty:
		return "PRETTY"
	default:
		return "RAW"
	}
}

var (
	styleLogTS     = lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))
	styleLogSys    = lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Italic(true)
	styleLogSysAdd = lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	styleLogSysDel = lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	styleLogError  = lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	styleLogWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af"))
	styleLogInfo   = lipgloss.NewStyle().Foreground(lipgloss.Color("#cdd6f4"))
	styleLogDebug  = lipgloss.NewStyle().Foreground(lipgloss.Color("#7f849c"))
	styleLogOK     = lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1"))
	styleJSONKey   = lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa"))
	styleJSONVal   = lipgloss.NewStyle().Foreground(lipgloss.Color("#cdd6f4"))
	podPalette     = []lipgloss.Color{
		lipgloss.Color("#89dceb"),
		lipgloss.Color("#a6e3a1"),
		lipgloss.Color("#cba6f7"),
		lipgloss.Color("#fab387"),
		lipgloss.Color("#94e2d5"),
		lipgloss.Color("#f5c2e7"),
	}
	containerPalette = []lipgloss.Color{
		lipgloss.Color("#89b4fa"),
		lipgloss.Color("#f9e2af"),
		lipgloss.Color("#74c7ec"),
		lipgloss.Color("#b4befe"),
		lipgloss.Color("#eba0ac"),
		lipgloss.Color("#f2cdcd"),
	}
)

// LogFormatOpts controls how log lines are styled and formatted.
type LogFormatOpts struct {
	ShowTimestamp bool
	PrettyJSON    bool         // legacy shorthand: when true and JSONMode==JSONModeRaw, uses JSONModePretty
	JSONMode      JSONViewMode // Raw, Compact (single-line extract), or Pretty (multi-line)
	JSONFields    []string     // optional dotted fields to project in Compact mode
	Search        string
}

// FormatLogLine renders a LogLine into one or more colored terminal lines with
// dual-layer deterministic Pod/Container coloring and 3-state JSON support.
func FormatLogLine(line k8s.LogLine, opts LogFormatOpts) []string {
	var prefix strings.Builder
	if opts.ShowTimestamp && line.Timestamp != "" {
		prefix.WriteString(styleLogTS.Render(line.Timestamp))
		prefix.WriteByte(' ')
	}
	if srcRendered := renderDualSource(line); srcRendered != "" {
		prefix.WriteString(srcRendered)
		prefix.WriteByte(' ')
	}

	if line.IsSystem {
		sysStyle := styleLogSys
		switch line.SystemEvent {
		case "+":
			sysStyle = styleLogSysAdd
		case "-":
			sysStyle = styleLogSysDel
		case "err", "cap":
			sysStyle = styleLogWarn
		}
		return []string{prefix.String() + applySearchHighlight(line.Text, opts.Search, sysStyle)}
	}

	mode := opts.JSONMode
	if mode == JSONModeRaw && opts.PrettyJSON {
		mode = JSONModePretty
	}

	trimmed := strings.TrimSpace(line.Text)
	if mode == JSONModePretty && strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && len(obj) > 0 {
			return renderPrettyJSON(prefix.String(), obj, opts.Search)
		}
	}
	if mode == JSONModeCompact && strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		if compact, lvl, ok := logstream.FormatCompactJSON(trimmed, opts.JSONFields); ok {
			base := detectLogStyle(lvl + " " + compact)
			return []string{prefix.String() + applySearchHighlight(compact, opts.Search, base)}
		}
	}

	baseStyle := detectLogStyle(line.Text)
	return []string{prefix.String() + applySearchHighlight(line.Text, opts.Search, baseStyle)}
}

func renderDualSource(line k8s.LogLine) string {
	pod, cont := line.PodName, line.ContainerName
	if pod == "" && cont == "" && line.Source != "" {
		if parts := strings.SplitN(line.Source, "/", 2); len(parts) == 2 {
			pod, cont = parts[0], parts[1]
		} else {
			srcStyle := lipgloss.NewStyle().Foreground(colorFromPalette(line.Source, podPalette)).Bold(true)
			return srcStyle.Render("[" + line.Source + "]")
		}
	}
	if pod != "" && cont != "" {
		podSt := lipgloss.NewStyle().Foreground(colorFromPalette(pod, podPalette)).Bold(true)
		contSt := lipgloss.NewStyle().Foreground(colorFromPalette(cont, containerPalette))
		return styleYAMLPunc.Render("[") + podSt.Render(pod) + styleYAMLPunc.Render("/") + contSt.Render(cont) + styleYAMLPunc.Render("]")
	}
	if pod != "" {
		podSt := lipgloss.NewStyle().Foreground(colorFromPalette(pod, podPalette)).Bold(true)
		return podSt.Render("[" + pod + "]")
	}
	if cont != "" {
		contSt := lipgloss.NewStyle().Foreground(colorFromPalette(cont, containerPalette)).Bold(true)
		return contSt.Render("[" + cont + "]")
	}
	return ""
}

// MatchesLogSearch returns true if the log line matches the search filter (case-insensitive).
func MatchesLogSearch(line k8s.LogLine, search string) bool {
	if search == "" {
		return true
	}
	q := strings.ToLower(search)
	return strings.Contains(strings.ToLower(line.Text), q) ||
		strings.Contains(strings.ToLower(line.Source), q) ||
		strings.Contains(strings.ToLower(line.PodName), q) ||
		strings.Contains(strings.ToLower(line.ContainerName), q) ||
		strings.Contains(strings.ToLower(line.Timestamp), q)
}

func renderPrettyJSON(prefix string, obj map[string]any, search string) []string {
	priority := []string{"ts", "time", "timestamp", "level", "lvl", "severity", "msg", "message", "error", "err"}
	used := map[string]bool{}
	var ordered []string
	for _, k := range priority {
		if _, ok := obj[k]; ok {
			ordered = append(ordered, k)
			used[k] = true
		}
	}
	var rest []string
	for k := range obj {
		if !used[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	ordered = append(ordered, rest...)

	var lines []string
	lines = append(lines, prefix+styleYAMLPunc.Render("{"))
	for _, k := range ordered {
		v := obj[k]
		valStr := formatJSONValue(v)
		valStyle := styleJSONVal
		lk := strings.ToLower(k)
		if lk == "level" || lk == "lvl" || lk == "severity" || lk == "error" || lk == "err" {
			valStyle = detectLogStyle(k + " " + valStr)
		}
		lines = append(lines, "  "+applySearchHighlight(k, search, styleJSONKey)+styleYAMLPunc.Render(": ")+applySearchHighlight(valStr, search, valStyle))
	}
	lines = append(lines, styleYAMLPunc.Render("}"))
	return lines
}

func formatJSONValue(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case nil:
		return "null"
	case bool, float64:
		return fmt.Sprintf("%v", tv)
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			return fmt.Sprintf("%v", tv)
		}
		return string(b)
	}
}

func detectLogStyle(text string) lipgloss.Style {
	upper := strings.ToUpper(text)
	switch {
	case strings.Contains(upper, "FATAL") || strings.Contains(upper, "PANIC") || strings.Contains(upper, "ERROR") || strings.Contains(upper, "EXCEPTION") || strings.HasPrefix(text, "E") && len(text) > 5 && text[1] >= '0' && text[1] <= '9':
		return styleLogError
	case strings.Contains(upper, "WARN") || strings.HasPrefix(text, "W") && len(text) > 5 && text[1] >= '0' && text[1] <= '9':
		return styleLogWarn
	case strings.Contains(upper, "DEBUG") || strings.Contains(upper, "TRACE"):
		return styleLogDebug
	case strings.Contains(upper, "SUCCESS") || strings.Contains(upper, "READY") || strings.Contains(upper, "STARTED"):
		return styleLogOK
	default:
		return styleLogInfo
	}
}

func colorFromPalette(src string, palette []lipgloss.Color) lipgloss.Color {
	if len(palette) == 0 {
		return lipgloss.Color("#cdd6f4")
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(src))
	return palette[int(h.Sum32()%uint32(len(palette)))]
}
