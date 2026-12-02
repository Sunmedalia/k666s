package format

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
)

var (
	styleLogTS     = lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))
	styleLogSys    = lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Italic(true)
	styleLogError  = lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	styleLogWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af"))
	styleLogInfo   = lipgloss.NewStyle().Foreground(lipgloss.Color("#cdd6f4"))
	styleLogDebug  = lipgloss.NewStyle().Foreground(lipgloss.Color("#7f849c"))
	styleLogOK     = lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1"))
	styleJSONKey   = lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa"))
	styleJSONVal   = lipgloss.NewStyle().Foreground(lipgloss.Color("#cdd6f4"))
	sourcePalette  = []lipgloss.Color{
		lipgloss.Color("#89dceb"),
		lipgloss.Color("#a6e3a1"),
		lipgloss.Color("#cba6f7"),
		lipgloss.Color("#fab387"),
		lipgloss.Color("#94e2d5"),
		lipgloss.Color("#f5c2e7"),
	}
)

// LogFormatOpts controls how log lines are styled and formatted.
type LogFormatOpts struct {
	ShowTimestamp bool
	PrettyJSON    bool
	Search        string
}

// FormatLogLine renders a LogLine into one or more colored terminal lines.
func FormatLogLine(line k8s.LogLine, opts LogFormatOpts) []string {
	var prefix strings.Builder
	if opts.ShowTimestamp && line.Timestamp != "" {
		prefix.WriteString(styleLogTS.Render(line.Timestamp))
		prefix.WriteByte(' ')
	}
	if line.Source != "" {
		srcStyle := lipgloss.NewStyle().Foreground(colorForSource(line.Source)).Bold(true)
		prefix.WriteString(srcStyle.Render("[" + line.Source + "]"))
		prefix.WriteByte(' ')
	}

	if line.IsSystem {
		return []string{prefix.String() + applySearchHighlight(line.Text, opts.Search, styleLogSys)}
	}

	// Optional pretty JSON rendering when line is a JSON object
	trimmed := strings.TrimSpace(line.Text)
	if opts.PrettyJSON && strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && len(obj) > 0 {
			return renderPrettyJSON(prefix.String(), obj, opts.Search)
		}
	}

	baseStyle := detectLogStyle(line.Text)
	return []string{prefix.String() + applySearchHighlight(line.Text, opts.Search, baseStyle)}
}

// MatchesLogSearch returns true if the log line matches the search filter (case-insensitive).
func MatchesLogSearch(line k8s.LogLine, search string) bool {
	if search == "" {
		return true
	}
	q := strings.ToLower(search)
	return strings.Contains(strings.ToLower(line.Text), q) ||
		strings.Contains(strings.ToLower(line.Source), q) ||
		strings.Contains(strings.ToLower(line.Timestamp), q)
}

func renderPrettyJSON(prefix string, obj map[string]any, search string) []string {
	// Put well-known log fields first for instant scannability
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

func colorForSource(src string) lipgloss.Color {
	h := fnv.New32a()
	_, _ = h.Write([]byte(src))
	return sourcePalette[int(h.Sum32()%uint32(len(sourcePalette)))]
}
