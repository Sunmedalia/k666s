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
	p := currentPalette()
	var prefix strings.Builder
	if opts.ShowTimestamp && line.Timestamp != "" {
		prefix.WriteString(p.logTS.Render(line.Timestamp))
		prefix.WriteByte(' ')
	}
	if srcRendered := renderDualSource(line, p); srcRendered != "" {
		prefix.WriteString(srcRendered)
		prefix.WriteByte(' ')
	}

	if line.IsSystem {
		sysStyle := p.logSys
		switch line.SystemEvent {
		case "+":
			sysStyle = p.logSysAdd
		case "-":
			sysStyle = p.logSysDel
		case "err", "cap":
			sysStyle = p.logWarn
		}
		return []string{prefix.String() + applySearchHighlight(line.Text, opts.Search, sysStyle, p.searchHl)}
	}

	mode := opts.JSONMode
	if mode == JSONModeRaw && opts.PrettyJSON {
		mode = JSONModePretty
	}

	trimmed := strings.TrimSpace(line.Text)
	if mode == JSONModePretty && strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && len(obj) > 0 {
			return renderPrettyJSON(prefix.String(), obj, opts.Search, p)
		}
	}
	if mode == JSONModeCompact && strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		if compact, lvl, ok := logstream.FormatCompactJSON(trimmed, opts.JSONFields); ok {
			base := detectLogStyle(lvl+" "+compact, p)
			return []string{prefix.String() + applySearchHighlight(compact, opts.Search, base, p.searchHl)}
		}
	}

	baseStyle := detectLogStyle(line.Text, p)
	return []string{prefix.String() + applySearchHighlight(line.Text, opts.Search, baseStyle, p.searchHl)}
}

func renderDualSource(line k8s.LogLine, p *formatPalette) string {
	pod, cont := line.PodName, line.ContainerName
	if pod == "" && cont == "" && line.Source != "" {
		if parts := strings.SplitN(line.Source, "/", 2); len(parts) == 2 {
			pod, cont = parts[0], parts[1]
		} else {
			srcStyle := lipgloss.NewStyle().Foreground(colorFromPalette(line.Source, p.podPalette, p.textColor)).Bold(true)
			return srcStyle.Render("[" + line.Source + "]")
		}
	}
	if pod != "" && cont != "" {
		podSt := lipgloss.NewStyle().Foreground(colorFromPalette(pod, p.podPalette, p.textColor)).Bold(true)
		contSt := lipgloss.NewStyle().Foreground(colorFromPalette(cont, p.containerPalette, p.textColor))
		return p.yamlPunc.Render("[") + podSt.Render(pod) + p.yamlPunc.Render("/") + contSt.Render(cont) + p.yamlPunc.Render("]")
	}
	if pod != "" {
		podSt := lipgloss.NewStyle().Foreground(colorFromPalette(pod, p.podPalette, p.textColor)).Bold(true)
		return podSt.Render("[" + pod + "]")
	}
	if cont != "" {
		contSt := lipgloss.NewStyle().Foreground(colorFromPalette(cont, p.containerPalette, p.textColor)).Bold(true)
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

func renderPrettyJSON(prefix string, obj map[string]any, search string, p *formatPalette) []string {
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
	lines = append(lines, prefix+p.yamlPunc.Render("{"))
	for _, k := range ordered {
		v := obj[k]
		valStr := formatJSONValue(v)
		valStyle := p.jsonVal
		lk := strings.ToLower(k)
		if lk == "level" || lk == "lvl" || lk == "severity" || lk == "error" || lk == "err" {
			valStyle = detectLogStyle(k+" "+valStr, p)
		}
		lines = append(lines, "  "+applySearchHighlight(k, search, p.jsonKey, p.searchHl)+p.yamlPunc.Render(": ")+applySearchHighlight(valStr, search, valStyle, p.searchHl))
	}
	lines = append(lines, p.yamlPunc.Render("}"))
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

func detectLogStyle(text string, p *formatPalette) lipgloss.Style {
	upper := strings.ToUpper(text)
	switch {
	case strings.Contains(upper, "FATAL") || strings.Contains(upper, "PANIC") || strings.Contains(upper, "ERROR") || strings.Contains(upper, "EXCEPTION") || strings.HasPrefix(text, "E") && len(text) > 5 && text[1] >= '0' && text[1] <= '9':
		return p.logError
	case strings.Contains(upper, "WARN") || strings.HasPrefix(text, "W") && len(text) > 5 && text[1] >= '0' && text[1] <= '9':
		return p.logWarn
	case strings.Contains(upper, "DEBUG") || strings.Contains(upper, "TRACE"):
		return p.logDebug
	case strings.Contains(upper, "SUCCESS") || strings.Contains(upper, "READY") || strings.Contains(upper, "STARTED"):
		return p.logOK
	default:
		return p.logInfo
	}
}

func colorFromPalette(src string, palette []lipgloss.Color, fallback lipgloss.Color) lipgloss.Color {
	if len(palette) == 0 {
		return fallback
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(src))
	return palette[int(h.Sum32()%uint32(len(palette)))]
}
