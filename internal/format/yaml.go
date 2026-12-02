package format

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"sigs.k8s.io/yaml"
)

var (
	styleLineNum  = lipgloss.NewStyle().Foreground(lipgloss.Color("#585b70"))
	styleYAMLKey  = lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	styleYAMLStr  = lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1"))
	styleYAMLNum  = lipgloss.NewStyle().Foreground(lipgloss.Color("#fab387"))
	styleYAMLBool = lipgloss.NewStyle().Foreground(lipgloss.Color("#cba6f7"))
	styleYAMLComm = lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086")).Italic(true)
	styleYAMLPunc = lipgloss.NewStyle().Foreground(lipgloss.Color("#9399b2"))
	styleSearchHl = lipgloss.NewStyle().Background(lipgloss.Color("#f9e2af")).Foreground(lipgloss.Color("#11111b")).Bold(true)
)

// RenderObjectYAML serializes a Kubernetes object to clean YAML.
// When compact is true, noisy server-managed metadata and status fields are stripped.
func RenderObjectYAML(obj any, compact bool) (string, error) {
	if obj == nil {
		return "", nil
	}
	rawJSON, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	var m map[string]any
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		b, yerr := yaml.Marshal(obj)
		return string(b), yerr
	}

	if compact {
		if meta, ok := m["metadata"].(map[string]any); ok {
			delete(meta, "managedFields")
			delete(meta, "resourceVersion")
			delete(meta, "uid")
			delete(meta, "generation")
			delete(meta, "selfLink")
			if ann, ok := meta["annotations"].(map[string]any); ok {
				delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
				if len(ann) == 0 {
					delete(meta, "annotations")
				}
			}
		}
		delete(m, "status")
	}

	cleanedJSON, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	out, err := yaml.JSONToYAML(cleanedJSON)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(out), "\n"), nil
}

// HighlightYAML applies clean syntax highlighting, optional line numbers, and search highlights.
func HighlightYAML(src string, search string, showLineNums bool) string {
	if src == "" {
		return ""
	}
	lines := strings.Split(src, "\n")
	width := len(strconv.Itoa(len(lines)))
	if width < 3 {
		width = 3
	}

	var b strings.Builder
	b.Grow(len(src) * 2)
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		if showLineNums {
			numStr := fmt.Sprintf("%*d ", width, i+1)
			b.WriteString(styleLineNum.Render(numStr))
			b.WriteString(styleYAMLPunc.Render("│ "))
		}
		b.WriteString(highlightYAMLLine(line, search))
	}
	return b.String()
}

func highlightYAMLLine(line, search string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "#") {
		return applySearchHighlight(line, search, styleYAMLComm)
	}
	if trimmed == "---" || trimmed == "..." {
		return styleYAMLPunc.Render(line)
	}

	// Preserve leading indentation and optional list dash "- "
	indentEnd := 0
	for indentEnd < len(line) && (line[indentEnd] == ' ' || line[indentEnd] == '\t') {
		indentEnd++
	}
	prefix := line[:indentEnd]
	rest := line[indentEnd:]

	dashPart := ""
	if strings.HasPrefix(rest, "- ") {
		dashPart = styleYAMLPunc.Render("- ")
		rest = rest[2:]
	} else if rest == "-" {
		return prefix + styleYAMLPunc.Render("-")
	}

	// Check for key: value syntax (not inside quotes)
	if colonIdx := findYAMLColon(rest); colonIdx > 0 {
		key := rest[:colonIdx]
		after := rest[colonIdx+1:]
		renderedKey := applySearchHighlight(key, search, styleYAMLKey)
		if strings.TrimSpace(after) == "" {
			return prefix + dashPart + renderedKey + styleYAMLPunc.Render(":") + after
		}
		// Keep exact spaces after colon
		valTrim := strings.TrimLeft(after, " ")
		spaces := after[:len(after)-len(valTrim)]
		return prefix + dashPart + renderedKey + styleYAMLPunc.Render(":") + spaces + highlightYAMLValue(valTrim, search)
	}

	return prefix + dashPart + highlightYAMLValue(rest, search)
}

func findYAMLColon(s string) int {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if !inSingle && !inDouble {
				if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
					return i
				}
			}
		}
	}
	return -1
}

func highlightYAMLValue(val, search string) string {
	lower := strings.ToLower(val)
	switch {
	case lower == "true" || lower == "false" || lower == "null" || lower == "~" || val == "{}" || val == "[]":
		return applySearchHighlight(val, search, styleYAMLBool)
	case val == "|" || val == ">" || val == "|-" || val == ">-":
		return styleYAMLPunc.Render(val)
	case isNumeric(val):
		return applySearchHighlight(val, search, styleYAMLNum)
	default:
		return applySearchHighlight(val, search, styleYAMLStr)
	}
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	return false
}

// applySearchHighlight renders text with base style, highlighting case-insensitive search matches.
// Falls back to rune-level folding when strings.ToLower changes UTF-8 byte lengths (e.g. 'İ', 'K').
func applySearchHighlight(text, search string, base lipgloss.Style) string {
	if search == "" {
		return base.Render(text)
	}
	lowerText := strings.ToLower(text)
	lowerSearch := strings.ToLower(search)
	if !strings.Contains(lowerText, lowerSearch) {
		return base.Render(text)
	}
	if len(lowerText) != len(text) {
		return applySearchHighlightRunes(text, lowerSearch, base)
	}
	var out strings.Builder
	pos := 0
	for {
		idx := strings.Index(lowerText[pos:], lowerSearch)
		if idx < 0 {
			if pos < len(text) {
				out.WriteString(base.Render(text[pos:]))
			}
			break
		}
		if idx > 0 {
			out.WriteString(base.Render(text[pos : pos+idx]))
		}
		matchEnd := pos + idx + len(lowerSearch)
		if matchEnd > len(text) {
			matchEnd = len(text)
		}
		out.WriteString(styleSearchHl.Render(text[pos+idx : matchEnd]))
		pos = matchEnd
	}
	return out.String()
}

func applySearchHighlightRunes(text, lowerSearch string, base lipgloss.Style) string {
	origRunes := []rune(text)
	// Map each rune of origRunes to its lowercased string and build byte-offset map in lowerBuf.
	var lowerBuf strings.Builder
	runeStarts := make([]int, len(origRunes)+1)
	for i, r := range origRunes {
		runeStarts[i] = lowerBuf.Len()
		lowerBuf.WriteString(strings.ToLower(string(r)))
	}
	runeStarts[len(origRunes)] = lowerBuf.Len()
	lowerStr := lowerBuf.String()

	findRuneIdx := func(byteOff int) int {
		for i := 0; i < len(origRunes); i++ {
			if runeStarts[i] >= byteOff {
				return i
			}
		}
		return len(origRunes)
	}

	var out strings.Builder
	posBytes := 0
	lastRune := 0
	for posBytes < len(lowerStr) {
		idx := strings.Index(lowerStr[posBytes:], lowerSearch)
		if idx < 0 {
			break
		}
		mStartByte := posBytes + idx
		mEndByte := mStartByte + len(lowerSearch)
		rStart := findRuneIdx(mStartByte)
		rEnd := findRuneIdx(mEndByte)
		if rEnd <= rStart && rStart < len(origRunes) {
			rEnd = rStart + 1
		}
		if rStart > lastRune {
			out.WriteString(base.Render(string(origRunes[lastRune:rStart])))
		}
		if rEnd > rStart {
			out.WriteString(styleSearchHl.Render(string(origRunes[rStart:rEnd])))
		}
		lastRune = rEnd
		posBytes = mEndByte
	}
	if lastRune < len(origRunes) {
		out.WriteString(base.Render(string(origRunes[lastRune:])))
	}
	return out.String()
}
