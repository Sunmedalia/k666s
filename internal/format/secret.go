package format

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
)

var (
	styleMasked = lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Italic(true)
	styleBinary = lipgloss.NewStyle().Foreground(lipgloss.Color("#cba6f7")).Italic(true)
)

// FormatConfigEntry renders a ConfigMap or Secret key value cleanly.
// Secrets are masked unless revealSecret is true.
func FormatConfigEntry(entry k8s.ConfigEntry, revealSecret bool, search string) string {
	if entry.IsSecret && !revealSecret {
		b64Len := base64.StdEncoding.EncodedLen(len(entry.RawBytes))
		return styleMasked.Render(fmt.Sprintf("••••••••••••••••  (已脱敏 · 原始 %d bytes / Base64 %d bytes · 按 b 键切换明文查看)", len(entry.RawBytes), b64Len))
	}

	if entry.IsBinary {
		previewLen := len(entry.RawBytes)
		if previewLen > 256 {
			previewLen = 256
		}
		header := styleBinary.Render(fmt.Sprintf("[二进制数据 %d bytes — Hex 预览前 %d bytes]\n\n", len(entry.RawBytes), previewLen))
		return header + hex.Dump(entry.RawBytes[:previewLen])
	}

	text := string(entry.RawBytes)
	// Highlight YAML/JSON/INI-like configs if they look structured
	if looksLikeYAML(entry.Key, text) {
		return HighlightYAML(text, search, true)
	}
	if search != "" {
		lines := strings.Split(text, "\n")
		for i, l := range lines {
			lines[i] = applySearchHighlight(l, search, styleLogInfo)
		}
		return strings.Join(lines, "\n")
	}
	return text
}

func looksLikeYAML(key, content string) bool {
	lk := strings.ToLower(key)
	if strings.HasSuffix(lk, ".yaml") || strings.HasSuffix(lk, ".yml") {
		return true
	}
	// Heuristic: multiple lines with key: value pattern
	lines := strings.Split(content, "\n")
	if len(lines) < 2 {
		return false
	}
	hits := 0
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if idx := findYAMLColon(t); idx > 0 {
			hits++
		}
	}
	return hits >= 2 && hits*2 >= len(lines)
}
