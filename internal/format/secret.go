package format

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"k666s/internal/k8s"
)

// FormatConfigEntry renders a ConfigMap or Secret key value cleanly.
// Secrets are masked unless revealSecret is true.
func FormatConfigEntry(entry k8s.ConfigEntry, revealSecret bool, search string) string {
	p := currentPalette()
	if entry.IsSecret && !revealSecret {
		b64Len := base64.StdEncoding.EncodedLen(len(entry.RawBytes))
		return p.masked.Render(fmt.Sprintf("****************  (Masked | raw %d bytes / base64 %d bytes | press 'b' to reveal)", len(entry.RawBytes), b64Len))
	}

	if entry.IsBinary {
		previewLen := len(entry.RawBytes)
		if previewLen > 256 {
			previewLen = 256
		}
		header := p.binary.Render(fmt.Sprintf("[Binary data %d bytes - Hex preview of first %d bytes]\n\n", len(entry.RawBytes), previewLen))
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
			lines[i] = applySearchHighlight(l, search, p.logInfo, p.searchHl)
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
