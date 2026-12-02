package format

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k666s/internal/diag"
)

// FormatOptions configures report rendering.
type FormatOptions struct {
	ShowSuppressed bool
	NoColor        bool
	ToolVersion    string
}

// Formatter renders a MultiDiagReport into a specific output format.
type Formatter interface {
	Name() string
	Extension() string
	Format(w io.Writer, rep *diag.MultiDiagReport, opts FormatOptions) error
}

// Get returns the Formatter for formatName (table, json, md/markdown, sarif, junit, html).
func Get(formatName string) (Formatter, error) {
	switch strings.ToLower(strings.TrimSpace(formatName)) {
	case "", "table", "text":
		return &TableFormatter{}, nil
	case "json":
		return &JSONFormatter{}, nil
	case "md", "markdown":
		return &MarkdownFormatter{}, nil
	case "sarif":
		return &SARIFFormatter{}, nil
	case "junit", "xml":
		return &JUnitFormatter{}, nil
	case "html":
		return &HTMLFormatter{}, nil
	default:
		return nil, fmt.Errorf("unsupported format %q (expected: table, json, md, sarif, junit, html)", formatName)
	}
}

// Render formats rep into a string using the named formatter.
func Render(formatName string, rep *diag.MultiDiagReport, opts FormatOptions) (string, error) {
	f, err := Get(formatName)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := f.Format(&buf, rep, opts); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ExportToFile formats rep and writes it to outPath (auto-generating a timestamped filename when outPath is empty).
func ExportToFile(rep *diag.MultiDiagReport, formatName, outPath string, opts FormatOptions) (string, error) {
	f, err := Get(formatName)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(outPath) == "" {
		ts := time.Now().Format("20060102-150405")
		outPath = fmt.Sprintf("k666s-diag-report-%s.%s", ts, f.Extension())
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	var buf bytes.Buffer
	if err := f.Format(&buf, rep, opts); err != nil {
		return "", err
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		return "", fmt.Errorf("write report %q: %w", outPath, err)
	}
	return outPath, nil
}
