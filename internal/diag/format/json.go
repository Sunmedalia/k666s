package format

import (
	"encoding/json"
	"io"

	"k666s/internal/diag"
)

// JSONFormatter renders the structured MultiDiagReport as indented JSON.
type JSONFormatter struct{}

func (f *JSONFormatter) Name() string      { return "json" }
func (f *JSONFormatter) Extension() string { return "json" }

func (f *JSONFormatter) Format(w io.Writer, rep *diag.MultiDiagReport, opts FormatOptions) error {
	if rep == nil {
		rep = diag.WrapSingleReport(nil)
	}
	payload := *rep
	if !opts.ShowSuppressed {
		payload.SuppressedFindings = nil
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}
