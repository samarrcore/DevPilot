package report

import (
	"encoding/json"
	"errors"
	"io"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

// RenderJSON serializes the report to structured indented JSON after defensive sanitization.
func RenderJSON(w io.Writer, r *model.Report) error {
	if w == nil {
		return errors.New("cannot render report to nil writer")
	}
	if r == nil {
		return errors.New("cannot render nil report")
	}

	sanitized := security.SanitizeReport(r)
	sanitized.Findings = SortFindings(sanitized.Findings)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(sanitized)
}
