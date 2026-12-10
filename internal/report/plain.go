package report

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

// RenderPlain prints a clean, human-readable preflight report to w.
// Blockers (Grounded) are listed first, followed by Caution, then Clear.
func RenderPlain(w io.Writer, r *model.Report) error {
	if w == nil {
		return errors.New("cannot render report to nil writer")
	}
	if r == nil {
		return errors.New("cannot render nil report")
	}

	sanitized := security.SanitizeReport(r)

	var b strings.Builder
	fmt.Fprintln(&b, "DevPilot Preflight Inspection Report")
	fmt.Fprintf(&b, "Target: %s\n", sanitized.TargetDir)
	fmt.Fprintf(&b, "Time:   %s\n", sanitized.Timestamp.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintln(&b, strings.Repeat("-", 60))

	// Sort findings: Grounded first, then Caution, then Clear
	sorted := make([]model.Finding, len(sanitized.Findings))
	copy(sorted, sanitized.Findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		return severityWeight(sorted[i].Severity) < severityWeight(sorted[j].Severity)
	})

	for _, f := range sorted {
		badge := badgeFor(f.Severity)
		fmt.Fprintf(&b, "\n[%s] %s (%s)\n", badge, f.Title, f.ID)

		if len(f.Evidence) > 0 {
			fmt.Fprintln(&b, "  Evidence:")
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "    - %s: %s (source: %s)\n", ev.Key, ev.Value, ev.Source)
			}
		}

		if f.Fix != nil {
			fmt.Fprintf(&b, "  Fix:       %s\n", f.Fix.Title)
			fmt.Fprintf(&b, "    Action:  %s", f.Fix.ActionType)
			if len(f.Fix.Params) > 0 {
				paramStrs := make([]string, 0, len(f.Fix.Params))
				for k, v := range f.Fix.Params {
					paramStrs = append(paramStrs, fmt.Sprintf("%s=%s", k, v))
				}
				sort.Strings(paramStrs)
				fmt.Fprintf(&b, " [%s]", strings.Join(paramStrs, ", "))
			}
			fmt.Fprintln(&b)
			if f.Fix.Explanation != "" {
				fmt.Fprintf(&b, "    Note:    %s\n", f.Fix.Explanation)
			}
		}

		if f.Risk != "" {
			fmt.Fprintf(&b, "  Risk:      %s\n", strings.ToUpper(string(f.Risk)))
		}

		if f.Verify != "" {
			fmt.Fprintf(&b, "  Verify:    %s\n", f.Verify)
		}
	}

	fmt.Fprintln(&b, "\n"+strings.Repeat("-", 60))
	statusSummary := "FLIGHT READY"
	if sanitized.Summary.Grounded > 0 {
		statusSummary = "GROUNDED - Blockers detected"
	} else if sanitized.Summary.Caution > 0 {
		statusSummary = "CAUTION - Advisory warnings detected"
	}

	fmt.Fprintf(&b, "Status: %s\n", statusSummary)
	fmt.Fprintf(&b, "Summary: %d Total | %d Grounded | %d Caution | %d Clear\n",
		sanitized.Summary.Total, sanitized.Summary.Grounded, sanitized.Summary.Caution, sanitized.Summary.Clear)

	clean := security.StripControlSequences(b.String())
	_, err := io.WriteString(w, clean)
	return err
}

func severityWeight(s model.Severity) int {
	switch s {
	case model.SeverityGrounded:
		return 0 // highest priority
	case model.SeverityCaution:
		return 1
	case model.SeverityClear:
		return 2
	default:
		return 3
	}
}

func badgeFor(s model.Severity) string {
	switch s {
	case model.SeverityGrounded:
		return "GROUNDED"
	case model.SeverityCaution:
		return "CAUTION"
	case model.SeverityClear:
		return "CLEAR"
	default:
		return string(s)
	}
}
