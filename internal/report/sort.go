package report

import (
	"sort"

	"devpilot/internal/model"
)

// SortFindings returns a copy of findings ordered by severity
// (Grounded -> Caution -> Clear) and then by ID ascending.
func SortFindings(findings []model.Finding) []model.Finding {
	sorted := make([]model.Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		wi := severityWeight(sorted[i].Severity)
		wj := severityWeight(sorted[j].Severity)
		if wi != wj {
			return wi < wj
		}
		return sorted[i].ID < sorted[j].ID
	})
	return sorted
}

func severityWeight(s model.Severity) int {
	switch s {
	case model.SeverityGrounded:
		return 0
	case model.SeverityCaution:
		return 1
	case model.SeverityClear:
		return 2
	default:
		return 3
	}
}
