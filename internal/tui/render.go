package tui

import (
	"errors"
	"fmt"
	"image/color"
	"io"
	"sort"
	"strings"

	"charm.land/lipgloss/v2"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

// RenderOptions configures static preflight rendering for terminal output.
type RenderOptions struct {
	NoColor   bool
	ASCIIOnly bool
	Width     int
	Clock     model.Clock
}

// RenderStatic renders a completed, read-only model.Report using Lip Gloss
// without starting a Bubble Tea program or entering raw mode.
func RenderStatic(w io.Writer, r *model.Report, opts RenderOptions) error {
	if w == nil {
		return errors.New("cannot render report to nil writer")
	}
	if r == nil {
		return errors.New("cannot render nil report")
	}

	sanitized := security.SanitizeReport(r)
	ts := sanitized.Timestamp
	if ts.IsZero() {
		ts = opts.Clock.Now()
	}

	border := lipgloss.NormalBorder()
	if opts.ASCIIOnly {
		border = lipgloss.ASCIIBorder()
	}

	contentWidth := 0
	if opts.Width > 0 {
		// Reserve 2 columns for left/right border characters.
		contentWidth = opts.Width - 2
		if contentWidth < 18 {
			contentWidth = 18
		}
	}

	var out strings.Builder

	// 1. Flight ASCII Header
	headerLines := []string{
		styleHeaderTitle(opts.NoColor).Render("DEVPILOT PREFLIGHT // PILOT"),
		fmt.Sprintf("Target: %s", sanitized.TargetDir),
		fmt.Sprintf("Time:   %s", ts.Format("2006-01-02 15:04:05 MST")),
	}
	headerBox := lipgloss.NewStyle().
		Border(border).
		Padding(0, 1)
	if !opts.NoColor {
		headerBox = headerBox.BorderForeground(lipgloss.Cyan)
	}
	if contentWidth > 0 {
		headerBox = headerBox.Width(contentWidth)
	}
	out.WriteString(headerBox.Render(strings.Join(headerLines, "\n")))
	out.WriteString("\n")

	// 2. Sorted Findings (Grounded -> Caution -> Clear)
	sorted := make([]model.Finding, len(sanitized.Findings))
	copy(sorted, sanitized.Findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		return severityWeight(sorted[i].Severity) < severityWeight(sorted[j].Severity)
	})

	labelStyle := lipgloss.NewStyle().Bold(true)
	for _, f := range sorted {
		var body strings.Builder
		badge := styleBadge(f.Severity, opts.NoColor).Render(badgeText(f.Severity))
		title := labelStyle.Render(f.Title)
		fmt.Fprintf(&body, "%s %s (%s)", badge, title, f.ID)

		if len(f.Evidence) > 0 {
			body.WriteString("\n")
			body.WriteString(labelStyle.Render("Evidence:"))
			for _, ev := range f.Evidence {
				fmt.Fprintf(&body, "\n  - %s: %s (source: %s)", ev.Key, ev.Value, ev.Source)
			}
		}

		if f.Fix != nil {
			fmt.Fprintf(&body, "\n%s %s", labelStyle.Render("Fix:"), f.Fix.Title)
			fmt.Fprintf(&body, "\n  %s %s", labelStyle.Render("Action:"), f.Fix.ActionType)
			if len(f.Fix.Params) > 0 {
				paramStrs := make([]string, 0, len(f.Fix.Params))
				for k, v := range f.Fix.Params {
					paramStrs = append(paramStrs, fmt.Sprintf("%s=%s", k, v))
				}
				sort.Strings(paramStrs)
				fmt.Fprintf(&body, " [%s]", strings.Join(paramStrs, ", "))
			}
			if f.Fix.Explanation != "" {
				fmt.Fprintf(&body, "\n  %s %s", labelStyle.Render("Note:"), f.Fix.Explanation)
			}
		}

		if f.Risk != "" {
			fmt.Fprintf(&body, "\n%s %s", labelStyle.Render("Risk:"), strings.ToUpper(string(f.Risk)))
		}

		if f.Verify != "" {
			fmt.Fprintf(&body, "\n%s %s", labelStyle.Render("Verify:"), f.Verify)
		}

		cardStyle := lipgloss.NewStyle().
			Border(border).
			Padding(0, 1)
		if !opts.NoColor {
			cardStyle = cardStyle.BorderForeground(severityColor(f.Severity))
		}
		if contentWidth > 0 {
			cardStyle = cardStyle.Width(contentWidth)
		}
		out.WriteString("\n")
		out.WriteString(cardStyle.Render(body.String()))
		out.WriteString("\n")
	}

	// 3. Summary Footer
	statusText := "FLIGHT READY"
	statusSev := model.SeverityClear
	if sanitized.Summary.Grounded > 0 {
		statusText = "GROUNDED - Blockers detected"
		statusSev = model.SeverityGrounded
	} else if sanitized.Summary.Caution > 0 {
		statusText = "CAUTION - Advisory warnings detected"
		statusSev = model.SeverityCaution
	}

	footerLines := []string{
		fmt.Sprintf("%s %s", labelStyle.Render("Status:"), styleBadge(statusSev, opts.NoColor).Render(statusText)),
		fmt.Sprintf("Summary: %d Total | %d Grounded | %d Caution | %d Clear",
			sanitized.Summary.Total, sanitized.Summary.Grounded, sanitized.Summary.Caution, sanitized.Summary.Clear),
	}
	footerBox := lipgloss.NewStyle().
		Border(border).
		Padding(0, 1)
	if !opts.NoColor {
		footerBox = footerBox.BorderForeground(severityColor(statusSev))
	}
	if contentWidth > 0 {
		footerBox = footerBox.Width(contentWidth)
	}
	out.WriteString("\n")
	out.WriteString(footerBox.Render(strings.Join(footerLines, "\n")))
	out.WriteString("\n")

	_, err := io.WriteString(w, out.String())
	return err
}

func styleHeaderTitle(noColor bool) lipgloss.Style {
	s := lipgloss.NewStyle().Bold(true)
	if !noColor {
		s = s.Foreground(lipgloss.Cyan)
	}
	return s
}

func styleBadge(sev model.Severity, noColor bool) lipgloss.Style {
	s := lipgloss.NewStyle().Bold(true)
	if !noColor {
		s = s.Foreground(severityColor(sev))
	}
	return s
}

func severityColor(sev model.Severity) color.Color {
	switch sev {
	case model.SeverityGrounded:
		return lipgloss.Red
	case model.SeverityCaution:
		return lipgloss.Yellow
	case model.SeverityClear:
		return lipgloss.Green
	default:
		return lipgloss.White
	}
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

func badgeText(s model.Severity) string {
	switch s {
	case model.SeverityGrounded:
		return "[GROUNDED]"
	case model.SeverityCaution:
		return "[CAUTION]"
	case model.SeverityClear:
		return "[CLEAR]"
	default:
		return "[" + string(s) + "]"
	}
}
