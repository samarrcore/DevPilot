package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

// ProgressStreamClosedMsg is delivered when the progress channel closes (!ok).
type ProgressStreamClosedMsg struct{}

// LiveStep tracks one checklist row rendered during a live preflight scan.
type LiveStep struct {
	ID         string
	Label      string
	Note       string
	Severity   model.Severity
	Done       bool
	StartedAt  time.Time
	FinishedAt time.Time
}

// Model implements tea.Model for the M5b live preflight checklist view.
// All stored step labels, notes, and reports are sanitized on ingestion and
// passed through internal/security before rendering.
type Model struct {
	steps        []LiveStep
	stepIdx      map[string]int
	spinner      spinner.Model
	clock        model.Clock
	startedAt    time.Time
	width        int
	height       int
	report       *model.Report
	done         bool
	streamClosed bool
	quitting     bool
	opts         RenderOptions
}

// NewModel creates a live checklist Model configured with opts.
func NewModel(opts RenderOptions) Model {
	spStyle := lipgloss.NewStyle()
	if !opts.NoColor {
		spStyle = spStyle.Foreground(lipgloss.Cyan)
	}
	sp := spinner.New(
		spinner.WithSpinner(spinner.Line),
		spinner.WithStyle(spStyle),
	)

	return Model{
		stepIdx:   make(map[string]int),
		spinner:   sp,
		clock:     opts.Clock,
		startedAt: opts.Clock.Now(),
		width:     opts.Width,
		opts:      opts,
	}
}

// Init returns the initial spinner tick command.
// spinner.Tick reads the wall clock; this is production-only, and frame stepping
// ignores TickMsg.Time, so headless tests inject TickMsg directly and are unaffected.
func (m Model) Init() tea.Cmd {
	return m.spinner.Tick
}

// Update handles live progress events, spinner ticks, window size updates,
// quit keys, and stream closure without starting any goroutines.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case model.ProgressEvent:
		m.cloneChecklist()
		m.handleProgressEvent(msg)
		return m, nil

	case ProgressStreamClosedMsg:
		m.cloneChecklist()
		m.streamClosed = true
		m.done = true
		for i := range m.steps {
			m.steps[i].Done = true
		}
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		}
		return m, nil

	default:
		return m, nil
	}
}

func (m *Model) cloneChecklist() {
	if len(m.steps) > 0 {
		cloned := make([]LiveStep, len(m.steps))
		copy(cloned, m.steps)
		m.steps = cloned
	} else {
		m.steps = nil
	}
	clonedIdx := make(map[string]int, len(m.stepIdx))
	for k, v := range m.stepIdx {
		clonedIdx[k] = v
	}
	m.stepIdx = clonedIdx
}

func (m *Model) handleProgressEvent(ev model.ProgressEvent) {
	id := security.RedactString(security.StripControlSequences(ev.StepID))
	label := security.RedactString(ev.Label)
	note := security.RedactString(ev.Note)
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = m.clock.Now()
	}

	// Enforce ADR 0002 ("No Premature Per-Probe Severity"): probe:* steps
	// never carry a per-probe Severity before rules:evaluate completes.
	var sev model.Severity
	if !strings.HasPrefix(id, "probe:") {
		sev = model.Severity(security.StripControlSequences(string(ev.Severity)))
	}

	switch ev.Kind {
	case model.ProgressStepStarted:
		m.upsertStep(id, label, note, sev, false, ts)

	case model.ProgressStepFinished:
		m.upsertStep(id, label, note, sev, true, ts)

	case model.ProgressReportReady:
		m.report = security.SanitizeReport(ev.Report)
		m.done = true
		for i := range m.steps {
			m.steps[i].Done = true
		}
	}
}

func (m *Model) upsertStep(id, label, note string, sev model.Severity, done bool, ts time.Time) {
	if id == "" {
		return
	}
	if m.stepIdx == nil {
		m.stepIdx = make(map[string]int)
	}
	if idx, ok := m.stepIdx[id]; ok {
		step := m.steps[idx]
		if label != "" {
			step.Label = label
		}
		if note != "" {
			step.Note = note
		}
		step.Severity = sev
		step.Done = done
		if !done && step.StartedAt.IsZero() {
			step.StartedAt = ts
		}
		if done {
			step.FinishedAt = ts
		}
		m.steps[idx] = step
		return
	}

	step := LiveStep{
		ID:       id,
		Label:    label,
		Note:     note,
		Severity: sev,
		Done:     done,
	}
	if done {
		step.FinishedAt = ts
	} else {
		step.StartedAt = ts
	}
	m.stepIdx[id] = len(m.steps)
	m.steps = append(m.steps, step)
}

// View renders only redacted strings inside an alternate-screen tea.View.
func (m Model) View() tea.View {
	border := lipgloss.NormalBorder()
	if m.opts.ASCIIOnly {
		border = lipgloss.ASCIIBorder()
	}

	contentWidth := 0
	if m.width > 0 {
		contentWidth = m.width - 2
		if contentWidth < 18 {
			contentWidth = 18
		}
	}

	elapsed := m.clock.Now().Sub(m.startedAt)
	if elapsed < 0 {
		elapsed = 0
	}

	headerStyle := lipgloss.NewStyle().Bold(true)
	if !m.opts.NoColor {
		headerStyle = headerStyle.Foreground(lipgloss.Cyan)
	}

	var b strings.Builder
	b.WriteString(headerStyle.Render("DEVPILOT PREFLIGHT // PILOT"))
	b.WriteString("\n")
	fmt.Fprintf(&b, "Elapsed: %s\n", elapsed.Round(time.Millisecond))

	if len(m.steps) == 0 {
		b.WriteString(fmt.Sprintf("%s Waiting for preflight checks...\n", m.spinner.View()))
	} else {
		for _, step := range m.steps {
			marker := m.spinner.View()
			if step.Done {
				marker = "[DONE]"
			}
			label := security.RedactString(step.Label)
			if label == "" {
				label = security.StripControlSequences(step.ID)
			}
			line := fmt.Sprintf("%s %s", marker, label)
			if step.Note != "" {
				line += " - " + security.RedactString(step.Note)
			}
			b.WriteString(line)
			b.WriteString("\n")
		}
	}

	switch {
	case m.quitting:
		b.WriteString("Status: Flight check canceled.\n")
	case m.report != nil:
		rep := security.SanitizeReport(m.report)
		fmt.Fprintf(&b, "Status: Preflight complete (%d findings).\n", len(rep.Findings))
	case m.streamClosed:
		b.WriteString("Status: Progress stream closed.\n")
	default:
		b.WriteString("Press q or Ctrl+C to cancel.\n")
	}

	box := lipgloss.NewStyle().
		Border(border).
		Padding(0, 1)
	if !m.opts.NoColor {
		box = box.BorderForeground(lipgloss.Cyan)
	}
	if contentWidth > 0 {
		box = box.Width(contentWidth)
	}

	v := tea.NewView(box.Render(strings.TrimRight(b.String(), "\n")))
	v.AltScreen = true
	return v
}

// Steps returns a copy of the checklist steps for inspection in tests.
func (m Model) Steps() []LiveStep {
	out := make([]LiveStep, len(m.steps))
	copy(out, m.steps)
	return out
}

// Report returns the completed sanitized report, or nil if not yet ready.
func (m Model) Report() *model.Report {
	return m.report
}

// Width returns the tracked viewport width.
func (m Model) Width() int {
	return m.width
}

// Height returns the tracked viewport height.
func (m Model) Height() int {
	return m.height
}

// Quitting reports whether the user requested quit via q or ctrl+c.
func (m Model) Quitting() bool {
	return m.quitting
}

// Done reports whether the checklist finished or the progress stream closed.
func (m Model) Done() bool {
	return m.done
}

// StreamClosed reports whether ProgressStreamClosedMsg was received.
func (m Model) StreamClosed() bool {
	return m.streamClosed
}

// SpinnerID returns the underlying spinner ID for deterministic TickMsg tests.
func (m Model) SpinnerID() int {
	return m.spinner.ID()
}

// SpinnerView returns the current spinner frame string.
func (m Model) SpinnerView() string {
	return m.spinner.View()
}
