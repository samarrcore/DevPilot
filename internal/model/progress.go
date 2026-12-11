package model

import "time"

// Clock returns the current wall-clock or deterministic test time.
// Callers may pass time.Now directly since func() time.Time is assignable to Clock.
type Clock func() time.Time

// Now returns c() when c is non-nil, falling back to time.Now().
func (c Clock) Now() time.Time {
	if c != nil {
		return c()
	}
	return time.Now()
}

// ProgressKind identifies the lifecycle stage of a preflight progress event.
type ProgressKind string

const (
	ProgressStepStarted  ProgressKind = "step_started"
	ProgressStepFinished ProgressKind = "step_finished"
	ProgressReportReady  ProgressKind = "report_ready"
)

// ProgressEvent communicates live preflight progress and final report delivery
// from cmd/devpilot to renderers without coupling internal/tui to probes or rules.
// Severity must remain empty on probe:* steps (no premature per-probe severity).
type ProgressEvent struct {
	Kind      ProgressKind `json:"kind"`
	StepID    string       `json:"step_id,omitempty"`
	Label     string       `json:"label,omitempty"`
	Severity  Severity     `json:"severity,omitempty"`
	Note      string       `json:"note,omitempty"`
	Timestamp time.Time    `json:"timestamp"`
	Report    *Report      `json:"report,omitempty"`
}

// NewProgressEvent constructs a ProgressEvent stamped via clock.Now().
func NewProgressEvent(kind ProgressKind, clock Clock) ProgressEvent {
	return ProgressEvent{
		Kind:      kind,
		Timestamp: clock.Now(),
	}
}
