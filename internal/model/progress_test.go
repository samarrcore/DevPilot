package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestClock_NilSafetyAndDeterministicClock(t *testing.T) {
	var nilClock Clock
	before := time.Now()
	got := nilClock.Now()
	after := time.Now()

	if got.IsZero() {
		t.Fatal("nil Clock.Now() returned zero time; expected fallback to time.Now()")
	}
	if got.Before(before) || got.After(after) {
		t.Fatalf("nil Clock.Now() = %v outside [%v, %v]", got, before, after)
	}

	fixed := time.Date(2026, 12, 11, 19, 0, 0, 0, time.UTC)
	detClock := Clock(func() time.Time { return fixed })
	if !detClock.Now().Equal(fixed) {
		t.Fatalf("deterministic Clock.Now() = %v, want %v", detClock.Now(), fixed)
	}
}

func TestProgressEvent_ZeroValueValidAndNoSeverity(t *testing.T) {
	var ev ProgressEvent

	if ev.Severity != "" {
		t.Fatalf("zero-value ProgressEvent has Severity %q, want empty", ev.Severity)
	}
	if ev.Kind != "" || ev.StepID != "" || ev.Label != "" || ev.Note != "" || ev.Report != nil {
		t.Fatalf("unexpected non-zero fields in ProgressEvent zero value: %+v", ev)
	}
	if !ev.Timestamp.IsZero() {
		t.Fatalf("zero-value ProgressEvent Timestamp = %v, want zero", ev.Timestamp)
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal(ProgressEvent{}) failed: %v", err)
	}
	if strings.Contains(string(raw), "severity") {
		t.Fatalf("zero-value ProgressEvent JSON unexpectedly includes severity: %s", raw)
	}
}

func TestNewProgressEvent_UsesInjectedClockAndEmptySeverity(t *testing.T) {
	fixed := time.Date(2026, 12, 11, 19, 5, 0, 0, time.UTC)
	clock := Clock(func() time.Time { return fixed })

	ev := NewProgressEvent(ProgressStepFinished, clock)
	ev.StepID = "probe:node"
	ev.Label = "Checking Node.js"

	if ev.Kind != ProgressStepFinished {
		t.Fatalf("Kind = %q, want %q", ev.Kind, ProgressStepFinished)
	}
	if !ev.Timestamp.Equal(fixed) {
		t.Fatalf("Timestamp = %v, want %v", ev.Timestamp, fixed)
	}
	if ev.Severity != "" {
		t.Fatalf("probe step Severity = %q, want empty", ev.Severity)
	}
}
