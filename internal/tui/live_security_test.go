package tui

import (
	"strings"
	"testing"
	"time"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

func TestLiveModel_Security_ViewRedactsUserEnvOSC8AndSGR(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\livepilot99`)
	t.Setenv("USERNAME", "livepilot99")
	t.Setenv("HOME", "/home/livepilot99")
	t.Setenv("LOCALAPPDATA", `C:\Users\livepilot99\AppData\Local`)
	t.Setenv("COMPUTERNAME", "LIVE-PILOT-HOST")

	clock := model.Clock(func() time.Time {
		return time.Date(2026, 12, 11, 22, 30, 0, 0, time.UTC)
	})

	rawStepID := `probe:C:\Users\livepilot99\node` + "\x1b[31m"
	rawLabel := `Checking C:\Users\livepilot99\bin\node.exe` + " \x1b[58;5;196mbadcolor\x1b[0m"
	rawNote := `access_token=liveSecretEnv999 ` +
		"\x1b]8;;https://evil-live.example\x07click\x1b]8;;\x07 " +
		"\xc2\x9b38:2::255:0:0mcolonSGR on LIVE-PILOT-HOST"

	// Precondition: verify every raw target value is present in the input.
	for _, raw := range []struct {
		field string
		val   string
		want  string
	}{
		{"StepID", rawStepID, "livepilot99"},
		{"StepID", rawStepID, "\x1b[31m"},
		{"Label", rawLabel, "livepilot99"},
		{"Label", rawLabel, "\x1b[58;5;196m"},
		{"Note", rawNote, "liveSecretEnv999"},
		{"Note", rawNote, "https://evil-live.example"},
		{"Note", rawNote, "\xc2\x9b"},
		{"Note", rawNote, "LIVE-PILOT-HOST"},
	} {
		if !strings.Contains(raw.val, raw.want) {
			t.Fatalf("precondition failed: %s missing %q in %q", raw.field, raw.want, raw.val)
		}
	}

	ev := model.NewProgressEvent(model.ProgressStepStarted, clock)
	ev.StepID = rawStepID
	ev.Label = rawLabel
	ev.Note = rawNote

	for _, tc := range []struct {
		name    string
		noColor bool
	}{
		{name: "no_color", noColor: true},
		{name: "color_enabled", noColor: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewModel(RenderOptions{NoColor: tc.noColor, ASCIIOnly: true, Clock: clock})
			next, _ := m.Update(ev)
			lm := next.(Model)

			view := lm.View()
			if !view.AltScreen {
				t.Fatal("expected View().AltScreen = true")
			}

			assertNoC1OrUnsafeControls(t, tc.name, view.Content)
			if tc.noColor {
				if err := security.ValidateNoColorOutput(view.Content); err != nil {
					t.Fatalf("NoColor view failed ValidateNoColorOutput: %v\n%s", err, view.Content)
				}
			}

			forbidden := []string{
				"livepilot99",
				"liveSecretEnv999",
				"https://evil-live.example",
				"LIVE-PILOT-HOST",
				"\x1b[31m",
				"\x1b[58;5;196m",
				"\xc2\x9b",
			}
			for _, bad := range forbidden {
				if strings.Contains(view.Content, bad) {
					t.Fatalf("View output leaked %q:\n%s", bad, view.Content)
				}
			}

			// Verify stored checklist step state is also sanitized at Update time.
			steps := lm.Steps()
			if len(steps) != 1 {
				t.Fatalf("expected 1 step, got %d", len(steps))
			}
			for _, bad := range forbidden {
				if strings.Contains(steps[0].ID, bad) || strings.Contains(steps[0].Label, bad) || strings.Contains(steps[0].Note, bad) {
					t.Fatalf("stored LiveStep leaked %q: %+v", bad, steps[0])
				}
			}

			// Guard against over-redaction.
			for _, kept := range []string{"Checking", "click", "~"} {
				if !strings.Contains(view.Content, kept) {
					t.Fatalf("expected %q to survive in View output:\n%s", kept, view.Content)
				}
			}
		})
	}
}
