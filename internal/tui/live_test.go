package tui

import (
	"bytes"
	"context"
	"go/parser"
	"go/token"
	"strings"
	"sync"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

func testFakeClock(start time.Time) (*time.Time, model.Clock) {
	now := start
	return &now, model.Clock(func() time.Time { return now })
}

func updateLiveModel(t *testing.T, m Model, msg tea.Msg) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	lm, ok := next.(Model)
	if !ok {
		t.Fatalf("Update returned %T, want tui.Model", next)
	}
	return lm, cmd
}

func TestLiveModel_ProbeStepStartedAndFinishedLeaveSeverityEmpty(t *testing.T) {
	now, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, ASCIIOnly: true, Clock: clock})

	evStart := model.NewProgressEvent(model.ProgressStepStarted, clock)
	evStart.StepID = "probe:node"
	evStart.Label = "Checking Node.js"
	evStart.Severity = model.SeverityGrounded // must be ignored on probe:* steps

	m, _ = updateLiveModel(t, m, evStart)
	steps := m.Steps()
	if len(steps) != 1 {
		t.Fatalf("expected 1 step after step_started, got %d", len(steps))
	}
	if steps[0].ID != "probe:node" || steps[0].Done {
		t.Fatalf("unexpected step state after step_started: %+v", steps[0])
	}
	if steps[0].Severity != "" {
		t.Fatalf("probe:* step_started Severity = %q, want empty", steps[0].Severity)
	}

	*now = now.Add(250 * time.Millisecond)
	evFinish := model.NewProgressEvent(model.ProgressStepFinished, clock)
	evFinish.StepID = "probe:node"
	evFinish.Label = "Checked Node.js"
	evFinish.Note = "v20.11.0"
	evFinish.Severity = model.SeverityCaution // must still be ignored on probe:* steps

	m, _ = updateLiveModel(t, m, evFinish)
	steps = m.Steps()
	if len(steps) != 1 {
		t.Fatalf("expected upsert to keep 1 step, got %d", len(steps))
	}
	if !steps[0].Done {
		t.Fatalf("expected step to be Done after step_finished: %+v", steps[0])
	}
	if steps[0].Severity != "" {
		t.Fatalf("probe:* step_finished Severity = %q, want empty", steps[0].Severity)
	}
	if steps[0].Label != "Checked Node.js" || steps[0].Note != "v20.11.0" {
		t.Fatalf("unexpected label/note after upsert: %+v", steps[0])
	}
}

func TestLiveModel_SpinnerTickMsgAdvancesFrameWithInjectedClock(t *testing.T) {
	now, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, ASCIIOnly: true, Clock: clock})

	firstFrame := m.SpinnerView()
	*now = now.Add(100 * time.Millisecond)

	var cmd tea.Cmd
	m, cmd = updateLiveModel(t, m, spinner.TickMsg{
		Time: clock.Now(),
		ID:   m.SpinnerID(),
	})
	if cmd == nil {
		t.Fatal("expected spinner tick follow-up Cmd")
	}

	secondFrame := m.SpinnerView()
	if secondFrame == firstFrame {
		t.Fatalf("expected spinner frame to advance from %q, still %q", firstFrame, secondFrame)
	}

	view := m.View()
	if !view.AltScreen {
		t.Fatal("expected View().AltScreen = true")
	}
	if !strings.Contains(view.Content, "Elapsed: 100ms") {
		t.Fatalf("expected View content to show injected elapsed 100ms, got:\n%s", view.Content)
	}
}

func TestLiveModel_WindowSizeMsgStoresWidthAndHeight(t *testing.T) {
	_, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, Clock: clock})

	m, _ = updateLiveModel(t, m, tea.WindowSizeMsg{Width: 96, Height: 34})
	if m.Width() != 96 || m.Height() != 34 {
		t.Fatalf("got dimensions %dx%d, want 96x34", m.Width(), m.Height())
	}
}

func TestLiveModel_QuitOnQAndCtrlC(t *testing.T) {
	_, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))

	cases := []struct {
		name string
		msg  tea.KeyPressMsg
	}{
		{
			name: "q",
			msg:  tea.KeyPressMsg{Code: 'q', Text: "q"},
		},
		{
			name: "ctrl+c",
			msg:  tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.msg.String() != tc.name {
				t.Fatalf("test KeyPressMsg.String() = %q, want %q", tc.msg.String(), tc.name)
			}
			m := NewModel(RenderOptions{NoColor: true, Clock: clock})
			next, cmd := updateLiveModel(t, m, tc.msg)
			if !next.Quitting() {
				t.Fatalf("expected Quitting() = true on %q", tc.name)
			}
			if cmd == nil {
				t.Fatalf("expected non-nil tea.Quit cmd on %q", tc.name)
			}
			if _, ok := cmd().(tea.QuitMsg); !ok {
				t.Fatalf("expected cmd() to return tea.QuitMsg on %q, got %T", tc.name, cmd())
			}
		})
	}
}

func TestLiveModel_ReportReadyStoresReportAndMarksDone(t *testing.T) {
	now, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, Clock: clock})

	start := model.NewProgressEvent(model.ProgressStepStarted, clock)
	start.StepID = "rules:evaluate"
	start.Label = "Evaluating rules"
	m, _ = updateLiveModel(t, m, start)

	*now = now.Add(500 * time.Millisecond)
	rep := &model.Report{
		Timestamp: clock.Now(),
		TargetDir: `~\projects\app`,
		Findings: []model.Finding{
			{
				ID:       "RULE-NODE-OK",
				Title:    "Node.js ready",
				Category: model.CategoryTooling,
				Severity: model.SeverityClear,
				Verify:   "node -v",
			},
		},
	}
	rep.ComputeSummary()

	ready := model.NewProgressEvent(model.ProgressReportReady, clock)
	ready.Report = rep
	m, _ = updateLiveModel(t, m, ready)

	if !m.Done() {
		t.Fatal("expected Done() = true after ProgressReportReady")
	}
	if m.Report() == nil || len(m.Report().Findings) != 1 {
		t.Fatalf("expected stored report with 1 finding, got %+v", m.Report())
	}
	for _, s := range m.Steps() {
		if !s.Done {
			t.Fatalf("expected checklist step %q to be Done after report ready", s.ID)
		}
	}
}

func TestLiveModel_ClosedStreamSignalEndsChecklistWithoutPanic(t *testing.T) {
	_, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, Clock: clock})

	start := model.NewProgressEvent(model.ProgressStepStarted, clock)
	start.StepID = "probe:git"
	start.Label = "Checking Git"
	m, _ = updateLiveModel(t, m, start)

	m, cmd := updateLiveModel(t, m, ProgressStreamClosedMsg{})
	if cmd != nil {
		t.Fatalf("expected nil cmd on closed stream, got non-nil")
	}
	if !m.StreamClosed() || !m.Done() {
		t.Fatalf("expected StreamClosed()=true and Done()=true, got streamClosed=%v done=%v", m.StreamClosed(), m.Done())
	}
	if !strings.Contains(m.View().Content, "Progress stream closed.") {
		t.Fatalf("expected View to state closed stream status, got:\n%s", m.View().Content)
	}
}

func TestLiveModel_ViewRedactsFakeUsernameEnvValueAndControls(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\fakeuser99`)
	t.Setenv("USERNAME", "fakeuser99")
	t.Setenv("HOME", "/home/fakeuser99")

	_, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, ASCIIOnly: true, Clock: clock})

	ev := model.NewProgressEvent(model.ProgressStepStarted, clock)
	ev.StepID = "probe:node\x1b[31m"
	ev.Label = `Checking C:\Users\fakeuser99\bin\node.exe`
	ev.Note = `api_key=envSecretValue999 ` + "\x1b]8;;https://evil.example\x07click\x1b]8;;\x07"

	if !strings.Contains(ev.Label, "fakeuser99") {
		t.Fatalf("precondition failed: ev.Label missing raw fakeuser99: %q", ev.Label)
	}
	if !strings.Contains(ev.Note, "envSecretValue999") || !strings.Contains(ev.Note, "https://evil.example") {
		t.Fatalf("precondition failed: ev.Note missing raw secret/URL: %q", ev.Note)
	}
	if !strings.Contains(ev.StepID, "\x1b[31m") {
		t.Fatalf("precondition failed: ev.StepID missing raw control sequence: %q", ev.StepID)
	}

	m, _ = updateLiveModel(t, m, ev)
	view := m.View()
	if !view.AltScreen {
		t.Fatal("expected View().AltScreen = true")
	}

	if err := security.ValidateNoColorOutput(view.Content); err != nil {
		t.Fatalf("NoColor view violated ValidateNoColorOutput: %v\n%s", err, view.Content)
	}

	for _, leaked := range []string{"fakeuser99", "envSecretValue999", "https://evil.example"} {
		if strings.Contains(view.Content, leaked) {
			t.Fatalf("View output leaked %q:\n%s", leaked, view.Content)
		}
	}
	if !strings.Contains(view.Content, "~") {
		t.Fatalf("expected redacted path in View output, got:\n%s", view.Content)
	}
	for _, kept := range []string{"Checking", "click"} {
		if !strings.Contains(view.Content, kept) {
			t.Fatalf("expected non-secret text %q to survive in View output:\n%s", kept, view.Content)
		}
	}
}

func TestLiveModel_RedactsStepIDAndPreservesChecklistKey(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\fakeuser99`)
	t.Setenv("USERNAME", "fakeuser99")

	now, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, ASCIIOnly: true, Clock: clock})

	rawStepID := `probe:C:\Users\fakeuser99\node`
	if !strings.Contains(rawStepID, `C:\Users\fakeuser99`) {
		t.Fatalf("precondition failed: rawStepID %q missing user profile path", rawStepID)
	}

	evStart := model.NewProgressEvent(model.ProgressStepStarted, clock)
	evStart.StepID = rawStepID
	evStart.Label = "Checking Node.js"
	m, _ = updateLiveModel(t, m, evStart)

	*now = now.Add(50 * time.Millisecond)
	evFinish := model.NewProgressEvent(model.ProgressStepFinished, clock)
	evFinish.StepID = rawStepID
	evFinish.Label = "Checked Node.js"
	m, _ = updateLiveModel(t, m, evFinish)

	steps := m.Steps()
	if len(steps) != 1 {
		t.Fatalf("expected same raw StepID across two events to map to 1 step, got %d: %+v", len(steps), steps)
	}
	if strings.Contains(steps[0].ID, "fakeuser99") {
		t.Fatalf("stored StepID leaked fakeuser99: %q", steps[0].ID)
	}
	if !steps[0].Done || steps[0].Label != "Checked Node.js" {
		t.Fatalf("expected finished upserted step, got %+v", steps[0])
	}
	if steps[0].Severity != "" {
		t.Fatalf("expected empty Severity on probe:* step, got %q", steps[0].Severity)
	}
}

func TestLiveModel_UpdateDoesNotMutateEarlierCopy(t *testing.T) {
	now, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, ASCIIOnly: true, Clock: clock})

	evNodeStart := model.NewProgressEvent(model.ProgressStepStarted, clock)
	evNodeStart.StepID = "probe:node"
	evNodeStart.Label = "Checking Node.js"
	m, _ = updateLiveModel(t, m, evNodeStart)

	snapshot := m

	*now = now.Add(50 * time.Millisecond)
	evNodeFinish := model.NewProgressEvent(model.ProgressStepFinished, clock)
	evNodeFinish.StepID = "probe:node"
	evNodeFinish.Label = "Checked Node.js"
	m, _ = updateLiveModel(t, m, evNodeFinish)

	evJavaStart := model.NewProgressEvent(model.ProgressStepStarted, clock)
	evJavaStart.StepID = "probe:java"
	evJavaStart.Label = "Checking Java"
	m, _ = updateLiveModel(t, m, evJavaStart)

	snapSteps := snapshot.Steps()
	if len(snapSteps) != 1 {
		t.Fatalf("snapshot has %d steps, want 1", len(snapSteps))
	}
	if snapSteps[0].Done {
		t.Fatalf("snapshot step Done mutated to true, want false: %+v", snapSteps[0])
	}
	if _, exists := snapshot.stepIdx["probe:java"]; exists {
		t.Fatalf("snapshot stepIdx unexpectedly mutated to contain %q: %v", "probe:java", snapshot.stepIdx)
	}
	if len(m.Steps()) != 2 || !m.Steps()[0].Done {
		t.Fatalf("updated model should have 2 steps with probe:node Done, got %+v", m.Steps())
	}
}

func TestLiveModel_StreamClosedDoesNotMutateEarlierCopy(t *testing.T) {
	_, clock := testFakeClock(time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC))
	m := NewModel(RenderOptions{NoColor: true, ASCIIOnly: true, Clock: clock})

	evStart := model.NewProgressEvent(model.ProgressStepStarted, clock)
	evStart.StepID = "probe:node"
	evStart.Label = "Checking Node.js"
	m, _ = updateLiveModel(t, m, evStart)

	snapshot := m

	m, _ = updateLiveModel(t, m, ProgressStreamClosedMsg{})

	if snapshot.done {
		t.Fatal("snapshot.done mutated to true, want false")
	}
	if snapshot.streamClosed {
		t.Fatal("snapshot.streamClosed mutated to true, want false")
	}
	if len(snapshot.steps) != 1 {
		t.Fatalf("snapshot has %d steps, want 1", len(snapshot.steps))
	}
	for i, s := range snapshot.steps {
		if s.Done {
			t.Fatalf("snapshot.steps[%d].Done mutated to true, want false: %+v", i, s)
		}
	}

	if !m.done {
		t.Fatal("updated m.done = false, want true")
	}
	if len(m.steps) != 1 {
		t.Fatalf("updated m has %d steps, want 1", len(m.steps))
	}
	for i, s := range m.steps {
		if !s.Done {
			t.Fatalf("updated m.steps[%d].Done = false, want true: %+v", i, s)
		}
	}
}

func TestListenProgress_ReceivesEventCancelAndClosedChannel(t *testing.T) {
	clock := model.Clock(func() time.Time {
		return time.Date(2026, 12, 11, 22, 40, 0, 0, time.UTC)
	})

	t.Run("receives_single_event", func(t *testing.T) {
		ch := make(chan model.ProgressEvent, 1)
		want := model.NewProgressEvent(model.ProgressStepStarted, clock)
		want.StepID = "probe:node"
		ch <- want

		cmd := ListenProgress(context.Background(), ch)
		msg := cmd()
		got, ok := msg.(model.ProgressEvent)
		if !ok {
			t.Fatalf("expected model.ProgressEvent, got %T", msg)
		}
		if got.StepID != "probe:node" {
			t.Fatalf("StepID = %q, want %q", got.StepID, "probe:node")
		}
	})

	t.Run("closed_channel_returns_ProgressStreamClosedMsg", func(t *testing.T) {
		ch := make(chan model.ProgressEvent)
		close(ch)

		cmd := ListenProgress(context.Background(), ch)
		msg := cmd()
		if _, ok := msg.(ProgressStreamClosedMsg); !ok {
			t.Fatalf("expected ProgressStreamClosedMsg on closed channel, got %T", msg)
		}
	})

	t.Run("ctx_cancel_unblocks_and_returns_ProgressStreamClosedMsg", func(t *testing.T) {
		ch := make(chan model.ProgressEvent)
		ctx, cancel := context.WithCancel(context.Background())

		done := make(chan tea.Msg, 1)
		go func() {
			done <- ListenProgress(ctx, ch)()
		}()

		cancel()
		msg := <-done
		if _, ok := msg.(ProgressStreamClosedMsg); !ok {
			t.Fatalf("expected ProgressStreamClosedMsg on ctx cancel, got %T", msg)
		}
	})
}

type syncRenderBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	once    sync.Once
	written chan struct{}
}

func newSyncRenderBuffer() *syncRenderBuffer {
	return &syncRenderBuffer{written: make(chan struct{})}
}

func (s *syncRenderBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	n, err := s.buf.Write(p)
	s.mu.Unlock()
	if n > 0 {
		s.once.Do(func() { close(s.written) })
	}
	return n, err
}

func (s *syncRenderBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestHeadlessProgram_AltScreenAndNoColor(t *testing.T) {
	clock := model.Clock(func() time.Time {
		return time.Date(2026, 12, 11, 22, 45, 0, 0, time.UTC)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := make(chan model.ProgressEvent, 4)
	ev := model.NewProgressEvent(model.ProgressStepStarted, clock)
	ev.StepID = "probe:node"
	ev.Label = "Checking Node.js"
	ch <- ev

	m := NewLiveModel(ctx, ch, cancel, RenderOptions{
		NoColor:   true,
		ASCIIOnly: true,
		Clock:     clock,
	})

	var in bytes.Buffer
	out := newSyncRenderBuffer()
	p := tea.NewProgram(
		m,
		tea.WithContext(ctx),
		tea.WithInput(&in),
		tea.WithOutput(out),
		tea.WithWindowSize(80, 24),
		tea.WithEnvironment([]string{"NO_COLOR=1", "TERM=xterm-256color"}),
		tea.WithoutSignals(),
	)

	go func() {
		<-out.written
		p.Send(tea.KeyPressMsg{Code: 'q', Text: "q"})
	}()

	finalModel, err := p.Run()
	if err != nil && !strings.Contains(err.Error(), "program was killed") {
		t.Fatalf("unexpected Run() error: %v", err)
	}

	lm, ok := finalModel.(Model)
	if !ok {
		t.Fatalf("expected final Model, got %T", finalModel)
	}
	if !lm.Quitting() {
		t.Fatal("expected Quitting() = true after sending q")
	}

	rendered := out.String()
	if !strings.Contains(rendered, "\x1b[?1049h") {
		t.Fatalf("expected alt-screen enter sequence (\\x1b[?1049h) in output:\n%q", rendered)
	}
	if !strings.Contains(rendered, "\x1b[?1049l") {
		t.Fatalf("expected alt-screen exit sequence (\\x1b[?1049l) in output:\n%q", rendered)
	}
	if err := security.ValidateNoColorOutput(rendered); err != nil {
		t.Fatalf("headless NoColor output contained forbidden color SGR: %v\n%q", err, rendered)
	}
}

func TestLiveTUI_ImportBoundary(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "live.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("failed to parse live.go imports: %v", err)
	}

	forbidden := []string{
		"devpilot/internal/probe",
		"devpilot/internal/infer",
		"devpilot/internal/rules",
		"devpilot/internal/report",
	}

	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		for _, bad := range forbidden {
			if strings.HasPrefix(path, bad) {
				t.Fatalf("live.go violates import boundary by importing %q", path)
			}
		}
		if strings.HasPrefix(path, "devpilot/") &&
			path != "devpilot/internal/model" &&
			path != "devpilot/internal/security" {
			t.Fatalf("live.go imports unexpected internal package %q", path)
		}
		if strings.Contains(path, ".") &&
			!strings.HasPrefix(path, "charm.land/") {
			t.Fatalf("live.go imports non-Charm third-party package %q", path)
		}
	}
}
