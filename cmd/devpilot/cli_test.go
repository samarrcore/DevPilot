package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"devpilot/internal/model"
	"devpilot/internal/probe"
	"devpilot/internal/tui"
)

type stubExecer struct{}

func (stubExecer) Run(ctx context.Context, command string, args ...string) (string, string, error) {
	return "", "", nil
}

func (stubExecer) LookPath(file string) (string, error) {
	return "", errors.New("stub")
}

func healthyProbeFuncs() ProbeFuncs {
	return ProbeFuncs{
		Node: func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			return probe.NodeResult{Found: true, Version: "20.11.0", Path: `~\bin\node`}, nil
		},
		Npm: func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			return probe.ToolResult{Name: "npm", Found: true, Version: "10.2.4", Path: `~\bin\npm`}, nil
		},
		Git: func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			return probe.ToolResult{Name: "git", Found: true, Version: "2.45.0", Path: `~\bin\git`}, nil
		},
		Java: func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			return probe.ToolResult{Name: "java", Found: true, Version: "17.0.10", Path: `~\jdk\bin\java`}, nil
		},
		Adb: func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			return probe.ToolResult{Name: "adb", Found: true, Version: "1.0.41", Path: `~\sdk\platform-tools\adb`}, nil
		},
		Gradle: func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			return probe.ToolResult{Name: "gradle", Found: true, Version: "8.8", Path: `~\gradle\bin\gradle`}, nil
		},
		AndroidSDK: func() (probe.AndroidSDKResult, error) {
			return probe.AndroidSDKResult{
				EnvSet:           true,
				EnvName:          "ANDROID_HOME",
				DirectoryExists:  true,
				HasPlatformTools: true,
				RedactedPath:     `~\Android\Sdk`,
			}, nil
		},
		WindowsEnv: func() (probe.WindowsEnvResult, error) {
			return probe.WindowsEnvResult{
				EffectivePSPolicy: "RemoteSigned",
				JavaHomeSet:       true,
				JavaHomeValid:     true,
				JavaHomeRedacted:  `~\jdk`,
			}, nil
		},
	}
}

func testDeps(stdout, stderr *bytes.Buffer, probes ProbeFuncs) Deps {
	fixed := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	return Deps{
		Clock:  func() time.Time { return fixed },
		Stdout: stdout,
		Stderr: stderr,
		IsTTY:  func() bool { return false },
		Getenv: func(string) string { return "" },
		Execer: stubExecer{},
		Probes: probes,
	}
}

func TestRunCLI_ExitCodes(t *testing.T) {
	dir := t.TempDir()

	t.Run("clear_exits_0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI([]string{"preflight", "--json", "--dir", dir}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr: %s)", code, errBuf.String())
		}
	})

	t.Run("caution_exits_0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		probes := healthyProbeFuncs()
		probes.Git = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			return probe.ToolResult{Name: "git", Found: false, Error: "not found"}, nil
		}
		deps := testDeps(&out, &errBuf, probes)
		code := runCLI([]string{"preflight", "--json", "--dir", dir}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0 for Caution, got %d", code)
		}
		var rep model.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if rep.Summary.Caution == 0 || rep.Summary.Grounded != 0 {
			t.Fatalf("expected Caution > 0 and Grounded == 0, got %+v", rep.Summary)
		}
	})

	t.Run("grounded_exits_1", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		probes := healthyProbeFuncs()
		probes.Node = func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			return probe.NodeResult{Found: false, Error: "missing"}, nil
		}
		deps := testDeps(&out, &errBuf, probes)
		code := runCLI([]string{"preflight", "--json", "--dir", dir}, deps)
		if code != 1 {
			t.Fatalf("expected exit 1 for Grounded, got %d", code)
		}
	})

	t.Run("unknown_flag_exits_2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI([]string{"preflight", "--unknown-flag", "--dir", dir}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if errBuf.Len() == 0 {
			t.Fatal("expected error message on stderr")
		}
	})

	t.Run("positional_arg_exits_2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI([]string{"preflight", "--dir", dir, "unexpected-arg"}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if !strings.Contains(errBuf.String(), "Unexpected") {
			t.Fatalf("expected unexpected positional arg notice, got %q", errBuf.String())
		}
	})

	t.Run("missing_dir_exits_2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		missing := filepath.Join(dir, "does-not-exist")
		code := runCLI([]string{"preflight", "--dir", missing}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if errBuf.Len() == 0 {
			t.Fatal("expected error message on stderr")
		}
	})

	t.Run("unknown_subcommand_exits_2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI([]string{"bogus"}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
	})
}

func TestRunCLI_HelpExits0(t *testing.T) {
	for _, args := range [][]string{
		{"--help"},
		{"help"},
		{"preflight", "--help"},
		{"preflight", "-h"},
	} {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI(args, deps)
		if code != 0 {
			t.Fatalf("args=%v: expected exit 0, got %d", args, code)
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("args=%v: expected usage text on stdout, got %q", args, out.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("args=%v: expected empty stderr, got %q", args, errBuf.String())
		}
	}
}

func TestRunCLI_JSONAndPlainConflict(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, healthyProbeFuncs())
	deps.IsTTY = func() bool { return true }

	code := runCLI([]string{"preflight", "--json", "--plain", "--dir", dir}, deps)
	if code != 2 {
		t.Fatalf("expected exit 2 for --json + --plain conflict, got %d", code)
	}

	var parsed model.Report
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid JSON on stdout, got err=%v\nstdout=%s", err, out.String())
	}
	if parsed.Summary.Total == 0 {
		t.Fatal("expected populated report findings in JSON output")
	}

	stderrLines := strings.Split(strings.TrimSpace(errBuf.String()), "\n")
	if len(stderrLines) != 1 || !strings.Contains(stderrLines[0], "--json") || !strings.Contains(stderrLines[0], "--plain") {
		t.Fatalf("expected one-line conflict notice on stderr, got %q", errBuf.String())
	}
}

func TestRunCLI_ModeRoutingAndClock(t *testing.T) {
	dir := t.TempDir()
	fixed := time.Date(2026, 12, 10, 17, 45, 0, 0, time.UTC)

	t.Run("json_in_tty_skips_tui", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		tuiCalled := false
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		deps.Clock = func() time.Time { return fixed }
		deps.IsTTY = func() bool { return true }
		deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			tuiCalled = true
			return nil
		}

		code := runCLI([]string{"preflight", "--json", "--dir", dir}, deps)
		if code != 0 || tuiCalled {
			t.Fatalf("code=%d tuiCalled=%v", code, tuiCalled)
		}
		var rep model.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if !rep.Timestamp.Equal(fixed) {
			t.Fatalf("expected deterministic timestamp %v, got %v", fixed, rep.Timestamp)
		}
	})

	t.Run("plain_in_tty_skips_tui_and_uses_clock", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		tuiCalled := false
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		deps.Clock = func() time.Time { return fixed }
		deps.IsTTY = func() bool { return true }
		deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			tuiCalled = true
			return nil
		}

		code := runCLI([]string{"preflight", "--plain", "--dir", dir}, deps)
		if code != 0 || tuiCalled {
			t.Fatalf("code=%d tuiCalled=%v", code, tuiCalled)
		}
		if !strings.Contains(out.String(), "2026-12-10 17:45:00 UTC") {
			t.Fatalf("expected deterministic timestamp in plain output:\n%s", out.String())
		}
	})

	t.Run("non_tty_falls_back_to_plain", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		tuiCalled := false
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		deps.IsTTY = func() bool { return false }
		deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			tuiCalled = true
			return nil
		}

		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 0 || tuiCalled {
			t.Fatalf("expected plain fallback without TUI, code=%d tuiCalled=%v", code, tuiCalled)
		}
		if !strings.Contains(out.String(), "DevPilot Preflight Inspection Report") {
			t.Fatalf("expected plain header in stdout:\n%s", out.String())
		}
	})

	for _, ciVar := range []string{"CI", "GITHUB_ACTIONS", "TF_BUILD"} {
		t.Run("ci_env_"+ciVar+"_falls_back_to_plain", func(t *testing.T) {
			var out, errBuf bytes.Buffer
			tuiCalled := false
			deps := testDeps(&out, &errBuf, healthyProbeFuncs())
			deps.IsTTY = func() bool { return true }
			deps.Getenv = func(k string) string {
				if k == ciVar {
					return "true"
				}
				return ""
			}
			deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
				tuiCalled = true
				return nil
			}

			code := runCLI([]string{"preflight", "--dir", dir}, deps)
			if code != 0 || tuiCalled {
				t.Fatalf("expected plain fallback under %s, code=%d tuiCalled=%v", ciVar, code, tuiCalled)
			}
			if !strings.Contains(out.String(), "DevPilot Preflight Inspection Report") {
				t.Fatalf("expected plain report under %s", ciVar)
			}
		})
	}

	t.Run("term_dumb_falls_back_to_plain", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		tuiCalled := false
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		deps.IsTTY = func() bool { return true }
		deps.Getenv = func(k string) string {
			if k == "TERM" {
				return "dumb"
			}
			return ""
		}
		deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			tuiCalled = true
			return nil
		}

		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 0 || tuiCalled {
			t.Fatalf("expected plain fallback under TERM=dumb, code=%d tuiCalled=%v", code, tuiCalled)
		}
		if !strings.Contains(out.String(), "DevPilot Preflight Inspection Report") {
			t.Fatalf("expected plain report under TERM=dumb")
		}
	})

	t.Run("interactive_tty_with_NO_COLOR_passes_noColor_true", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		var gotNoColor bool
		tuiCalled := false
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		deps.IsTTY = func() bool { return true }
		deps.Getenv = func(k string) string {
			if k == "NO_COLOR" {
				return "1"
			}
			return ""
		}
		deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			tuiCalled = true
			gotNoColor = noColor
			return nil
		}

		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 0 || !tuiCalled || !gotNoColor {
			t.Fatalf("expected TUI with noColor=true, code=%d tuiCalled=%v gotNoColor=%v", code, tuiCalled, gotNoColor)
		}
	})

	t.Run("interactive_tty_without_NO_COLOR_passes_noColor_false", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		gotNoColor := true
		tuiCalled := false
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		deps.IsTTY = func() bool { return true }
		deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			tuiCalled = true
			gotNoColor = noColor
			return nil
		}

		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 0 || !tuiCalled || gotNoColor {
			t.Fatalf("expected TUI with noColor=false, code=%d tuiCalled=%v gotNoColor=%v", code, tuiCalled, gotNoColor)
		}
	})
}

func TestRunCLI_ProbeFailureAndPanicNormalization(t *testing.T) {
	dir := t.TempDir()

	probes := healthyProbeFuncs()
	// 1. Returned error with token/ANSI/long text (must sanitize & truncate <= 160 chars)
	longErr := "\x1b[31mexec failed with ghp_1234567890abcdef1234567890abcdef and " + strings.Repeat("detail ", 30) + "\x1b[0m"
	probes.Node = func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
		return probe.NodeResult{}, errors.New(longErr)
	}
	// 2. Security-blocked error
	probes.Git = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{}, errors.New("security violation: relative path blocked")
	}
	// 3. Forced panic
	probes.WindowsEnv = func() (probe.WindowsEnvResult, error) {
		panic("nil registry handle Bearer supersecretTok99")
	}

	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, probes)
	code := runCLI([]string{"preflight", "--json", "--dir", dir}, deps)
	if code != 0 {
		t.Fatalf("expected degraded probes to normalize to Caution and exit 0, got %d\nstdout=%s\nstderr=%s",
			code, out.String(), errBuf.String())
	}

	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
	if rep.Summary.Grounded != 0 {
		t.Fatalf("expected 0 Grounded findings when probes fail, got %+v\nfindings=%+v", rep.Summary, rep.Findings)
	}
	if rep.Summary.Caution < 3 {
		t.Fatalf("expected at least 3 Caution findings for degraded probes, got %+v", rep.Summary)
	}

	expectedTypes := map[string]string{
		"PROBE-NODE-DEGRADED":        "probe_error",
		"PROBE-GIT-DEGRADED":         "security_blocked",
		"PROBE-WINDOWS-ENV-DEGRADED": "panic",
	}

	found := map[string]bool{}
	for _, f := range rep.Findings {
		wantType, ok := expectedTypes[f.ID]
		if !ok {
			continue
		}
		found[f.ID] = true

		if f.Severity != model.SeverityCaution {
			t.Fatalf("%s: expected SeverityCaution, got %q", f.ID, f.Severity)
		}
		if f.Risk != model.RiskLow {
			t.Fatalf("%s: expected RiskLow, got %q", f.ID, f.Risk)
		}
		if f.Fix == nil || (f.Fix.ActionType != model.ActionInstallToolVersion && f.Fix.ActionType != model.ActionSetEnvVar) {
			t.Fatalf("%s: expected typed Fix, got %+v", f.ID, f.Fix)
		}
		if f.Verify == "" {
			t.Fatalf("%s: expected non-empty Verify command", f.ID)
		}

		evMap := make(map[string]string, len(f.Evidence))
		for _, ev := range f.Evidence {
			evMap[ev.Key] = ev.Value
		}
		if evMap["failure_type"] != wantType {
			t.Fatalf("%s: failure_type = %q, want %q", f.ID, evMap["failure_type"], wantType)
		}
		if evMap["probe"] == "" {
			t.Fatalf("%s: missing probe evidence key", f.ID)
		}
		detail := evMap["detail"]
		if detail == "" || len([]rune(detail)) > 160 {
			t.Fatalf("%s: invalid detail length (%d): %q", f.ID, len([]rune(detail)), detail)
		}
	}

	for id := range expectedTypes {
		if !found[id] {
			t.Fatalf("missing normalized finding %s in report", id)
		}
	}

	raw := out.String()
	for _, leaked := range []string{"ghp_", "supersecretTok99", `\u001b`} {
		if strings.Contains(raw, leaked) {
			t.Fatalf("output leaked %q: %s", leaked, raw)
		}
	}
}

func TestCoordinator_BoundedChannelCancellationAndPanic(t *testing.T) {
	t.Run("cancel_unblocks_full_channel_and_exits_goroutine", func(t *testing.T) {
		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())

		probeStarted := make(chan struct{})
		probes := healthyProbeFuncs()
		probes.Node = func(pctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			close(probeStarted)
			return probe.NodeResult{Found: true, Version: "20.11.0", Path: `~\bin\node`}, nil
		}
		deps := testDeps(&out, &errBuf, probes)

		// Buffer capacity 3 fills across infer(start/finish) + probe:node(start),
		// so probes.Node runs and closes probeStarted before probe:node(finish) blocks on full ch.
		ch, done := startPreflightCoordinatorWithCapacity(ctx, dir, deps, 3, nil)
		<-probeStarted
		cancel()
		<-done

		for range ch {
		}
	})

	t.Run("fake_probe_panic_emits_redacted_caution_and_closes_channel", func(t *testing.T) {
		t.Setenv("USERPROFILE", `C:\Users\coorduser`)
		t.Setenv("USERNAME", "coorduser")

		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		probes := healthyProbeFuncs()
		probes.Git = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			panic(`git boom at C:\Users\coorduser\repo Bearer coordSecret99`)
		}
		deps := testDeps(&out, &errBuf, probes)

		ch, done := startPreflightCoordinator(context.Background(), dir, deps)
		var events []model.ProgressEvent
		for ev := range ch {
			events = append(events, ev)
		}
		<-done

		if len(events) < 3 {
			t.Fatalf("expected multiple progress events plus ready report, got %d", len(events))
		}
		for _, ev := range events {
			if strings.HasPrefix(ev.StepID, "probe:") && ev.Severity != "" {
				t.Fatalf("probe step %q unexpectedly set premature Severity %q", ev.StepID, ev.Severity)
			}
			if strings.Contains(ev.Note, "coorduser") || strings.Contains(ev.Note, "coordSecret99") {
				t.Fatalf("event note leaked sensitive data: %q", ev.Note)
			}
		}

		lastStep := events[len(events)-2]
		if lastStep.Severity != model.SeverityCaution {
			t.Fatalf("expected final evaluation step SeverityCaution, got %+v", lastStep)
		}

		ready := events[len(events)-1]
		if ready.Kind != model.ProgressReportReady || ready.Report == nil {
			t.Fatalf("expected final ProgressReportReady with Report, got %+v", ready)
		}
		if ready.Report.Summary.Caution < 1 {
			t.Fatalf("expected Caution finding from panicked probe, got summary %+v", ready.Report.Summary)
		}
		rawReport, _ := json.Marshal(ready.Report)
		for _, leaked := range []string{"coorduser", "coordSecret99", "goroutine "} {
			if strings.Contains(string(rawReport), leaked) {
				t.Fatalf("ready report leaked %q: %s", leaked, rawReport)
			}
		}
	})

	t.Run("coordinator_panic_recover_synthesizes_caution_and_closes_channel", func(t *testing.T) {
		t.Setenv("USERPROFILE", `C:\Users\coordpanic`)
		t.Setenv("USERNAME", "coordpanic")

		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())

		ch, done := startPreflightCoordinatorWithCapacity(context.Background(), dir, deps, defaultCoordinatorBufSize, func() {
			panic(`boom at C:\Users\coordpanic\work token=panicTok99`)
		})
		var events []model.ProgressEvent
		for ev := range ch {
			events = append(events, ev)
		}
		<-done

		if len(events) != 2 {
			t.Fatalf("expected 2 events (Caution step + ProgressReportReady), got %d: %+v", len(events), events)
		}
		if events[0].Kind != model.ProgressStepFinished || events[0].Severity != model.SeverityCaution {
			t.Fatalf("expected redacted Caution step, got %+v", events[0])
		}
		if events[1].Kind != model.ProgressReportReady || events[1].Report == nil {
			t.Fatalf("expected ProgressReportReady with Report, got %+v", events[1])
		}
		if events[1].Report.Summary.Caution != 1 || events[1].Report.Summary.Total != 1 {
			t.Fatalf("expected 1 Caution finding in panic report, got %+v", events[1].Report.Summary)
		}
		raw, _ := json.Marshal(events[1].Report)
		for _, leaked := range []string{"coordpanic", "panicTok99", "goroutine "} {
			if strings.Contains(string(raw), leaked) {
				t.Fatalf("coordinator panic report leaked %q: %s", leaked, raw)
			}
		}
	})
}

type testPanicMsg struct {
	payload string
}

type testPanicModel struct {
	tui.Model
}

func (m testPanicModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if pm, ok := msg.(testPanicMsg); ok {
		panic(pm.payload)
	}
	next, cmd := m.Model.Update(msg)
	return testPanicModel{Model: next.(tui.Model)}, cmd
}

type syncFirstWriteBuf struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	once    sync.Once
	written chan struct{}
}

func newSyncFirstWriteBuf() *syncFirstWriteBuf {
	return &syncFirstWriteBuf{written: make(chan struct{})}
}

func (s *syncFirstWriteBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	n, err := s.buf.Write(p)
	s.mu.Unlock()
	if n > 0 {
		s.once.Do(func() { close(s.written) })
	}
	return n, err
}

func (s *syncFirstWriteBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestHeadlessProgram_PanicRecoveryCallsKillAndRedactsStderr(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\panicdev`)
	t.Setenv("USERNAME", "panicdev")

	clock := model.Clock(func() time.Time {
		return time.Date(2026, 12, 11, 22, 50, 0, 0, time.UTC)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := make(chan model.ProgressEvent, 4)
	ev := model.NewProgressEvent(model.ProgressStepStarted, clock)
	ev.StepID = "probe:node"
	ev.Label = "Checking Node.js"
	ch <- ev

	base := tui.NewLiveModel(ctx, ch, cancel, tui.RenderOptions{
		NoColor:   true,
		ASCIIOnly: true,
		Clock:     clock,
	})

	var in, errBuf bytes.Buffer
	out := newSyncFirstWriteBuf()
	p := tea.NewProgram(
		testPanicModel{Model: base},
		tea.WithContext(ctx),
		tea.WithInput(&in),
		tea.WithOutput(out),
		tea.WithWindowSize(80, 24),
		tea.WithEnvironment([]string{"NO_COLOR=1", "TERM=xterm-256color"}),
		tea.WithoutCatchPanics(),
		tea.WithoutSignals(),
	)

	go func() {
		<-out.written
		p.Send(testPanicMsg{payload: `boom at C:\Users\panicdev\app Bearer panicSecretTok99`})
	}()

	_, _, recovered := runProgramWithPanicRecovery(p, cancel, &errBuf)
	if !recovered {
		t.Fatal("expected runProgramWithPanicRecovery to catch Update panic and set recovered=true")
	}
	if ctx.Err() == nil {
		t.Fatal("expected panic recovery to cancel coordinator context")
	}

	rendered := out.String()
	if !strings.Contains(rendered, "\x1b[?1049h") {
		t.Fatalf("expected alt-screen enter sequence in output:\n%q", rendered)
	}
	if !strings.Contains(rendered, "\x1b[?1049l") {
		t.Fatalf("expected alt-screen exit sequence after p.Kill():\n%q", rendered)
	}
	if !strings.Contains(rendered, "\x1b[?25h") {
		t.Fatalf("expected cursor-show sequence (\\x1b[?25h) after p.Kill():\n%q", rendered)
	}

	errText := strings.TrimSpace(errBuf.String())
	if errText == "" || strings.Contains(errText, "\n") {
		t.Fatalf("expected exactly one redacted line on stderr, got: %q", errBuf.String())
	}
	for _, forbidden := range []string{"goroutine", "panicdev", "panicSecretTok99"} {
		if strings.Contains(errText, forbidden) {
			t.Fatalf("stderr leaked %q: %q", forbidden, errText)
		}
	}
	if !strings.Contains(errText, "~") {
		t.Fatalf("expected redacted profile path in stderr summary, got: %q", errText)
	}
}

func TestShouldRunLive_RoutingConditions(t *testing.T) {
	emptyEnv := func(string) string { return "" }
	envWith := func(k, v string) func(string) string {
		return func(key string) string {
			if key == k {
				return v
			}
			return ""
		}
	}

	cases := []struct {
		name      string
		jsonMode  bool
		plainMode bool
		isTTY     bool
		getenv    func(string) string
		want      bool
	}{
		{
			name:   "interactive_tty_clean_env",
			isTTY:  true,
			getenv: emptyEnv,
			want:   true,
		},
		{
			name:   "interactive_tty_NO_COLOR_still_runs_live_without_color",
			isTTY:  true,
			getenv: envWith("NO_COLOR", "1"),
			want:   true,
		},
		{
			name:     "json_flag_disables_live",
			jsonMode: true,
			isTTY:    true,
			getenv:   emptyEnv,
			want:     false,
		},
		{
			name:      "plain_flag_disables_live",
			plainMode: true,
			isTTY:     true,
			getenv:    emptyEnv,
			want:      false,
		},
		{
			name:   "non_tty_stdout_disables_live",
			isTTY:  false,
			getenv: emptyEnv,
			want:   false,
		},
		{
			name:   "term_dumb_disables_live",
			isTTY:  true,
			getenv: envWith("TERM", "dumb"),
			want:   false,
		},
		{
			name:   "ci_env_disables_live",
			isTTY:  true,
			getenv: envWith("CI", "true"),
			want:   false,
		},
		{
			name:   "github_actions_disables_live",
			isTTY:  true,
			getenv: envWith("GITHUB_ACTIONS", "true"),
			want:   false,
		},
		{
			name:   "tf_build_disables_live",
			isTTY:  true,
			getenv: envWith("TF_BUILD", "True"),
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldRunLive(tc.jsonMode, tc.plainMode, tc.isTTY, tc.getenv)
			if got != tc.want {
				t.Fatalf("shouldRunLive(%v, %v, %v) = %v, want %v",
					tc.jsonMode, tc.plainMode, tc.isTTY, got, tc.want)
			}
		})
	}
}

func TestRunCLI_LivePath_CompletionExitCodesAndPanic(t *testing.T) {
	fixed := time.Date(2026, 12, 11, 23, 0, 0, 0, time.UTC)

	t.Run("clear_exits_0_and_prints_static_report_after_Run", func(t *testing.T) {
		dir := t.TempDir()
		var errBuf bytes.Buffer
		out := newSyncFirstWriteBuf()
		var in bytes.Buffer

		deps := testDeps(nil, &errBuf, healthyProbeFuncs())
		deps.Clock = func() time.Time { return fixed }
		deps.Stdout = out
		deps.IsTTY = func() bool { return true }
		deps.Getenv = func(k string) string {
			if k == "NO_COLOR" {
				return "1"
			}
			return ""
		}
		deps.RunLive = func(targetDir string, d Deps, noColor bool) int {
			return runLivePreflightWithOptions(
				targetDir,
				d,
				noColor,
				tea.WithInput(&in),
				tea.WithWindowSize(80, 24),
				tea.WithEnvironment([]string{"NO_COLOR=1", "TERM=xterm-256color"}),
				tea.WithoutSignals(),
			)
		}

		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0 on clear live scan, got %d (stderr: %s)", code, errBuf.String())
		}
		rendered := out.String()
		if !strings.Contains(rendered, "DEVPILOT PREFLIGHT // PILOT") || !strings.Contains(rendered, "FLIGHT READY") {
			t.Fatalf("expected post-Run static report on stdout, got:\n%s", rendered)
		}
	})

	t.Run("grounded_exits_1_and_prints_static_report_after_Run", func(t *testing.T) {
		dir := t.TempDir()
		var errBuf bytes.Buffer
		out := newSyncFirstWriteBuf()
		var in bytes.Buffer

		probes := healthyProbeFuncs()
		probes.Node = func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			return probe.NodeResult{Found: false}, nil
		}
		deps := testDeps(nil, &errBuf, probes)
		deps.Clock = func() time.Time { return fixed }
		deps.Stdout = out
		deps.IsTTY = func() bool { return true }
		deps.Getenv = func(k string) string {
			if k == "NO_COLOR" {
				return "1"
			}
			return ""
		}
		deps.RunLive = func(targetDir string, d Deps, noColor bool) int {
			return runLivePreflightWithOptions(
				targetDir,
				d,
				noColor,
				tea.WithInput(&in),
				tea.WithWindowSize(80, 24),
				tea.WithEnvironment([]string{"NO_COLOR=1", "TERM=xterm-256color"}),
				tea.WithoutSignals(),
			)
		}

		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 1 {
			t.Fatalf("expected exit 1 on grounded live scan, got %d (stderr: %s)", code, errBuf.String())
		}
		rendered := out.String()
		if !strings.Contains(rendered, "GROUNDED") {
			t.Fatalf("expected GROUNDED status in post-Run static report, got:\n%s", rendered)
		}
	})

	t.Run("live_panic_exits_1_and_restores_terminal", func(t *testing.T) {
		var errBuf bytes.Buffer
		out := newSyncFirstWriteBuf()
		var in bytes.Buffer

		deps := testDeps(nil, &errBuf, healthyProbeFuncs())
		deps.Clock = func() time.Time { return fixed }
		deps.Stdout = out
		deps.IsTTY = func() bool { return true }
		deps.RunLive = func(targetDir string, d Deps, noColor bool) int {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ch := make(chan model.ProgressEvent, 1)
			base := tui.NewLiveModel(ctx, ch, cancel, tui.RenderOptions{NoColor: true, Clock: d.Clock})
			p := tea.NewProgram(
				testPanicModel{Model: base},
				tea.WithContext(ctx),
				tea.WithInput(&in),
				tea.WithOutput(d.Stdout),
				tea.WithWindowSize(80, 24),
				tea.WithEnvironment([]string{"NO_COLOR=1", "TERM=xterm-256color"}),
				tea.WithoutCatchPanics(),
				tea.WithoutSignals(),
			)
			go func() {
				<-out.written
				p.Send(testPanicMsg{payload: "live cli panic"})
			}()
			_, _, recovered := runProgramWithPanicRecovery(p, cancel, d.Stderr)
			if recovered {
				return 1
			}
			return 0
		}

		dir := t.TempDir()
		code := runCLI([]string{"preflight", "--dir", dir}, deps)
		if code != 1 {
			t.Fatalf("expected exit 1 on live panic, got %d", code)
		}
		if !strings.Contains(out.String(), "\x1b[?25h") {
			t.Fatalf("expected cursor-show sequence on stdout after panic Kill(), got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "Pilot encountered an internal UI error") || strings.Contains(errBuf.String(), "goroutine") {
			t.Fatalf("unexpected stderr output: %q", errBuf.String())
		}
	})
}

func TestEnableVirtualTerminal_NonConsoleNoOp(t *testing.T) {
	enableVirtualTerminal(nil)()

	var buf bytes.Buffer
	restore := enableVirtualTerminal(&buf)
	restore()
}
