# Milestone 5b Plan: Live Bubble Tea Checklist

**Status:** Draft (awaiting user confirmation before implementation)  
**Baseline:** M5a verified at tag `m5a-verified` (`d953903`)  
**Scope Rule:** Read-only UI and coordinator wiring only. No edits to `go.mod`, `go.sum`, `internal/probe/`, `internal/infer/`, or `internal/rules/`.

---

## 1. Files to Create or Change (Write-Set Mapping per `M5.md` Section 6)

| File | Action | Owner (`M5.md` §6) | Purpose |
|---|---|---|---|
| `internal/model/progress.go` | Change | **Architect** *(prerequisite interface change before TUI build; outside TUI Engineer write-set)* | Add `ProgressKind` constants and `ProgressEvent` struct alongside existing `Clock` and `Now`. |
| `internal/tui/live.go` | Create | **TUI Engineer** | Implement `tea.Model` (`Init`, `Update`, `View() tea.View` with `AltScreen: true`), live checklist rendering, `bubbles/spinner`, channel pump `tea.Cmd` (`listenProgress` with its own `defer recover()`), `WindowSizeMsg` sizing, `q`/`ctrl+c` cancellation, and transition to M5a `RenderStatic` report content. |
| `internal/tui/live_test.go` | Create | **TUI Engineer** | Headless unit tests (all `-race`-clean, zero `time.Sleep`) for `Update` state transitions, deterministic clock/spinner ticks, and `tea.NewProgram` headless execution (`WithInput`/`WithOutput`). |
| `internal/tui/tui_security_test.go` | Change | **Security Auditor** | Adversarial checks ensuring `ProgressEvent.Note` / `Label` / live view output strip control sequences and redact sensitive paths/tokens. |
| `cmd/devpilot/main.go` | Change | **TUI Engineer** | Wire bounded `chan model.ProgressEvent` (capacity 32) coordinator goroutine with `ctx.Done()`-guarded sends and producer `defer recover()`, launch live `tea.Program` with `tea.WithoutCatchPanics()` paired with a `defer recover()` wrapper (`cancel()`, `p.Kill()`, single redacted `Stderr` summary), print final `RenderStatic` report to `Stdout` after `Run()` exits alt screen, and preserve M5a fallback when `--plain`, `--json`, CI, non-TTY, or `TERM=dumb`. |
| `cmd/devpilot/cli_test.go` | Change | **TUI Engineer** | CLI tests (all `-race`-clean) verifying live-progress coordination, `q`/`ctrl+c` cancellation propagation to producer context, headless `WithoutCatchPanics()` + `defer recover()` -> `p.Kill()` restoration/redacted `Stderr` summary, exit-code preservation (`0`/`1`), and static/plain mode non-regression. |

*(No other files in `internal/probe/`, `internal/infer/`, `internal/rules/`, `go.mod`, or `go.sum` are touched.)*

---

## 2. Proposed `model.ProgressEvent` Fields (Fields Only)

Along with `ProgressKind` values (`step_started`, `step_finished`, `report_ready`), `model.ProgressEvent` carries:

- `Kind`: `ProgressKind` (`json:"kind"`) — lifecycle stage (`step_started`, `step_finished`, `report_ready`).
- `StepID`: `string` (`json:"step_id,omitempty"`) — opaque step identifier emitted by `cmd/devpilot` (e.g., `infer`, `probe:node`, `rules:evaluate`).
- `Label`: `string` (`json:"label,omitempty"`) — short human-readable checklist row label for display.
- `Severity`: `Severity` (`json:"severity,omitempty"`) — always empty (`""`) on `probe:*` steps per ADR 0002 ("No Premature Per-Probe Severity"); final severities live in `Report` after `rules:evaluate`.
- `Note`: `string` (`json:"note,omitempty"`) — pre-redacted one-line summary; never carries raw `error` values, raw paths, or env values.
- `Timestamp`: `time.Time` (`json:"timestamp"`) — populated via `model.Clock.Now()`.
- `Report`: `*Report` (`json:"report,omitempty"`) — immutable completed report snapshot, non-nil only when `Kind == "report_ready"`.

---

## 3. Automated Test Plan (One Line per Test — All Run Under `go test -race`)

- `TestLiveModel_Update_HandlesProgressEventsAndFinalReport`: Feeds `step_started`, `step_finished`, and `report_ready` into `Model.Update` headless and verifies checklist progression and transition to final findings.
- `TestLiveModel_Update_HandlesWindowSizeMsg`: Sends `tea.WindowSizeMsg{Width, Height}` to `Model.Update` and verifies layout wrapping/borders stay bounded without overflow.
- `TestLiveModel_Update_QuitOnQAndCtrlC`: Sends `tea.KeyPressMsg` for `"q"` and `"ctrl+c"`, asserting `tea.Quit` command emission, cancellation callback invocation, and `Canceled` state.
- `TestLiveModel_Update_SpinnerDeterminismWithInjectedClock`: Steps `Model.Update` with injected `spinner.TickMsg{Time: fixedClock.Now(), ID: spinnerID}` and advancing `fixedClock`, asserting deterministic spinner frames and elapsed duration with zero `time.Sleep`.
- `TestLiveModel_NoColorAndControlStripping`: Renders live checklist and completed views under `NoColor: true` and `NoColor: false` with adversarial repo strings in `Label`/`Note`, asserting Criterion 5 regex and control-sequence rules.
- `TestLiveProgram_HeadlessPanicRecoveryRestoresTerminal`: Runs `tea.NewProgram` headless (`tea.WithoutCatchPanics()`, `WithInput`, `WithOutput`, `WithWindowSize`) through the `cmd/devpilot` `defer recover()` wrapper (`cancel()` + `p.Kill()`), injects a panic inside `Update`, and asserts `p.Kill()` completes, renderer/alt-screen/cursor-restore escape output (`ansi.ResetModeAltScreenSaveCursor` / cursor-show) is emitted, and `Stderr` receives a single redacted line with zero stack trace.
- `TestCoordinator_BoundedChannelCancellationAndProducerPanic`: Runs the `cmd/devpilot` coordinator against a blocking/panicking fake probe and cancels `ctx` mid-scan, asserting zero goroutine leaks under `-race`, `defer recover()` `Caution` degradation in `Report`, and clean channel closure.

---

## 4. Manual Verification Checks for Criterion 7 (User-Performed)

To be run by the user in both **Windows Terminal** (standalone app) and **`conhost.exe`** (classic `cmd.exe`, Consolas/Lucida Console):

1. **Live scan + `q` quit**: Run `devpilot preflight --dir <fixture>` interactively, press `q` while checklist steps/spinner are active, and confirm clean exit, disabled raw mode (normal typing/echo works), visible cursor, exited alt screen, and intact prompt.
2. **Live scan + `ctrl+c` quit**: Run `devpilot preflight --dir <fixture>` interactively, press `ctrl+c` mid-scan, and confirm immediate abort, restored raw mode/cursor/prompt, and no dangling probe processes.
3. **Forced panic restoration**: Trigger a controlled panic inside the interactive `Update` loop (using a test-only / hidden build-tagged harness or temporary panic trigger approved before execution) and confirm the terminal is restored (raw mode off, alt screen exited, cursor visible), the single-line redacted panic message appears with no stack trace, the shell prompt returns within about one second, and typing echoes normally afterward.
4. **Live scan to completion**: Let `devpilot preflight --dir <fixture>` finish naturally and verify smooth transition from the live checklist to the post-run `Stdout` static findings view with expected exit code (`0` on Clear/Caution, `1` on Grounded).

---

## 5. Checks That Cannot Be Automated (and Why)

- **Real Windows Console Raw-Mode & `CONIN$`/`CONOUT$` Restoration**: Headless tests pass `bytes.Buffer` / `io.Reader` via `tea.WithInput`/`tea.WithOutput`, bypassing Windows `SetConsoleMode` / `Restore` syscalls on real console handles.
- **Cursor Visibility & Alt-Screen Buffer Switching on Real Terminal Emulators**: Tests can assert emitted ANSI sequences (`?1049l`, `?25h`), but cannot verify how Windows Terminal or legacy `conhost.exe` interprets and restores scrollback, cursor state, and line editing after normal quit or panic.
- **Interactive Signal/Keystroke Timing During Live Probes**: Real keyboard timing (`q` and Windows Console `Ctrl+C` input record delivery) against live child processes requires an attached Windows console session.
- **Visual Rendering on `conhost.exe` (Consolas / Lucida Console)**: Spinner glyph width, borders, and flicker behavior across resize events require human visual inspection.
