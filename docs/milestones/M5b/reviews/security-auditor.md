# Security Auditor Review: M5b Build Diff (`0ae603e..HEAD`)

**Reviewer:** Security Auditor  
**Scope Reviewed:** `git diff 0ae603e..HEAD -- internal/tui cmd/devpilot` (commits `1438996`, `99dcd6f`, `cd83e1c`, `45878d5`)  
**Verdict:** **APPROVED — Zero Open Security Findings**

---

## Findings

| # | Area / Rule | Location (`file:line`) | Observation & Assessment | Status |
|---|---|---|---|---|
| 1 | Security Rule 8 (Live Model Ingestion & `View()` Output) | `internal/tui/live.go:196-198, 219, 308, 314, 325` | `StepID`, `Label`, and `Note` pass through `security.RedactString` / `security.StripControlSequences` inside `handleProgressEvent` before storage in `Model`, and pass through `security.RedactString` again in `View()`. `Report` passes through `security.SanitizeReport` at ingestion and before rendering. Proven by `TestLiveModel_Security_ViewRedactsUserEnvOSC8AndSGR` (`1438996`). | **Fixed** |
| 2 | ADR 0002 / Panic Isolation in `tea.Cmd` (`ListenProgress`) | `internal/tui/live.go:84-96` | `ListenProgress` installs its own `defer recover()`, discards raw panic values (`_ = r`), and returns `ProgressStreamClosedMsg{}` without printing to `stdout`/`stderr`. Required because `tea.WithoutCatchPanics()` disables Bubble Tea's command-goroutine panic recovery (`tea.go:825, 1032, 1058, 1076`). | **Fixed** |
| 3 | Coordinator Panic Recovery & Raw Stack Prevention | `cmd/devpilot/main.go:301-321` | `startPreflightCoordinatorWithCapacity` recovers any panic escaping `runPreflightScan`, builds a redacted `Caution` finding (`failure_type: panic`, zero `debug.Stack()`, bounded to 160 runes via `buildProbeFailureFinding`), sanitizes via `security.SanitizeReport`, and emits `ProgressReportReady` before closing `ch`. Proven by `TestCoordinator_BoundedChannelCancellationAndPanic` (`99dcd6f`). | **Fixed** |
| 4 | Live `tea.Program` Panic Stderr / `TEA_DEBUG` Prevention | `cmd/devpilot/main.go:348-368, 390` | Live program uses `tea.WithoutCatchPanics()` (`main.go:390`) so Bubble Tea's `recoverFromPanic` (`tea.go:1526-1547`) and `recoverFromGoPanicWithStack` (`tea.go:1558-1579`) never write raw panic values, `debug.Stack()` paths, or `TEA_DEBUG` log files. `runProgramWithPanicRecovery` (`352-368`) cancels context, calls `p.Kill()`, and writes a single line through `writeStderrLine` (`146-156`, calling `security.RedactString`). Proven by `TestHeadlessProgram_PanicRecoveryCallsKillAndRedactsStderr` (`cd83e1c`). | **Fixed** |
| 5 | Coordinator Step Metadata & Premature Severity | `cmd/devpilot/main.go:438-444` | Coordinator `emitStep` sanitizes `StepID`, `Label`, and `Note` with `security.RedactString` / `StripControlSequences` before sending on `ch` and suppresses `Severity` on all `probe:*` events. | **Fixed** |
| 6 | Stderr Warnings Inside Concurrent `runPreflightScan` | `cmd/devpilot/main.go:452, 586, 589` | Manifest inference / YAML rule-engine error warnings call `writeStderrLine(deps.Stderr, ...)`. All messages are stripped and redacted via `security.RedactString` (no Rule 8 leak); in interactive TTY mode these rare error warnings write to `stderr` while alt-screen is active, which is visually untidy on corrupt repos but leaks no secrets or unredacted paths. | **Accepted** *(all strings pass through `writeStderrLine` -> `security.RedactString`; non-security UX artifact deferred to future live warning banner if needed)* |
| 7 | `TargetDir` Path Disclosure in Live & Fallback Paths | `cmd/devpilot/main.go:313, 609`; `internal/tui/render.go:37` | `TargetDir` passes through `security.RedactPath` at report creation and `security.RedactString(RedactPath(...))` inside `SanitizeReport`, enforcing ADR 0003's Path Disclosure Rule (`USERPROFILE`/`LOCALAPPDATA`/`APPDATA` rewritten to `~\...`). | **Fixed** |
| 8 | Untrusted TTY / Flag Routing (`shouldRunLive`) | `cmd/devpilot/main.go:173-184, 229-232` | `shouldRunLive` gates live Bubble Tea execution behind interactive TTY + non-`--json` + non-`--plain` + non-CI + `TERM != "dumb"`. Conflicting `--json --plain` still bypasses Bubble Tea, emits JSON, prints redacted notice, and exits `2`. | **Fixed** |

---

## Summary
All outputs (`stdout`, `stderr`, live `View()`, `RenderStatic`, `ProgressEvent` fields, and panic summaries) enforce Security Rule 8 redaction and control-sequence stripping. Zero **open** security findings exist.
