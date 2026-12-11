# ADR-0002: M5b Live Progress Channel and Injected Clock

**Status:** Accepted (Design Round)  
**Date:** 2026-12-10  
**Milestone:** M5 (M5a ships first; M5b layers live progress)

---

## Context
M5a ships static findings rendering, terminal mode selection, and plain/JSON output first. M5b adds a live-ticking Bubble Tea checklist with `bubbles/spinner` and deterministic spinner/timestamp tests via an injected clock, while keeping `internal/tui` strictly isolated from `internal/probe`, `internal/infer`, and `internal/rules`.

## Decision
1. **M5b Progress Architecture — Bounded Unidirectional Channel (`<-chan model.ProgressEvent`):**
   - `cmd/devpilot` runs preflight stages (`infer`, individual probes, `rules:evaluate`) in a coordinator goroutine with a cancellable `context.Context` and emits `model.ProgressEvent` values onto a buffered channel (`make(chan model.ProgressEvent, 32)`), ending with `ProgressReportReady` carrying `*model.Report`.
   - `internal/tui` consumes events via a Bubble Tea `tea.Cmd` pump (`listenProgress`), rendering checklist progress without importing `probe`, `infer`, or `rules`.
2. **Mandatory Safety Guards (Reconciling Devil's Advocate & Security Auditor Objections):**
   - **Producer-Goroutine Panic Recovery:** The M5b coordinator goroutine **must** execute its own `defer recover()` so a panic in any probe or evaluator never crashes the Go runtime while Bubble Tea holds raw terminal state. On recovery, it synthesizes a redacted `Caution` finding (`failure_type: panic`, zero stack trace) and emits `ProgressReportReady` before closing the channel.
   - **Live Program Panic Recovery & Terminal Restoration (`tea.WithoutCatchPanics()`):** The default Bubble Tea panic handler (`recoverFromPanic` / `recoverFromGoPanicWithStack`) writes raw panic values we cannot redact to `stderr`; additionally, `debug.Stack()` includes module-cache paths containing the username, and under `TEA_DEBUG` (sourced: `tea.go:1538-1546, 1570-1578`) it creates `bubbletea-panic-<ts>.log`. Therefore, `cmd/devpilot` launches the live `tea.Program` with `tea.WithoutCatchPanics()`. Because `WithoutCatchPanics()` bypasses `Run()`'s deferred `recoverFromPanic` and `Run()`'s `p.shutdown(killed)` is not deferred, `cmd/devpilot` wraps `p.Run()` in its own `defer recover()` that cancels the coordinator context, calls `p.Kill()` (`tea.go:1414-1421`, invoking `p.shutdown(true)` -> `p.stopRenderer(true)` + `p.restoreTerminalState()`) to exit alt screen, show the cursor, and restore console modes, and then writes a sanitized single-line error summary via `security.RedactString` to `Stderr` (no stack trace). Note: `restoreTerminalState()` must only be called through `shutdown()`, which is guarded by `shutdownOnce` (`tea.go:1503`). Any `tea.Cmd` goroutine (e.g., `listenProgress`) must likewise contain its own `defer recover()`, because `WithoutCatchPanics()` disables Bubble Tea's command-goroutine panic recovery (sourced: `tea.go:825, 1032, 1058, 1076`). Manual verification check: on forced panic, the shell prompt returns within about one second after the panic message, and typing echoes normally afterward.
   - **Rendered Output Redaction Invariant:** `TEA_TRACE` logs rendered output bytes and input events (sourced: `tea.go:723-725, 1150-1154, 1468-1470`; `cursed_renderer.go:305, 803, 1078`; `tty.go:90, 211`), so `View()` must render only redacted strings. Every `Label`, `Note`, and `Report` field entering `tui.Model` must already be redacted/stripped via `internal/security`.
   - **Alt-Screen & Final Report Output:** The live checklist view uses `tea.View.AltScreen = true`; when `p.Run()` returns normally with a completed `*model.Report` (and not canceled by `q`/`ctrl+c`), exiting Bubble Tea leaves the alt screen, so `cmd/devpilot` prints the final static report (`RenderStatic`) to `Stdout` after `p.Run()` returns so findings remain visible in terminal scrollback.
   - **No Premature Per-Probe Severity:** `ProgressStepFinished` for `probe:*` steps leaves `Severity` empty (or `Caution` only if the probe itself failed) because cross-tool YAML compatibility matrices run in `rules:evaluate` after all probes complete. Final severities are rendered from `Report`.
   - **M5a/M5b Decoupling:** M5a runs synchronously (`tui.RenderStatic(report)` / static `Model`) and does **not** require background goroutines. `internal/model/progress.go` introduces `model.Clock` for M5a and `ProgressEvent`/`ProgressKind` cleanly for M5b.
   - **M5a Status Note:** `ProgressEvent` and `ProgressKind` are defined in `internal/model/progress.go` (commit `0a4ee68`). The M5b live consumer lands with the coordinator and `listenProgress` steps.
3. **Injected Clock (`model.Clock`):**
   - Define `type Clock func() time.Time` with nil-safe `func (c Clock) Now() time.Time` in `internal/model/progress.go`.
   - Pass `Clock` via `cmd/devpilot` `Deps.Clock` (`Report.Timestamp`, `ProgressEvent.Timestamp`, and `tui.RenderOptions`) and `tui.RenderOptions.Clock` into `tui.RenderStatic` and `tui.NewModel` (`clock` and `startedAt` on `tui.Model`, elapsed duration via `m.clock.Now().Sub(m.startedAt)`, and deterministic `spinner.TickMsg` test driving without `time.Sleep`). `report.RenderPlain` and `report.RenderJSON` signatures remain unchanged.
   - Missing Clock injection in production code falls back to wall-clock time; contract and CLI tests must always inject an explicit Clock.

## Consequences
- **Positive:** Real-time visibility into which probe is stalling against the 3-second timeout; strict package isolation (`tui` -> `model`, `security` only); deterministic headless tests for both `Update(ProgressEvent)` and channel closure (`!ok` -> closed-stream handling); zero goroutine leaks on `q`/`ctrl+c` via `select { case ch <- ev: case <-ctx.Done(): return }`.
- **Negative / Trade-offs:** Requires careful `go test -race ./...` coverage of early-quit cancellation and producer `defer recover()` in M5b.

## Overruled Dissent
- **Devil's Advocate (`devils-advocate.md` §3.1) — Steelman of Option A (Polled Snapshot / Single `ReportReadyMsg`):** Overruled for M5b because single-message delivery cannot show which individual probe (`node`, `java`, `adb`, `gradle`) is running or timing out up to 3s, and mutex-polled snapshots introduce shared mutable state and can skip rapid transitions between ticks. Devil's Advocate's specific structural objections (producer-goroutine panic bypassing `tea.Program` recovery, premature `Severity` on probe steps, and dual test paths) were **accepted** and resolved directly in Section 2 above.

## Reversal Condition
Revisit and switch to a single `ReportReadyMsg` (or atomic snapshot) if M5b channel orchestration exhibits data races or goroutine leaks under `go test -race ./...` on early `q`/`ctrl+c` cancellation, or if future milestones emit unbounded per-rule event streams that stall bounded buffers.
