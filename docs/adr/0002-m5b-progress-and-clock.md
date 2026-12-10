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
   - **No Premature Per-Probe Severity:** `ProgressStepFinished` for `probe:*` steps leaves `Severity` empty (or `Caution` only if the probe itself failed) because cross-tool YAML compatibility matrices run in `rules:evaluate` after all probes complete. Final severities are rendered from `Report`.
   - **M5a/M5b Decoupling:** M5a runs synchronously (`tui.RenderStatic(report)` / static `Model`) and does **not** require background goroutines. `internal/model/progress.go` introduces `model.Clock` for M5a and `ProgressEvent`/`ProgressKind` cleanly for M5b.
   - **M5a Status Note:** `ProgressEvent` is not yet defined in `internal/model/progress.go` (which currently exports only `Clock` and `Now`) and lands with M5b.
3. **Injected Clock (`model.Clock`):**
   - Define `type Clock func() time.Time` with nil-safe `func (c Clock) Now() time.Time` in `internal/model/progress.go`.
   - Pass `Clock` via `cmd/devpilot` dependencies (`Report.Timestamp`, `ProgressEvent.Timestamp`) and `tui.Options` (`startedAt`, elapsed duration, and deterministic `spinner.TickMsg` test driving without `time.Sleep`). `report.RenderPlain` and `report.RenderJSON` signatures remain unchanged.

## Consequences
- **Positive:** Real-time visibility into which probe is stalling against the 3-second timeout; strict package isolation (`tui` -> `model`, `security` only); deterministic headless tests for both `Update(ProgressEvent)` and channel closure (`!ok` -> closed-stream handling); zero goroutine leaks on `q`/`ctrl+c` via `select { case ch <- ev: case <-ctx.Done(): return }`.
- **Negative / Trade-offs:** Requires careful `go test -race ./...` coverage of early-quit cancellation and producer `defer recover()` in M5b.

## Overruled Dissent
- **Devil's Advocate (`devils-advocate.md` §3.1) — Steelman of Option A (Polled Snapshot / Single `ReportReadyMsg`):** Overruled for M5b because single-message delivery cannot show which individual probe (`node`, `java`, `adb`, `gradle`) is running or timing out up to 3s, and mutex-polled snapshots introduce shared mutable state and can skip rapid transitions between ticks. Devil's Advocate's specific structural objections (producer-goroutine panic bypassing `tea.Program` recovery, premature `Severity` on probe steps, and dual test paths) were **accepted** and resolved directly in Section 2 above.

## Reversal Condition
Revisit and switch to a single `ReportReadyMsg` (or atomic snapshot) if M5b channel orchestration exhibits data races or goroutine leaks under `go test -race ./...` on early `q`/`ctrl+c` cancellation, or if future milestones emit unbounded per-rule event streams that stall bounded buffers.
