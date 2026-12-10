# Position Paper: Architect — Milestone 5 (Interactive TUI)

**Author:** Architect  
**Milestone:** M5  
**Date:** 2026-12-10  

---

## 1. Core Architectural Question: How the TUI Consumes `model.Report` & Live Progress

### Option A: Polled Snapshot (`func() model.Report` or single completion message)
- **Claim:** We should pass a single `ReportReadyMsg{Report: *model.Report}` when preflight finishes, while the TUI displays an indeterminate checklist/spinner.
- **Fails if:** Users cannot see which probe (`node`, `java`, `android_sdk`, `rules`) is currently running or hanging up to its 3-second timeout, making the checklist feel fake rather than "live-ticking".

### Option B: Event Stream (`chan model.ProgressEvent` / `tea.Cmd` pump) + Final `model.Report` Snapshot
- **Claim:** We should emit typed progress events (`StepStarted`, `StepFinished` with `StepID`, `Label`, `Severity`, `Err`) over a buffered channel from `cmd/devpilot`, followed by a final `ReportReadyMsg{Report: *model.Report}` because it decouples `internal/tui` from `internal/probe`/`internal/rules` while driving a genuine live checklist.
- **Fails if:** Goroutine orchestration introduces race conditions, leaked channels on early quit (`ctrl+c`), or complex error handling for a Go beginner.

### Decision Proposal & Smallest Interface
*(Architect to fill in exact Go types/interfaces to propose in `internal/model/`, plus trade-offs, fallback behavior, and v0.1 evaluation on `expo` probe, `Dockerfile`/`devcontainer.json`, and `cobra`.)*

---

## 2. Dependency Justification (Security Rule 10)
- Proposed Charm packages (`bubbletea`, `lipgloss`, `bubbles`) and TTY detection approach (`os.Stdout.Stat()` vs `golang.org/x/term`).

---

## 3. v0.1 Scope Evaluation
- **`expo` probe:** Keep inferred-only for v0.1 or schedule CLI probe for M6?
- **`Dockerfile` / `devcontainer.json` inference:** Defer to M6 (`Probe/Infer Engineer`)?
- **`cobra` vs stdlib `flag`:** Keep stdlib `flag` in M5 or adopt `cobra`?

---

## 4. Open Questions & Risks
- *(List any open questions for Security Auditor, TUI Engineer, or Lead.)*
