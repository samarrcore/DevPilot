# DevPilot — Session Memory & Progress Log

This file tracks daily achievements and upcoming work so every new session begins with an accurate briefing.

- **Session end triggers:** `"good night"`, `"that's it for today"` / `"thats it for today"` (updates this file before closing).
- **Session start behavior:** Read this file at the start of a new conversation and brief the user on what has been achieved and what is left to do.

---

## Current Snapshot
- **Active Milestone:** M5b (Planning complete; awaiting approval to build)
- **Verified Baseline Tag:** `m5a-verified` (commit `d953903`)
- **Pending Local Review (uncommitted):** `docs/adr/0002-m5b-progress-and-clock.md` (proposed `tea.WithoutCatchPanics()` + `p.Kill()` recovery, model redaction invariant, alt-screen post-run stdout print)

---

## Daily Log

### 2026-12-10
#### Achieved
- **Milestones 1–4:** Built core Go CLI (`cmd/devpilot`), read-only probes (`node`, `npm`, `git`, `java`, `gradle`, `adb`, `android_sdk`, `windows_env`), static repo inference, YAML rule packs & compatibility matrices, plain/JSON reporters, and path/secret redaction.
- **Milestone 5a (Static TUI, Mode Routing & Security Hardening):**
  - Pinned Charm v2 (`bubbletea/v2 v2.3.0`, `lipgloss/v2 v2.1.1`, `bubbles/v2 v2.2.2`).
  - Implemented static Lip Gloss findings view (`internal/tui/render.go`), deterministic `model.Clock` injection (`internal/model/progress.go`), shared finding sort order (`internal/report/sort.go`), and `SanitizeReport` + control-sequence stripping (`internal/security/redact.go`).
  - Wired CLI mode selection (`--json`, `--plain`, CI/non-TTY/`TERM=dumb` fallback, `NO_COLOR`), exit codes (`0`/`1`/`2`), `--json`+`--plain` conflict rule, and panic-safe probe degradation (`runSafely[T any]`).
  - Added beginner Go notes (`docs/go-notes/01`–`03`) and security/contract tests (`TestContract_FindingOrderIdenticalAcrossOutputs`, `TestNoUserProfilePathInAnyOutput`).
  - Passed `go vet ./...`, `go test -count=1 ./...` (all 7 tested packages), and manual Windows Terminal, `conhost.exe`, and `NO_COLOR=1` verification.
  - Tagged `m5a-candidate` (`975fa9e`) and `m5a-verified` (`d953903`).
- **Milestone 5b (API Verification & Plan):**
  - Verified Bubble Tea v2.3.0 and `bubbles/v2` v2.2.2 APIs directly from module cache source (`tea.View.AltScreen`, `KeyPressMsg`, `WindowSizeMsg`, `WithInput`/`WithOutput`, `WithoutCatchPanics()` + `p.Kill()` unwind trace, `spinner.TickMsg`).
  - Drafted `docs/milestones/M5b-plan.md` (`7321c18`) and prepared uncommitted ADR 0002 revision (`docs/adr/0002-m5b-progress-and-clock.md`) for approval.

#### Planned / Left to Do
1. **Approve & commit ADR 0002 revision + `docs/milestones/M5b-plan.md`** before writing M5b code.
2. **Milestone 5b (Live Bubble Tea Checklist):**
   - Add `ProgressKind` and `ProgressEvent` to `internal/model/progress.go` (Architect).
   - Implement live `tea.Model` + `bubbles/spinner` + bounded `<-chan model.ProgressEvent` pump in `internal/tui/` and coordinator goroutine + `tea.WithoutCatchPanics()` / `p.Kill()` recovery in `cmd/devpilot/main.go`.
   - Run headless tests (`Update`, `WindowSizeMsg`, `q`/`ctrl+c`, injected-clock spinner determinism, panic-recovery terminal restoration, `-race` channel cancellation) and manual Windows Terminal / `conhost.exe` Criterion 7 checks.
3. **Milestone 6:** Expand `testdata/corpus/` to ~30 rules with expected diagnoses, precision/recall harness, and `Found=false` timeout -> `Caution` carryover.
4. **Milestone 7:** Packaging, cross-compiled release build, Windows install script.
5. **v0.2 / v1.0 (Later):** `diagnose`, `fix --dry-run` (diff/approval/rollback), `capture`, `verify`, `crew`.
