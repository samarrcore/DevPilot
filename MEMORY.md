# DevPilot — Session Memory & Progress Log

This file tracks daily achievements and upcoming work so every new session begins with an accurate briefing.

- **Session end triggers:** `"good night"`, `"that's it for today"` / `"thats it for today"` (updates this file before closing).
- **Session start behavior:** Read this file at the start of a new conversation and brief the user on what has been achieved and what is left to do.

---

## Current Snapshot
- **Active Milestone:** M5b complete — `m5b-verified` (tag object `ed3cd06`, peeled `d4d7c63`) created and pushed to origin. Code identical to the manually tested build; `09bee9f..d4d7c63` changed only MEMORY.md.
- **M5a Tags on Origin:** `m5a-candidate` (975fa9e) was pushed to origin in error. It is superseded by `m5a-verified` (16d3327, peeled d953903). Both remain on origin. Do not delete or move either.
- **M5b Baseline:** `09bee9f` (pushed to `origin/main` with this `MEMORY.md` update)
- **Process Rules:**
  - Verify every "applied" edit with `git show <hash>` before accepting it.
  - Agent reports must cite file and line from the committed file, with the commit hash.
  - Tags are created at milestone close, after the user's manual results, and pushed only then. Check `git ls-remote --tags origin` before any tag action.
- **Environment & Concurrency Notes:**
  - Race toolchain: MSYS2 UCRT64 gcc at C:\msys64\ucrt64\bin\gcc.exe; CGO_ENABLED=1 required for go test -race.
  - Race rule: every concurrency step ships with a race-clean test run at -count=20 before acceptance.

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

---

### 2026-12-11
#### Achieved
- Verified `Program.Kill()` unwind safety in `bubbletea/v2@v2.3.0` (`tea.go`), cleaned root scratch files, and ignored `.gradle/` (`a504d8a`).
- Finalized ADR 0002 panic recovery (`tea.WithoutCatchPanics()` + `cmd/devpilot` `defer recover()` -> `p.Kill()`) and explicit `Clock` test injection rule (`9582185`, `9915c60`).
- Aligned `docs/milestones/M5b-plan.md` with ADR 0002 (`5602dbc`).
- Implemented `ProgressKind`, `ProgressEvent`, and `NewProgressEvent` in `internal/model/progress.go` with unit tests (`0a4ee68`).
- Implemented headless `tui.Model` (`Init`, `Update`, `View`) in `internal/tui/live.go` with unit tests (`TestLive*` + `TestLiveTUI_ImportBoundary`, `49b3d35`), strengthened view redaction & `StepID` redaction (`2441de0`), copy-on-write fix (`abdd6f9`), and stream-close snapshot isolation test (`0ae603e`).
- Reconciled ADR 0002 & ADR 0003 with current code (`62dc0d6`, `89bc362`, `fa1dc2e`, `89b9600`).
- Added live model security tests (`internal/tui/live_security_test.go`, `1438996`).
- Implemented bounded `<-chan model.ProgressEvent` coordinator, `ListenProgress` `tea.Cmd`, headless `tea.NewProgram` & `tea.WithoutCatchPanics()` + `p.Kill()` panic recovery, `shouldRunLive` routing, and post-`Run()` `RenderStatic` output (`99dcd6f`, `cd83e1c`, `45878d5`), all passing `CGO_ENABLED=1 go test -race -count=20`.
- Completed Security Auditor & Devil's Advocate M5b reviews with zero open security findings (`69bd07f`).
- Fixed `conhost.exe` post-`Run()` `ENABLE_VIRTUAL_TERMINAL_PROCESSING` console mode in `cmd/devpilot/vt_windows.go` (`d7e6b84`) and recorded Phase 6 criteria table + user manual verification results in `docs/milestones/M5.md` (`09bee9f`).
- Race toolchain: MSYS2 UCRT64 gcc at C:\msys64\ucrt64\bin\gcc.exe; CGO_ENABLED=1 required for go test -race.
- Race rule: every concurrency step ships with a race-clean test run at -count=20 before acceptance.

#### Planned / Left to Do
1. **Optional M5b Tag:** Decide whether to tag `m5b-verified` at milestone close (check `git ls-remote --tags origin` first).
2. **Milestone 6 (Next):** Plan and execute M6 — expand `testdata/corpus/` to ~30 rules with expected diagnoses, precision/recall harness, and `Found=false` timeout -> `Caution` carryover.
3. **Milestone 7 & v0.2/v1.0:** Packaging/release script (`M7`), then `diagnose`, `fix --dry-run`, `capture`, `verify`, `crew`.
