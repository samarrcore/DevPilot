# Position Paper: Architect — Milestone 5 (Interactive TUI & Terminal Mode Selection)

**Author:** Architect  
**Milestone:** M5 (M5a + M5b)  
**Date:** 2026-12-10  
**Status:** Design-Round Position & ADR Drafts (no code or `go.mod` changes)

---

## 1. M5b Progress Model Decision: Progress Channel vs. Polled Snapshot

### Options Evaluated
- **Option A — Polled Snapshot (`func() ProgressSnapshot` or single `ReportReadyMsg`):**
  - Either `internal/tui` runs an indeterminate spinner until a single `ReportReadyMsg{Report}` arrives, or it polls a mutex-guarded snapshot on a timer tick.
  - **Weaknesses:** Single-message delivery hides which probe (`node`, `java`, `adb`, `gradle`, `android_sdk`, `rules`) is active or stalling against the 3-second `probe.OSExecer` timeout, undermining M5b's live-ticking checklist goal. Timer-polled snapshots introduce shared mutable state (`sync.RWMutex`), can skip rapid step transitions between ticks, and couple progress visibility to timer cadence.
- **Option B — Unidirectional Bounded Progress Channel (`<-chan model.ProgressEvent`) + Terminal `ReportReady` Event:**
  - `cmd/devpilot` runs `infer` → `probe` → `rules` in a single coordinator goroutine under a cancellable `context.Context`, emitting typed `model.ProgressEvent` values onto a buffered channel and concluding with a final `ProgressReportReady` event carrying the immutable `*model.Report` snapshot.
  - `internal/tui` consumes events via a standard Bubble Tea `tea.Cmd` pump (`listenProgress(ch <-chan model.ProgressEvent)`), updating checklist rows live and transitioning to the M5a static report view once `ProgressReportReady` arrives.

### Decision
**Choose Option B: Bounded unidirectional `<-chan model.ProgressEvent` with terminal `ProgressReportReady` carrying `*model.Report`.**

### Architectural Reasoning & Layer Isolation
- **Strict Import Boundary:** `internal/tui` imports **only** `internal/model`, `internal/security`, Charm v2 packages, and Go stdlib (`context`, `io`, `time`, `fmt`, `strings`, etc.). It has **zero imports** of `internal/probe`, `internal/infer`, or `internal/rules` (verifiable via `go list -f '{{.Imports}}' ./internal/tui` and a static boundary test).
- **Decoupled Step Metadata:** `cmd/devpilot` defines the ordered step IDs and human-readable labels (e.g., `infer`, `probe:node`, `probe:npm`, `probe:git`, `probe:java`, `probe:adb`, `probe:gradle`, `probe:android_sdk`, `probe:win_env`, `rules:evaluate`) and emits `ProgressEvent` values. `internal/tui` treats `StepID` and `Label` as opaque display data.
- **Headless Testability:** Unit tests in `internal/tui` can either feed `model.ProgressEvent` values directly into `Model.Update(...)` without goroutines or supply a pre-populated buffered channel, avoiding TTY dependencies and timing races.

### Backpressure, Cancellation, and Early-Quit Safety
1. **Bounded Buffer:** `cmd/devpilot` allocates `make(chan model.ProgressEvent, 32)`. Because M5 has ~10 preflight steps (~21 total events including `ProgressReportReady`), normal runs never block the producer.
2. **Context-Guarded Sends (No Goroutine Leaks):** Every send in `cmd/devpilot` uses:
   ```go
   select {
   case ch <- ev:
   case <-ctx.Done():
       return
   }
   ```
   When the user presses `q` or `ctrl+c` (or a panic unwinds), `internal/tui` / `cmd/devpilot` invokes `cancel()`, unblocking any send immediately so the producer exits and `defer close(ch)` completes cleanly.
3. **Closed-Channel Handling:** The `tea.Cmd` reader (`ev, ok := <-ch`) handles `!ok` cleanly by returning a benign `progressStreamClosedMsg{}` (no panic, no busy-loop re-subscription).
4. **Defensive Redaction:** Any `ProgressEvent.Note` is sanitized with `security.RedactString` before emission in `cmd/devpilot` and again defensively inside `internal/tui` prior to rendering (Security Rule 8).

### Reversal Condition
Revisit and switch to a single `ReportReadyMsg` (indeterminate checklist) or a pull-based snapshot reader if:
1. Channel orchestration introduces race conditions or goroutine leaks under `go test -race ./...` on early quit (`q` / `ctrl+c`), **or**
2. Future milestones (e.g., M6+ per-rule/per-file streaming) emit unbounded event volumes where bounded-channel backpressure stalls execution.

---

## 2. Exact `internal/model/` Interface Changes (Design Proposal Only)

The additions below live in a new file `internal/model/progress.go` (or alongside `internal/model/finding.go`) and preserve **100% backward compatibility** with all existing `internal/model` types (`Severity`, `Category`, `RiskLevel`, `Evidence`, `ActionType`, `Fix`, `Finding`, `ReportSummary`, `Report`, and `(*Report).ComputeSummary()`). No existing struct fields, types, or JSON tags change.

```go
package model

import "time"

// Clock returns the current wall-clock or deterministic test time.
// Callers may pass time.Now directly since func() time.Time is assignable to Clock.
type Clock func() time.Time

// Now returns c() when c is non-nil, falling back to time.Now().
func (c Clock) Now() time.Time {
	if c != nil {
		return c()
	}
	return time.Now()
}

// ProgressKind identifies the lifecycle stage of a preflight progress event.
type ProgressKind string

const (
	ProgressStepStarted  ProgressKind = "step_started"
	ProgressStepFinished ProgressKind = "step_finished"
	ProgressReportReady  ProgressKind = "report_ready"
)

// ProgressEvent communicates live preflight progress and final report delivery
// from cmd/devpilot to renderers without coupling internal/tui to probes or rules.
type ProgressEvent struct {
	Kind      ProgressKind `json:"kind"`
	StepID    string       `json:"step_id,omitempty"`
	Label     string       `json:"label,omitempty"`
	Severity  Severity     `json:"severity,omitempty"` // Optional outcome hint on ProgressStepFinished
	Note      string       `json:"note,omitempty"`     // Pre-redacted one-line summary; never raw errors/paths
	Timestamp time.Time    `json:"timestamp"`
	Report    *Report      `json:"report,omitempty"` // Non-nil only when Kind == ProgressReportReady
}
```

### Backward Compatibility Confirmation
- `Finding`, `Evidence`, `Fix` (`ActionType` + `Params`), `RiskLevel`, `Severity`, `ReportSummary`, and `Report` remain unchanged in field names, types, and JSON serialization.
- `ProgressEvent` carries no `error` interface (preventing accidental unredacted error leakage into JSON or TUI output); probe degradation details flow only as redacted `Note` strings and final `Finding` entries inside `Report`.

---

## 3. Injected Clock Propagation

`model.Clock` (`func() time.Time`) propagates across the three layers without altering `report.RenderPlain` or `report.RenderJSON` signatures:

1. **`cmd/devpilot/main.go` (Composition Root):**
   - `runPreflight` delegates to a testable helper accepting `deps` (including `Clock model.Clock`, `Stdout io.Writer`, `Stderr io.Writer`, `Stdin` / TTY detector, and `Getenv func(string) string`).
   - Production defaults `deps.Clock = time.Now`; unit tests inject a deterministic fake clock (`func() time.Time`).
   - When constructing `model.Report`:
     ```go
     rep := &model.Report{
         Timestamp: deps.Clock.Now(),
         TargetDir: security.RedactPath(targetDir),
         Findings:  findings,
     }
     ```
   - When emitting M5b `model.ProgressEvent` messages: `Timestamp: deps.Clock.Now()`.

2. **`internal/report/` (`plain.go`, `json.go`):**
   - `RenderPlain(w io.Writer, r *model.Report) error` and `RenderJSON(w io.Writer, r *model.Report) error` keep their existing signatures.
   - Both format `r.Timestamp`, which is already deterministic via `deps.Clock.Now()`.

3. **`internal/tui/` (M5a Static + M5b Live Loop):**
   - `tui.Options` / `NewModel(opts Options)` accepts `Clock model.Clock` (falling back to `opts.Clock.Now()` if nil).
   - **Elapsed timing:** `Model` records `startedAt := opts.Clock.Now()` at initialization and computes `elapsed := m.clock.Now().Sub(m.startedAt)` on updates/renders—zero direct calls to `time.Now()` inside `internal/tui/`.
   - **Deterministic spinner ticks:** In production, `Model.Init()` schedules `spinner.Tick` via Bubble Tea. In headless unit tests, tests advance the injected fake clock and pass `spinner.TickMsg` (or `Model.Update(...)` messages) directly, verifying spinner frame progression, elapsed time rendering, `ProgressEvent` updates, and transition to the `model.Report` view with **zero `time.Sleep`**.

---

## 4. ADR Draft Content: Charm v2 Stack & Terminal Compatibility

### Title
ADR-001: Adopt Charm v2 (`bubbletea/v2`, `lipgloss/v2`, `bubbles/v2`) for `internal/tui`

### Context
Milestone 5 introduces the **Pilot** preflight TUI in `internal/tui/`. M5a requires styled static boxed findings, `NO_COLOR`/`TERM=dumb` compliance, and clean terminal restoration; M5b requires an interactive live-ticking checklist with a spinner and window-resize handling. We must also honor Security Rule 10 (minimal, pinned dependencies) and support both Windows Terminal and legacy `conhost.exe`.

### Decision
Pin the following Charm v2 modules in `go.mod` (added only by **TUI Engineer** during implementation):
- `charm.land/bubbletea/v2 v2.3.0`
- `charm.land/lipgloss/v2 v2.1.1`
- `charm.land/bubbles/v2 v2.2.2`

Use Go stdlib `os.Stdout.Stat()` (`info.Mode() & os.ModeCharDevice != 0`) for TTY detection in `cmd/devpilot` instead of adding a standalone `golang.org/x/term` direct dependency (if terminal width is needed outside Bubble Tea, fall back to a safe 80-column default or read `tea.WindowSizeMsg` inside Bubble Tea).

### Consequences
- **Bubble Tea v2 API differences from v1:**
  - `Model.View() tea.View`: returns `tea.View` (constructed via `tea.NewView(...)`) rather than `string`, enabling declarative cursor/alt-screen configuration.
  - `tea.KeyPressMsg` / `tea.KeyMsg`: key events arrive as `tea.KeyPressMsg` (matching `"q"`, `"ctrl+c"`, etc. via `msg.String()`).
  - `tea.WindowSizeMsg`: drives responsive layout wrapping/truncation so boxes never overflow narrow viewports.
- **Color & Escape Control:**
  - `lipgloss/v2` + injected `io.Writer` / forced color profile allows tests to assert zero foreground/background SGR color codes (`30–38`, `40–48`, `90–97`, `100–107`) under `NO_COLOR` or `TERM=dumb`, while `--plain` and non-TTY/CI bypass Bubble Tea and `lipgloss` ANSI entirely (zero `\x1b` sequences).
  - `cmd/devpilot` wraps `tea.Program` execution with panic recovery (`defer recover()`) or relies on Bubble Tea's terminal restoration so raw mode and cursor visibility are restored before re-panicking or printing the panic summary.
- **Legacy `conhost.exe` Notes *(from source reading, unverified on hardware)*:**
  - Legacy `conhost.exe` on Windows can exhibit width miscalculations with multi-byte/emoji glyphs (e.g., `✈`) and limited truecolor/rounded-border font coverage depending on the active raster/Consolas font and console code page.
  - Therefore, `internal/tui` should use conservative single-width borders (`lipgloss.NormalBorder()` or ASCII fallback) and clear ASCII/single-width status badges (`[GROUNDED]`, `[CAUTION]`, `[CLEAR]`) when running on legacy consoles or constrained widths, keeping decorative icons optional/ASCII-safe.
  - *(All `conhost.exe` behavioral expectations above are **from source reading, unverified on hardware** until Milestone 5 manual verification is completed by the user.)*

### Reversal Condition
**Revisit if these fail to build or misbehave on Windows `conhost.exe` during manual verification.**

---

## 5. ADR Draft Content: Exit Codes, `--json` + `--plain` Conflict, and Probe Failure Degradation

### Title
ADR-002: CLI Mode Routing, Flag Conflicts, Exit Codes, and Probe Failure Degradation

### Context
CI pipelines, shell scripts, and interactive developers invoke `devpilot preflight`. Behavior must be deterministic across TTYs, piped stdout, CI environments (`CI`, `GITHUB_ACTIONS`, `TF_BUILD`), `NO_COLOR`, `TERM=dumb`, flag errors, and individual probe failures or timeouts.

### Decision
1. **Exit Codes:**
   - `0`: All findings are `Clear` or `Caution` (including degraded probe failures).
   - `1`: One or more findings are `Grounded`.
   - `2`: CLI usage / flag errors — unknown subcommands, invalid/unknown flags, missing or non-directory `--dir`, output serialization failure, or passing `--json` and `--plain` together.
2. **Mode Routing & Auto-Fallback Priority:**
   - Explicit `--json` selects JSON output (`report.RenderJSON` to `stdout`).
   - Explicit `--plain`, non-TTY `stdout` (`os.ModeCharDevice == 0`), CI env vars (`CI`, `GITHUB_ACTIONS`, `TF_BUILD` non-empty), or `TERM=dumb` selects plain output (`report.RenderPlain` to `stdout`) without starting Bubble Tea.
   - Interactive TTY (none of the above) launches `internal/tui`. Under non-empty `NO_COLOR`, TUI/styled output suppresses all foreground/background color SGR sequences while retaining readable structure.
3. **`--json` + `--plain` Conflict Rule:**
   - Validate `--dir` first (exiting `2` with stderr error if invalid).
   - When both `--json` and `--plain` are passed: **`--json` wins**, print a one-line notice to `stderr` (e.g., `Notice: --json and --plain cannot be used together; emitting JSON and exiting with status 2.`), execute preflight and write the JSON report to `stdout`, and **exit `2`**.
   - *Rationale:* Preserves machine-parseable `stdout` (`--json` wins), alerts the caller on `stderr`, and prevents CI scripts from treating a contradictory invocation as a clean `0` pass.
4. **Probe Failure Degradation:**
   - Any probe error, binary-not-found, security allowlist rejection, timeout (`3s` per `OSExecer`), or unexpected probe failure degrades cleanly to a `model.SeverityCaution` finding containing `Evidence`, a typed `model.Fix` (where applicable or actionable guidance), `Risk`, and `Verify`, with **zero panics**.
   - Because `Caution` is advisory, a probe failure alone exits `0` (unless another rule evaluates to `Grounded`).

### Consequences
- CI pipelines relying on `devpilot --json` remain strictly protected from accidental TUI/ANSI output and get an explicit exit code `2` on conflicting flags.
- Missing optional tools or transient timeouts never crash DevPilot or falsely block unrelated checks with exit `1`.

### Reversal Conditions
- **Probe Failure Escalation:** Revisit and escalate specific probe failures from `Caution` (exit `0`) to `Grounded` (exit `1`) if future rules or a `--strict` flag designate a probe as mandatory for the inferred project type (e.g., `node` probe timing out or failing unexpectedly in a detected Node/React Native project).
- **`--json` + `--plain` Execution Order:** Revisit and fail fast before running probes (skipping `stdout` JSON emission) if automated callers prefer zero probe execution on conflicting flags rather than "`--json` wins".

---

## 6. v0.1 Scope Evaluation (ADR Drafts Only — No Code, No `go.mod` Changes)

### ADR-003: Defer `expo` CLI Probe for v0.1 (Keep Inferred-Only)
- **Context:** `internal/infer/react_native.go` already detects `IsExpo` and `ExpoSdkVersion` statically from `package.json` (`dependencies.expo`) and `app.json` (`expo.sdkVersion`), and `internal/rules/packs/react_native.yaml` maps `expo_sdk` (`48`–`52`) to `react_native`, `node`, `jdk`, and `gradle`. `probe.AllowedCommands` currently permits only `node`, `npm`, `java`, `adb`, `git`, and `gradle`.
- **Decision:** **Keep `expo` inferred-only for v0.1; do NOT add an `expo` or `npx expo` CLI probe in M5 or v0.1.**
- **Justification:**
  1. Modern Expo projects use local `npx expo` rather than a deprecated global `expo-cli`. Running `npx` risks resolving project-local `node_modules/.bin` executables or downloading packages over the network, directly conflicting with Security Rules 1 (read-only/local-first), 4 (untrusted repo inputs), and 5 (never resolve probe executables from the project directory).
  2. Static manifest inference + the `react_native.yaml` compatibility matrix already surface Expo SDK toolchain requirements deterministically with zero execution risk.
- **Reversal Condition:** Revisit in M6/v0.2 if corpus testing shows static `package.json`/`app.json` inference misses critical local Expo environment failures, and only if a system-trusted, offline-safe binary invocation (never `npx` auto-install or repo-local resolution) can be allowlisted.

### ADR-004: Defer `Dockerfile` / `devcontainer.json` Inference Beyond v0.1
- **Context:** `internal/infer/` currently parses `package.json`, `.nvmrc`, `.node-version`, `app.json`, `build.gradle`, `gradle-wrapper.properties`, `.tool-versions`, and `.github/workflows/*.yml`. It does not parse `Dockerfile` or `.devcontainer/devcontainer.json`.
- **Decision:** **Defer `Dockerfile` and `devcontainer.json` inference out of M5 and v0.1 (target v0.2+).**
- **Justification:**
  1. `Dockerfile` and `devcontainer.json` declare *containerized* toolchains, whereas v0.1 probes inspect the *host* workstation (`probe.OSExecer`, `ReadWindowsEnvironment`). Comparing a container image (`FROM node:20`) against host `node -v` would generate misleading false-positive `Grounded` findings for container-first developers.
  2. Supporting them safely requires container-context awareness (e.g., distinguishing host vs. container targets, probing `docker` CLI, and bounded JSONC/Dockerfile parsing without variable evaluation under Security Rule 4).
- **Reversal Condition:** Revisit in M6/v0.2 if `testdata/corpus/` or user reports show frequent false positives on container-based repositories and a container-aware rule/probe context is introduced.

### ADR-005: Retain Stdlib `flag` Over `cobra` for M5 and v0.1
- **Context:** `cmd/devpilot/main.go` currently uses `flag.NewFlagSet("preflight", flag.ExitOnError)` with 3 top-level actions (`preflight`/`doctor`, `version`, `help`) and 3 flags (`--dir`, `--json`, `--plain`). `go.mod` contains only `gopkg.in/yaml.v3` (plus indirect `golang.org/x/sys`).
- **Decision:** **Keep stdlib `flag` for M5 and v0.1; do NOT migrate to `github.com/spf13/cobra`.**
- **Justification:**
  1. **Minimal Dependencies (Security Rule 10 & `devpilot-guide` Section 5):** `cobra` pulls in `pflag` and additional transitive dependencies for a CLI with one active diagnostic command and three boolean/string flags.
  2. **Exact Exit-Code & Conflict Control:** Switching `flag.NewFlagSet` from `flag.ExitOnError` to `flag.ContinueOnError` (with custom usage/error handling) gives exact control over exit code `2` and the `--json` + `--plain` conflict contract without fighting Cobra's error/help output conventions.
  3. **M5 Scope Discipline:** `M5.md` explicitly prohibits adding `cobra` in M5.
- **Reversal Condition:** Revisit migrating to `cobra` in v0.2+ when DevPilot introduces 5+ subcommands (`fix`, `diagnose`, `capture`, `verify`, `crew`), nested subcommand trees, persistent global flags, or shell-completion generation.

---

## 7. Open Questions & Risks for Design Review
1. **For Security Auditor:** Confirm whether `internal/tui` calling a defensive `security.RedactReport(r *model.Report) *model.Report` copy helper (or sanitizing fields at render boundaries) should live in `internal/security/` so `tui`, `RenderPlain`, and `RenderJSON` all share one canonical sanitizer (Security Rule 8).
2. **For TUI Engineer:** Confirm `flag.ContinueOnError` behavior in `cmd/devpilot/main.go` so `--help`/`-h` inside `preflight` exits `0` while unknown flags exit `2` cleanly.
3. **For Devil's Advocate:** Stress-test whether `--json` + `--plain` emitting JSON to `stdout` while exiting `2` could confuse any CI wrapper that ignores `stdout` on non-zero exit (addressed in ADR-002 reversal condition).
