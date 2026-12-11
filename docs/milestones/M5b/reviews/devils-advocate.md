# Devil's Advocate Review: M5b Implementation

**Reviewer:** Devil's Advocate  
**Scope Reviewed:** Coordinator design (`cmd/devpilot/main.go`), copy-on-write checklist state (`internal/tui/live.go`), and TTY routing (`shouldRunLive`, `cmd/devpilot/main.go`) at commit `45878d5`  
**Against:** `docs/adr/0002-m5b-progress-and-clock.md`, `docs/adr/0003-cli-contract-and-probe-degradation.md`, `docs/milestones/M5.md`

---

## 1. Bounded Coordinator Channel (`startPreflightCoordinator`)

### Objections
1. **Sequential step blocking between `ctx.Done()` checks:** `runPreflightScan` (`cmd/devpilot/main.go:432-605`) runs `infer.Infer` and all 8 probes sequentially in one goroutine. While `send(ev)` selects on `<-ctx.Done()` (`main.go:290-296`) and probes using `execer` honor `ctx`, non-cancellable steps (`AndroidSDK`, `WindowsEnv`, `infer.Infer`, `rules.NewEngine`) do not abort mid-call if the user presses `q` while they run — delaying `<-done` in `runLivePreflightWithOptions` (`main.go:396-397`) until the active synchronous call finishes.
2. **Concurrent `stderr` warnings during alt-screen:** Error warnings inside `runPreflightScan` (`main.go:452, 586, 589`) write to `deps.Stderr` while `cursedRenderer` owns the terminal in alt-screen mode rather than buffering warnings until `p.Run()` completes.

### Steelman of the Losing Option (Polled Snapshot / Single `ReportReadyMsg`)
Running `runPreflightScan` to completion and posting a single `ReportReadyMsg` to `tea.Program` (or letting the UI poll an atomic/mutex-guarded phase string on timer ticks) eliminates `ProgressEvent` buffering, closed-channel edge cases, and `ListenProgress` re-arming boilerplate (`tea.Batch` + recursive `ListenProgress` commands). For fast (<500ms) local scans, an indeterminate spinner followed by a single `ReportReadyMsg` produces simpler orchestration with only one synchronization boundary (`p.Send`).

*(Kept bounded channel per ADR 0002 because a 3s timeout on `adb` or `gradle` requires per-tool live status visibility, and `-race -count=20` confirms clean cancellation exit via `ctx.Done()` + `<-done`.)*

---

## 2. Copy-on-Write Checklist State (`cloneChecklist` in `internal/tui/live.go`)

### Objections
1. **Per-event O(N) allocation and shallow-field assumption:** `cloneChecklist()` (`internal/tui/live.go:117-130`) copies the entire `steps` slice and `stepIdx` map on every `model.ProgressEvent` and `ProgressStreamClosedMsg`. Today N <= 11 so the allocation cost is negligible, but it performs a shallow struct copy: if a future milestone adds a slice, map, or pointer field to `LiveStep` (such as per-step sub-checks or evidence tags), `copy(cloned, m.steps)` would re-introduce subtle aliasing unless updated to deep-clone `LiveStep`.
2. **Dual constructor modes (`NewModel` vs. `NewLiveModel`):** `Model.Update` branches on `m.progressCh != nil` (`live.go:154-160, 170-172`), returning `tea.Quit` on `ProgressReportReady` only in live-channel mode while keeping headless `NewModel` non-quitting for unit tests. Future maintainers must preserve both paths cleanly.

### Steelman of the Losing Option (Pointer-Owned Checklist / Single-Owner Pointer Model)
Because Bubble Tea v2 dispatches `Init`, `Update`, and `View` sequentially on `Run()`'s single event-loop goroutine (`tea.go:995, 1011`), keeping a pointer-backed `*checklistState` or using pointer receivers (`*Model`) avoids O(N) slice/map cloning on every `Update` call while matching `tea.Model` in single-program execution. Copy-on-write is only strictly needed when callers or tests retain and inspect historical `Model` value snapshots alongside subsequent `Update` calls.

*(Kept copy-on-write per M5b fix `abdd6f9` and `TestLiveModel_UpdateDoesNotMutateEarlierCopy` / `TestLiveModel_StreamClosedDoesNotMutateEarlierCopy`, guaranteeing value-semantics safety at trivial runtime cost for ~10 steps.)*

---

## 3. TTY Routing Rule (`shouldRunLive` & `Deps.RunLive`)

### Objections
1. **Test-vs-production default divergence (`testDeps` vs. `defaultDeps`):** `defaultDeps()` (`cmd/devpilot/main.go:75-81`) sets `RunLive: runLivePreflight`, whereas `withDefaults()` leaves `RunLive == nil` so M5a `testDeps` cases that stub `IsTTY = true` without a headless `Stdin` reader fall back to `RenderTUI` (static TUI) (`main.go:229-247`). While this keeps M5a contract/profile tests isolated from real console handles, it means setting `IsTTY = true` alone in a CLI test exercises the static TUI path unless the test explicitly wires `deps.RunLive`.
2. **`defaultIsTTY()` requires both `Stdout` and `Stdin` as char devices:** `defaultIsTTY()` (`cmd/devpilot/main.go:83-93`) returns `false` when `os.Stdin` is redirected (`< input.txt`), even if `os.Stdout` is an interactive terminal (`shouldRunLive` treats `isTTY` as false), forcing plain fallback whenever stdin is piped.

### Steelman of the Losing Option (Single `Deps.RunTUI` Path Using `tea.WithoutRenderer()` / Non-TTY Mode)
Routing every TTY and headless test through a single `tea.NewProgram` factory with injected `io.Reader`/`io.Writer` eliminates the separate `RenderTUI` vs. `RunLive` fields on `Deps` and removes any gap between production `defaultDeps()` and test `testDeps()`. However, keeping `RenderTUI` decoupled allows M5a's static report rendering (`RenderStatic`) to remain zero-goroutine and deterministic in non-interactive tests without constructing a `tea.Program`.

*(Accepted for M5b; mitigated by `TestShouldRunLive_RoutingConditions` covering all 9 routing combinations and `TestRunCLI_LivePath_CompletionExitCodesAndPanic` exercising `runCLI` -> `shouldRunLive` -> `runLivePreflightWithOptions` -> `runProgramWithPanicRecovery` -> `tui.RenderStatic`.)*
