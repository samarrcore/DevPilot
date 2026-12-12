# ADR-0005: Split `Found=false` Probe State via Additive Failure Fields

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
Today, all six CLI probes in `internal/probe/` (`node.go:29,38`, `adb.go:19,27`, `git.go:19,27`, `gradle.go:19,27`, `java.go:20,28`, `npm.go:19,27`) set `Found = false` for **both** a missing binary (`execer.LookPath` miss) and a failed execution (`execer.Run` error, timeout, security block, or unparseable output). Downstream in `internal/rules/`, 22 non-test `.Found` / `!Found` checks (`engine.go`: 17 at lines `162, 222, 294, 336, 339, 365, 367, 372, 382, 389, 412, 414, 420, 422, 427, 437, 469`; `node_evaluator.go`: 1 at line `14`; `tool_evaluators.go`: 4 at lines `13, 51, 92, 298`) cannot tell the two apart, causing timeouts to be misclassified as missing-tool `Grounded` blockers.

## Options
- **Option A — Additive `FailureType` and `ProbeError` fields alongside `Found bool`:** Keep `Found bool` on `probe.NodeResult` and `probe.ToolResult`, and add `FailureType string` (e.g., `""`, `"timeout"`, `"exec_error"`, `"security_blocked"`, `"malformed_output"`) and `ProbeError string` (redacted, bounded). Evaluators check `FailureType != ""` first and emit `Caution` before falling back to `!Found`.
- **Option B — Replace `Found bool` with a tri-state enum (`Missing`, `Found`, `Failed`):** Remove `Found` and update every probe struct, evaluator, matrix check, and test fixture in `internal/probe/`, `internal/rules/`, and `cmd/devpilot/`.

## Decision
**Choose Option A: Add `FailureType` and `ProbeError` fields alongside `Found bool`.**

- `execer.LookPath` failure sets `Found = false` with `FailureType = ""` (genuine missing binary).
- `execer.Run` failure (timeout, execution error, security block) or unparseable version output when the binary exists sets `Found = false`, a classified `FailureType`, and a redacted, bounded `ProbeError`.
- Evaluators in `internal/rules/` (`node_evaluator.go`, `tool_evaluators.go`, `engine.go`) still require a check at every site that maps a missing result to `Grounded`. A single shared helper (for example `failureSeverity(res)`) keeps the `FailureType -> Caution` mapping in one place, while the 22 `.Found` call sites still change to route through it before falling back to `!Found`.

## Consequences
- **Positive:** Preserves `Found bool` on probe structs and existing test fixture shapes (no struct-breaking rewrite of all callers); keeps the `FailureType -> Caution` mapping centralized in one helper.
- **Negative / Trade-offs:** Does not avoid editing the 22 `.Found` sites in `internal/rules/` (`engine.go` 17, `node_evaluator.go` 1, `tool_evaluators.go` 4), and introduces an invariant that callers must check `FailureType` (via the shared helper) before `!Found` (and avoid setting both `Found: true` and `FailureType != ""`), enforced by unit tests in `internal/probe/` and `internal/rules/`.

## Dissent Overruled
- **Steelman of Option B (Tri-State Enum):** Replacing `Found bool` with a 3-value `ProbeStatus` enum (`StatusFound`, `StatusMissing`, `StatusFailed`) makes invalid combinations like `Found: true` + `FailureType: "timeout"` unrepresentable at compile time and forces every `engine.go` and `tool_evaluators.go` branch to handle all three states explicitly. Overruled for M6 because removing `Found bool` breaks every probe struct literal and test fixture across `internal/probe/`, `internal/rules/`, and `cmd/devpilot/` at once, whereas Option A keeps probe struct compatibility while updating the 22 evaluator `.Found` sites through a single shared helper.

## Reversal Condition
Revisit and migrate to a tri-state `ProbeStatus` enum in v0.2+ if adding more probe lifecycle states causes `Found` + `FailureType` combinations to drift or produce misclassified findings.
