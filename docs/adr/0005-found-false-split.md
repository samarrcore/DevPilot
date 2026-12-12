# ADR-0005: Split `Found=false` Probe State via Additive Failure Fields

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
Today, all six CLI probes in `internal/probe/` (`node.go:29,38`, `adb.go:19,27`, `git.go:19,27`, `gradle.go:19,27`, `java.go:20,28`, `npm.go:19,27`) set `Found = false` for **both** a missing binary (`execer.LookPath` miss) and a failed execution (`execer.Run` error, timeout, security block, or unparseable output). Downstream in `internal/rules/`, over 25 `!Found` / `Found` checks (`node_evaluator.go:14`, `tool_evaluators.go:13,51,92,298`, and `engine.go:162,222,294,336,339,365,367,372,382,389,412,414,420,422,427,437,469`) cannot tell the two apart, causing timeouts to be misclassified as missing-tool `Grounded` blockers.

## Options
- **Option A — Additive `FailureType` and `ProbeError` fields alongside `Found bool`:** Keep `Found bool` on `probe.NodeResult` and `probe.ToolResult`, and add `FailureType string` (e.g., `""`, `"timeout"`, `"exec_error"`, `"security_blocked"`, `"malformed_output"`) and `ProbeError string` (redacted, bounded). Evaluators check `FailureType != ""` first and emit `Caution` before falling back to `!Found`.
- **Option B — Replace `Found bool` with a tri-state enum (`Missing`, `Found`, `Failed`):** Remove `Found` and update every probe struct, evaluator, matrix check, and test fixture in `internal/probe/`, `internal/rules/`, and `cmd/devpilot/`.

## Decision
**Choose Option A: Add `FailureType` and `ProbeError` fields alongside `Found bool`.**

- `execer.LookPath` failure sets `Found = false` with `FailureType = ""` (genuine missing binary).
- `execer.Run` failure (timeout, execution error, security block) or unparseable version output when the binary exists sets `Found = false`, a classified `FailureType`, and a redacted, bounded `ProbeError`.
- Evaluators in `internal/rules/` (`node_evaluator.go`, `tool_evaluators.go`, `engine.go`) check `FailureType != ""` first to emit `Caution`, leaving all existing `!Found` missing-binary checks intact.

## Consequences
- **Positive:** Preserves backward compatibility across all 25+ existing `!Found` / `Found` call sites and unit tests; keeps M6 diffs localized and easy to review.
- **Negative / Trade-offs:** Introduces an invariant that callers must check `FailureType` before `!Found` (and avoid setting both `Found: true` and `FailureType != ""`), enforced by unit tests in `internal/probe/` and `internal/rules/`.

## Dissent Overruled
- **Steelman of Option B (Tri-State Enum):** Replacing `Found bool` with a 3-value `ProbeStatus` enum (`StatusFound`, `StatusMissing`, `StatusFailed`) makes invalid combinations like `Found: true` + `FailureType: "timeout"` unrepresentable at compile time and forces every `engine.go` and `tool_evaluators.go` branch to handle all three states explicitly. Overruled for M6 because rewriting all 25+ `!Found` checks and every test fixture at once creates unnecessary churn while M6 is also expanding rules and building the corpus harness.

## Reversal Condition
Revisit and migrate to a tri-state `ProbeStatus` enum in v0.2+ if adding more probe lifecycle states causes `Found` + `FailureType` combinations to drift or produce misclassified findings.
