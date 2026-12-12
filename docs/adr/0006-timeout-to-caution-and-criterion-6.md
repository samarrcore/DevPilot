# ADR-0006: Timeout-to-Caution Rule and M5 Criterion 6 Closure

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
M5 Criterion 6 (`docs/milestones/M5.md` §4 item 6) and ADR 0003 §5 deferred fixing the upstream root cause where `execer.Run` timeouts and execution errors returned `Found = false` from `internal/probe/` and were evaluated as `SeverityGrounded` (exit `1`) by `internal/rules/`. With ADR 0005 adding `FailureType` and `ProbeError` alongside `Found`, M6 must specify the exact severity mapping for every probe outcome and formally close the deferred M5 Criterion 6 gap.

## Options
- **Option A — Map all non-missing probe execution failures to `SeverityCaution`:** Timeouts (`context.DeadlineExceeded`), execution errors (`execer.Run` non-zero exit / OS error), security policy blocks (`security_blocked`), and unparseable version output (`malformed_output`) emit `SeverityCaution` (exit `0` unless another rule is `Grounded`). Genuine `execer.LookPath` misses keep each rule's normal missing-tool severity (`Grounded` for required tools; `Caution` for optional tools like `git`).
- **Option B — Escalate `timeout` on required runtimes (`node`, `java`) to `SeverityGrounded`:** Treat timeouts on mandatory project tools as hard blockers (exit `1`).

## Decision
**Choose Option A: Map `timeout`, `exec_error`, `security_blocked`, and `malformed_output` to `SeverityCaution`; keep genuine missing binaries on `Grounded` (or tool-specific missing severity).**

| Probe Outcome (`FailureType`) | Condition | Finding Severity | Exit Code Impact |
|---|---|---|---|
| `timeout` | `execer.Run` hits `context.DeadlineExceeded` (`3s` cap) | `Caution` | `0` (advisory) |
| `exec_error` | `LookPath` succeeded; `execer.Run` returned non-zero / OS error | `Caution` | `0` (advisory) |
| `security_blocked` | `OSExecer` rejected allowlist / relative path / working dir | `Caution` | `0` (advisory) |
| `malformed_output` | `LookPath` and `execer.Run` succeeded; version regex did not match | `Caution` | `0` (advisory) |
| `""` (`Found == false`) | `execer.LookPath` failed (binary not installed / not on `PATH`) | `Grounded` (for required tools: `node`, `npm`, `java`/RN, `adb`/RN, `android_sdk`/RN; `Caution` for optional `git`) | `1` when `Grounded` |

This closes the deferred M5 Criterion 6 item (*"timeouts reported as `Found=false` show as `Caution` instead of `Grounded`"*).

## Consequences
- **Positive:** Transient tool hangs, antivirus/conhost delays, or non-standard version strings no longer falsely block developers with exit `1`, while genuinely missing required tools remain `Grounded`.
- **Negative / Trade-offs:** A broken binary that exits non-zero on `-v` produces `Caution` rather than `Grounded` unless `--strict` is added later.

## Dissent Overruled
- **Steelman of Option B (Block on Required-Tool Timeouts):** If `node -v` times out in CI, the build will almost certainly fail too, so exiting `1` immediately prevents false green preflight checks. Overruled because ADR 0003 §5 established that probe failures degrade to `Caution` (exit `0`) so DevPilot never blocks unrelated checks when one tool hangs or hits a security policy boundary.

## Reversal Condition
Revisit if a `--strict` CLI flag or CI mode is added in v0.2+ where `timeout` or `exec_error` on project-required tools should escalate from `Caution` to `Grounded` (exit `1`).
