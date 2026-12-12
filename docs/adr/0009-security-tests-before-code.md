# ADR-0009: Security Tests Written and Failing Before M6 Code

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
M5 deferred upstream probe/rule security hardening and `probe_security_test.go` / `rules_security_test.go` to M6 (`docs/milestones/M6.md`, ADR 0003 §5). Before changing `internal/probe/` or `internal/rules/` to split `Found=false` (ADR 0005 / ADR 0006), DevPilot requires adversarial security tests to be written first and observed failing against unhardened paths so no sanitization or boundary check is skipped or weakened.

## Options
- **Option A — Test-first security gate (`probe_security_test.go` and `rules_security_test.go` written and failing before implementation):** Commit or stage the adversarial security tests first, observe expected failures on unhardened probe/rule paths, then implement `FailureType`/`ProbeError` and upstream sanitization until all security tests pass.
- **Option B — Write security tests alongside or after implementation:** Implement the `Found=false` split first and add `*_security_test.go` at the end of M6.

## Decision
**Choose Option A: Write and run `internal/probe/probe_security_test.go` and `internal/rules/rules_security_test.go` (observing failing assertions) before any `Found`-split code lands.**

Required test cases:
1. **`internal/probe/probe_security_test.go`:**
   - **Probe `stderr`/`stdout` redaction:** Inject fake `execer.Run` errors and timeouts returning `USERPROFILE`, `USERNAME`, `HOME`, `COMPUTERNAME`, Bearer/GitHub/AWS tokens, and ANSI/CSI/OSC/C1 escapes; assert `ProbeError`, `Error`, and `RawOutput` leak zero raw secrets, usernames, or control sequences.
   - **Bounded detail length & no raw stack:** Assert `ProbeError` / `Error` is capped (`<= 160` runes) and contains zero stack-trace markers (`goroutine `, `runtime/debug`).
   - **No env var values:** Assert `ReadWindowsEnvironment()` reports only set/unset status and redacted `~\...` paths for `JAVA_HOME`/`PATH`, never raw env secret values.
   - **Executable & working-dir safety:** Assert `OSExecer` rejects relative paths (`./node.exe`, `.\node.exe`) and non-allowlisted commands, and executes from `os.TempDir()` rather than a repo directory.
2. **`internal/rules/rules_security_test.go`:**
   - **Upstream `ProbeError` / `Error` sanitization in findings:** Pass adversarial `ProbeError` / `Error` strings (containing fake usernames, tokens, and `\x1b[31m` / `\x1b]0;...`) into `EvaluateNode`, `EvaluateGit`, `EvaluateNpm`, `EvaluateJava`, `EvaluateAndroid`, and `engine.Evaluate`; assert `Finding.Title`, `Evidence`, `Fix`, and `Verify` contain zero raw secrets, usernames, or control sequences and remain bounded.
   - **Untrusted custom YAML rules (`.agents/rules/*.yaml`):** Assert path traversal (`../`) and absolute paths in `edit_file` params are rejected, symlinks escaping the repo root are skipped, oversized rule files (`> 1MB`) are skipped, raw shell strings in `fix` are discarded, and untrusted `matrices` overrides are stripped.

## Consequences
- **Positive:** Guarantees M6's new `ProbeError` / `FailureType` surfaces are protected at the source before production code changes, matching `devpilot-security` Rules 2–8.
- **Negative / Trade-offs:** Adds one upfront failing-test step before `internal/probe/` and `internal/rules/` implementation begins.

## Dissent Overruled
- **Steelman of Option B (Tests After Implementation):** Writing tests after `ProbeError` exists avoids editing tests twice if a field name changes during implementation. Overruled because ADR 0005/0006 already fix the field names (`FailureType`, `ProbeError`), and test-first verification prevents accidental gaps in upstream sanitization.

## Reversal Condition
Revisit only if M6 splits into sub-milestones where `internal/probe/` and `internal/rules/` are owned by separate engineers needing mocked interfaces before `ProbeError` compiles; even then, `probe_security_test.go` lands before probe edits and `rules_security_test.go` before rule edits.
