# ADR-0003: CLI Mode Routing, Exit Codes, Escape Control, and Probe Failure Degradation

**Status:** Accepted (Design Round — Option A Probe Normalization & Extended Security Gate Confirmed)  
**Date:** 2026-12-10  
**Milestone:** M5 (M5a + M5b)

---

## Context
DevPilot must behave deterministically across interactive Windows terminals, legacy `conhost.exe`, `NO_COLOR`, `TERM=dumb`, piped stdout, CI environments, conflicting CLI flags, untrusted repo inputs, and failing probes. The design round uncovered two tensions to reconcile explicitly:
1. `M5.md` Criterion 5 Bullet 1 vs. Bullet 2 on `TERM=dumb` (no color SGR vs. plain fallback).
2. Security Rule 8 (universal redaction) and Criterion 6 (probe failure -> `Caution`, exit `0`) vs. M5's write-set lock on `internal/probe/` and `internal/rules/`.

## Decision
1. **Exit Code Contract:**
   - `0`: All findings are `Clear` or `Caution` (including degraded probe failures).
   - `1`: One or more findings are `Grounded`.
   - `2`: Flag / CLI usage errors (unknown subcommands, unknown/invalid flags, invalid/missing `--dir`, serialization failure, or `--json` + `--plain` conflict).
2. **`--json` and `--plain` Conflict Rule:**
   - As specified in `M5.md` Section 3: `--json` wins, print a one-line redacted notice to `stderr`, and exit `2`.
3. **Terminal Mode Precedence & Criterion 5 Reconciliation (`TERM=dumb` & `NO_COLOR`):**
   - `--json` (alone) -> JSON (`report.RenderJSON`).
   - `--plain`, non-TTY stdout (`os.ModeCharDevice == 0` or non-interactive stdin), CI env vars (`CI`, `GITHUB_ACTIONS`, `TF_BUILD`), or `TERM=dumb` -> **plain mode (`report.RenderPlain`) without starting Bubble Tea**.
   - **Reconciling Criterion 5 on `TERM=dumb`:** Because `TERM=dumb` falls back to plain mode, its output contains **zero `\x1b` escape sequences** (and zero C1 `0x80–0x9F` bytes), which strictly satisfies both Bullet 2 (no Bubble Tea, plain fallback) and Bullet 1 (zero color SGR). Under `NO_COLOR` (non-empty, interactive TTY, `TERM != "dumb"`), Bubble Tea runs with color profile forced to no-color, permitting bold/underline SGR and TUI chrome (cursor-hide/line-clear/alt-screen) while failing on forbidden color SGR.
   - **Criterion 5 Test Split:** Keep the literal `\x1b\[[0-9;]*m` regex (`30–38`, `40–48`, `90–97`, `100–107`) as the spec check in `internal/tui/*_test.go`, and enforce the extended Security Auditor checks (SGR `58`, `:` colon-delimited subparameters, and C1 `0x9B` / `U+009B`) in `*_security_test.go`.
   - **Plain-mode ASCII safety:** `report.RenderPlain` / `SanitizeReport` ensures zero `\x1b`, zero C1 (`U+0080–U+009F`), and zero bare `\r` or `\x00`.
4. **Universal Output Redaction & Identifier Safety:**
   - Implement `security.StripControlSequences` and `security.SanitizeReport(r *model.Report) *model.Report` in `internal/security/` (owned by Security Auditor), plus `security.RedactString` enhancements (`$HOME`, `LOCALAPPDATA`, extended token/secret regexes, C0/C1/CSI/OSC stripping).
   - Apply `security.SanitizeReport` defensively before rendering in `internal/tui/`, `report.RenderPlain`, and `report.RenderJSON`, and redact all `stderr` messages in `cmd/devpilot/main.go` (including replacing `flag.ExitOnError` with `flag.ContinueOnError` and custom redacted error output).
   - **Short-hostname protection (reconciling Devil's Advocate §2.2.2):** Restrict `COMPUTERNAME` / `os.Hostname()` replacement in `RedactString` using word/separator boundaries (or skip replacing allowlisted structural fields `Finding.ID` and `Fix.ActionType`), so workstations named `dev`, `node`, `git`, or `clear` cannot corrupt `RULE-NODE-OK` or `Verify: "node -v"` in the shared contract test.

### Path Disclosure Rule
`target_dir` may show the full project path when the project directory contains no username (for example, `C:\projects\DevPilot`). Any path under user profile directories (`USERPROFILE`, `LOCALAPPDATA`, `APPDATA`)—whether in `target_dir` or in finding evidence/paths—must be shown as `~\...` so no `C:\Users\<username>\...` path is exposed in plain, JSON, or TUI output.

### Sort Order Rule
JSON (`internal/report/json.go`), plain (`internal/report/plain.go`), and TUI (`internal/tui/render.go`) all emit findings sorted via the shared `SortFindings` helper in `internal/report/sort.go`: `Grounded` (weight `0`), then `Caution` (weight `1`), then `Clear` (weight `2`), then unknown severities (weight `3`), with ties broken by `ID` ascending (`sorted[i].ID < sorted[j].ID`). `TestContract_FindingOrderIdenticalAcrossOutputs` in `internal/tui/contract_test.go` enforces identical ordering across all three outputs.

### Injectable Probe Contract
Probes are declared in `cmd/devpilot/probes.go` using four typed function definitions bundled in `ProbeFuncs`: `NodeProbeFunc func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error)`, `ToolProbeFunc func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error)`, `AndroidSDKProbeFunc func() (probe.AndroidSDKResult, error)`, and `WindowsEnvProbeFunc func() (probe.WindowsEnvResult, error)`. Callers and tests inject probes through `Deps.Probes` (`cmd/devpilot/main.go`, defaulted via `fillProbeDefaults`), and `TestRunCLI_ProbeFailureAndPanicNormalization` (`cmd/devpilot/cli_test.go`) plus `TestCLI_InjectedFailingProbeSanitizesSecretsAndStack` (`cmd/devpilot/cli_security_test.go`) substitute error-returning and panicking fakes through `Deps.Probes`. Every injected probe call in `cmd/devpilot/main.go` is wrapped by `runSafely[T any]` (`cmd/devpilot/probes.go`), which recovers panics and normalizes errors into redacted `Caution` findings.

5. **Probe Failure Degradation (`Caution`, Exit `0` — Option A in M5):**
   - **M5 Implementation Boundary (`M5.md` Criterion 6 — M5 must pass):** Normalize errors returned from probes, panics, and security/relative-path blocks to `model.SeverityCaution` (exit `0` unless another rule is `Grounded`) inside `cmd/devpilot/main.go` using `recover()` wrappers and bounded (`<= 160` chars), stripped, and redacted diagnostic facts (`probe`, `failure_type`, redacted path/snippet — never raw `stderr`, `PATH`, or `debug.Stack()`), with `Evidence`, `Fix`, `Risk`, and `Verify`. Do **not** edit `internal/probe/` or `internal/rules/` in M5.
   - **M6 Follow-Up Item (`Found=false` Root Cause) & Known Limit (`M5.md` Criterion 6 — Deferred to M6):** Today, `internal/probe/node.go:38` (and sibling probes) sets `Found = false` on `execer.Run` errors, and `internal/rules/node_evaluator.go:14` / `tool_evaluators.go` map `!actual.Found` to `SeverityGrounded` (exit `1`). Fixing this root cause—along with upstream probe/rule sanitization and `probe_security_test.go` / `rules_security_test.go`—is scheduled for **M6** (see `docs/milestones/M6.md`). **Known limit (matching `M5.md` Criterion 6 "Deferred to M6"):** timeouts reported as `Found=false` still show as `Grounded` instead of `Caution` until M6.

## Consequences
- **Positive:** Eliminates `stderr`, JSON (`\u001b` / `U+009B`), and TUI escape injection; reconciles `TERM=dumb` without weakening Criterion 5; prevents short hostnames from breaking contract tests.
- **Negative / Trade-offs:** `--json` + `--plain` pays probe latency before exiting `2`; optional/unreferenced vs. required probe failures both exit `0` unless escalated later; per `M5.md` Criterion 6 ("Deferred to M6"), timeouts reported as `Found=false` by unchanged M2–M4 probes still show as `Grounded` instead of `Caution` until M6.

## Overruled Dissent
- **Devil's Advocate (`devils-advocate.md` §3.2) — Keep Bubble Tea running under `TERM=dumb`:** Overruled because `M5.md` Criterion 5 Bullet 2 explicitly mandates falling back to plain mode without starting Bubble Tea under `TERM=dumb`.
- **Devil's Advocate (`devils-advocate.md` §3.3) — Probe failure on project-required tools should exit `1`:** Overruled for M5 per explicit project requirement (*"Probe failure degrades to Caution and exits 0"*), recorded below with its reversal condition.
- **Devil's Advocate (`devils-advocate.md` §3.4) — `--json` + `--plain` fail-fast before running probes:** Overruled per `M5.md` Section 3 (*"`--json` wins, print a one-line stderr notice, exit 2"*); documented below with a reversal condition if CI callers hit `pipefail` confusion.
- **Security Auditor (`security-auditor.md` §2 & §5) — Unbounded hostname replacement & unilateral VETO on inactive M2–M4 packages:** Modified/reconciled. Output-boundary sanitization (`SanitizeReport`), word-boundary hostname matching, and extended SGR/C1 checks in `*_security_test.go` satisfy Security Rule 8 without corrupting `Finding.ID` or violating M5 write-sets. M5 security tests remain scoped to M5-owned packages (`internal/security`, `internal/report`, `internal/tui`, `cmd/devpilot`), with `internal/probe/` and `internal/rules/` root-cause work deferred to M6.

## Reversal Conditions
1. **Probe failure exit `0`:** Revisit and escalate specific probe failures from `Caution` (exit `0`) to `Grounded` (exit `1`) if required probes (e.g., `node` in a detected Node/RN repo) should block CI or when a `--strict` mode is introduced.
2. **`--json` + `--plain`:** Revisit and fail fast before running probes (writing zero bytes to `stdout`) if CI wrappers without `pipefail` misinterpret JSON on `stdout` during exit `2`.
3. **`TERM=dumb`:** Revisit if interactive IDE terminal wrappers that inherit `TERM=dumb` require inline no-color Bubble Tea progress instead of plain fallback.
