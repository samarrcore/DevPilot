# ADR-0004: v0.1 Scope Evaluation (Expo Probe, Container Inference, Cobra CLI)

**Status:** Accepted (ADR-Only — No Code or `go.mod` Changes in M5)  
**Date:** 2026-12-10  
**Milestone:** M5 (Scope Evaluation Gate)

---

## Context
`docs/milestones/M5.md` requires evaluating three remaining v0.1 roadmap items as ADR decisions only (with zero code changes and zero `go.mod` changes in M5):
1. Adding an `expo` CLI probe
2. Adding `Dockerfile` and `devcontainer.json` manifest inference
3. Migrating `cmd/devpilot` from stdlib `flag` to `github.com/spf13/cobra`

## Decisions

### 1. `expo` CLI Probe — Defer (Keep Inferred-Only for v0.1)
- **Decision:** Keep Expo detection inferred-only (`package.json` `dependencies.expo` + `app.json` `expo.sdkVersion` + `react_native.yaml` matrix) for v0.1. Do **not** add an `expo` or `npx expo` probe.
- **Reasoning:** Modern Expo uses project-local `npx expo`, which risks resolving executables from the untrusted project directory (`node_modules/.bin`) or triggering network downloads—conflicting with Security Rules 1, 4, and 5.
- **Reversal Condition:** Revisit in M6/v0.2 if corpus evaluation shows static `package.json`/`app.json` inference misses critical local Expo failures and an offline-safe, system-resolved binary invocation can be allowlisted.

### 2. `Dockerfile` / `devcontainer.json` Inference — Defer to v0.2+
- **Decision:** Defer `Dockerfile` and `devcontainer.json` inference out of M5 and v0.1.
- **Reasoning:** `Dockerfile` and `devcontainer.json` describe *containerized* environments, whereas v0.1 probes inspect the *host* Windows workstation. Comparing container tool versions against host binaries without container-context awareness would produce false-positive `Grounded` findings.
- **Reversal Condition:** Revisit in M6/v0.2 if corpus testing or user feedback requires container-context detection (or an explicit informational notice when `.devcontainer/devcontainer.json` is present).

### 3. `spf13/cobra` Migration — Retain Stdlib `flag` for v0.1
- **Decision:** Retain Go's standard library `flag` (`flag.NewFlagSet`) for M5 and v0.1; do **not** add `github.com/spf13/cobra`.
- **Reasoning:** Under Security Rule 10 (minimal, pinned dependencies) and `devpilot-guide` Section 5 (zero bloat), adding `cobra` + `pflag` for one primary diagnostic subcommand (`preflight`/`doctor`) and three flags (`--dir`, `--json`, `--plain`) is unnecessary, and `flag.ContinueOnError` gives exact control over exit code `2` and stderr redaction.
- **Note for M5 Implementation:** In `cmd/devpilot/main.go`, suppress `flag`'s raw default stderr writer (redacting any parse errors) and document/handle positional-argument ordering cleanly (`devpilot preflight --dir ...` vs trailing flags).
- **Reversal Condition:** Revisit migrating to `cobra` in v0.2+ when DevPilot adds the multi-command surface (`fix`, `diagnose`, `capture`, `verify`, `crew`) or shell-completion requirements.

## Overruled Dissent
- **Devil's Advocate (`devils-advocate.md` §1.3.4) — Emit an informational note when `Dockerfile`/`devcontainer.json` is detected:** Overruled for M5 to respect M5's strict no-`internal/infer/` code-change boundary; captured in the reversal condition above for M6/v0.2 consideration.
- **Devil's Advocate (`devils-advocate.md` §1.3.3) — Stdlib `flag` stops at positional arguments:** Accepted as an implementation note for `cmd/devpilot/main.go` within M5a, without requiring `cobra`.
