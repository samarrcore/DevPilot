# ADR-0007: Rule Pack and Corpus Scope ("About 30 Rules")

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
`docs/milestones/M6.md` specifies expanding `testdata/corpus/` and rule coverage to "about 30 rules". Today, `internal/rules/packs/` defines 8 declarative YAML rule IDs (`node.yaml`: 3; `android.yaml`: 5; `react_native.yaml`: 0 rule IDs, matrix entries only), alongside 7 `RULE-MATRIX-*` IDs in `engine.go` and 12 distinct non-pack `RULE-*` IDs in `tool_evaluators.go` (for `git`, `npm`, `java`, `windows_env`). We need a precise definition of "about 30 rules" and a concrete assignment for `react_native.yaml` and `testdata/corpus/`.

## Options
- **Option A — 30 distinct evaluated `RULE-*` IDs across YAML packs + Go/matrix evaluators (with `react_native.yaml` gaining declarative rule IDs):** Count every unique active rule ID evaluated by `internal/rules/`, expand `node.yaml` and `react_native.yaml`, and calibrate against 10 corpus fixtures in `testdata/corpus/`.
- **Option B — 30 YAML-only rule IDs:** Require all 30 rules to live exclusively as declarative entries in `internal/rules/packs/*.yaml`, porting `git`, `npm`, `java`, and `windows_env` evaluators out of Go in M6.
- **Option C — 30 corpus diagnoses only:** Keep the rule set unchanged and count 30 expected diagnosis rows across corpus fixtures.

## Decision
**Choose Option A: Define "about 30 rules" as 30 distinct active `RULE-*` IDs across `internal/rules/packs/*.yaml` and `internal/rules/` evaluators, evaluated against 10 corpus fixtures in `testdata/corpus/`.**

Exact rule-ID allocation (**30 distinct `RULE-*` IDs**):
- `internal/rules/packs/node.yaml` (**4**): `RULE-NODE-MISSING`, `RULE-NODE-VERSION-MISMATCH`, `RULE-NODE-OK`, `RULE-NODE-PROBE-DEGRADED` (`timeout`/`exec_error`/`malformed_output` -> `Caution`).
- `internal/rules/packs/android.yaml` (**5**): existing `RULE-ANDROID-SDK-MISSING`, `RULE-ANDROID-PLATFORM-TOOLS-MISSING`, `RULE-ANDROID-SDK-OK`, `RULE-ADB-MISSING`, `RULE-ADB-OK`.
- `internal/rules/packs/react_native.yaml` (**2** declarative IDs + matrix): retain the `react-native-ecosystem` matrix (which drives **7** `RULE-MATRIX-*` IDs in `engine.go`: `RULE-MATRIX-RN-MISMATCH`, `RULE-MATRIX-NODE-MISSING`, `RULE-MATRIX-NODE-MISMATCH`, `RULE-MATRIX-JAVA-MISSING`, `RULE-MATRIX-JDK-MISMATCH`, `RULE-MATRIX-GRADLE-MISMATCH`, `RULE-MATRIX-COMPATIBLE`) and add **2** declarative rule IDs (`RULE-RN-GRADLE-MISSING`, `RULE-RN-GRADLE-OK`).
- `internal/rules/tool_evaluators.go` (**12**): `RULE-GIT-MISSING`, `RULE-GIT-OK`, `RULE-NPM-MISSING`, `RULE-NPM-OK`, `RULE-JAVA-MISSING`, `RULE-JAVA-VERSION-MISMATCH`, `RULE-JAVA-HOME-UNSET`, `RULE-JAVA-HOME-INVALID`, `RULE-JAVA-OK`, `RULE-WIN-PS-RESTRICTED`, `RULE-WIN-PS-OK`, `RULE-WIN-STORE-SHADOWING`.
*(Total: `4 + 5 + 2 + 7 + 12 = 30` distinct active `RULE-*` IDs; `PROBE-*-DEGRADED` normalization IDs from `cmd/devpilot/probes.go` and `FailureType`-based `Caution` findings supplement these when probes fail.)*

Corpus fixtures (**10 directories** in `testdata/corpus/`): retain `valid-node`, `broken-node`, `react-native-app`, `expo-app`, and add 6 targeted fixtures (`node-timeout`, `java-home-unset`, `android-sdk-missing`, `adb-timeout`, `rn-matrix-mismatch`, `windows-ps-restricted`).

## Consequences
- **Positive:** Gives `react_native.yaml` explicit rule IDs, adds `Caution` probe-degradation rule coverage, and hits 30 distinct rules cleanly without rewriting `tool_evaluators.go`.
- **Negative / Trade-offs:** `git`, `npm`, `java`, and `windows_env` rules remain in Go (`tool_evaluators.go`) rather than YAML packs for v0.1.

## Dissent Overruled
- **Steelman of Option B (30 YAML-Only Rule IDs):** Moving `git`, `npm`, `java`, and `windows_env` into YAML packs achieves the long-term goal of "rules live as data" and makes community rule authoring uniform. Overruled for M6 because `pack_loader.go` / `engine.go` would require extending the YAML condition DSL (`JAVA_HOME`, PowerShell execution policy, WindowsApps shadowing) alongside `Found=false` split and corpus harness work.

## Reversal Condition
Revisit in v0.2/v1.0 when extending the YAML rule DSL to cover `windows_env` and `java` checks, allowing `tool_evaluators.go` rules to migrate into `packs/*.yaml`.
