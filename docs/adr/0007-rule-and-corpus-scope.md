# ADR-0007: Rule Pack and Corpus Scope ("About 30 Rules")

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
`docs/milestones/M6.md` specifies expanding `testdata/corpus/` and rule coverage to "about 30 rules". Under the distinct `RULE-*` counting method (where an ID appearing in both a YAML pack and `tool_evaluators.go` is counted once, in the pack), the current baseline is **27** distinct `RULE-*` IDs: `node.yaml` (3), `android.yaml` (5), `react_native.yaml` (0 rule IDs, matrix entries only), `engine.go` (`7` `RULE-MATRIX-*` IDs), and `tool_evaluators.go` (`12` non-pack IDs: 2 Git, 2 npm, 5 Java, 3 Win; the 5 Android/ADB IDs in `tool_evaluators.go` duplicate `android.yaml` and are excluded). We need a precise definition of "about 30 rules" and a concrete assignment for `node.yaml`, `react_native.yaml`, and `testdata/corpus/`.

## Options
- **Option A — 30 distinct evaluated `RULE-*` IDs across YAML packs + Go/matrix evaluators (with `react_native.yaml` gaining declarative rule IDs):** Count every unique active rule ID evaluated by `internal/rules/`, expand `node.yaml` and `react_native.yaml`, and calibrate against 10 corpus fixtures in `testdata/corpus/`.
- **Option B — 30 YAML-only rule IDs:** Require all 30 rules to live exclusively as declarative entries in `internal/rules/packs/*.yaml`, porting `git`, `npm`, `java`, and `windows_env` evaluators out of Go in M6.
- **Option C — 30 corpus diagnoses only:** Keep the rule set unchanged and count 30 expected diagnosis rows across corpus fixtures.

## Decision
**Choose Option A: Define "about 30 rules" as 30 distinct active `RULE-*` IDs across `internal/rules/packs/*.yaml` and `internal/rules/` evaluators, evaluated against 10 corpus fixtures in `testdata/corpus/`.**

**Counting method:** Count distinct active `RULE-*` IDs across `internal/rules/packs/*.yaml` and `internal/rules/` evaluators. An ID that appears in both a YAML pack and `tool_evaluators.go` is counted once, in the pack.

**Baseline (27) and M6 target delta (+3 = 30 target):**
- `internal/rules/packs/node.yaml` (**baseline 3 -> target 4, delta +1**): existing `RULE-NODE-MISSING`, `RULE-NODE-VERSION-MISMATCH`, `RULE-NODE-OK`, plus **+1** `RULE-NODE-PROBE-DEGRADED` (`timeout`/`exec_error`/`malformed_output` -> `Caution`).
- `internal/rules/packs/android.yaml` (**baseline 5 -> target 5, delta 0**): existing `RULE-ANDROID-SDK-MISSING`, `RULE-ANDROID-PLATFORM-TOOLS-MISSING`, `RULE-ANDROID-SDK-OK`, `RULE-ADB-MISSING`, `RULE-ADB-OK`.
- `internal/rules/packs/react_native.yaml` (**baseline 0 declarative IDs -> target 2 declarative IDs, delta +2**, plus matrix): retain the `react-native-ecosystem` matrix (which drives **7** `RULE-MATRIX-*` IDs in `engine.go`: `RULE-MATRIX-RN-MISMATCH`, `RULE-MATRIX-NODE-MISSING`, `RULE-MATRIX-NODE-MISMATCH`, `RULE-MATRIX-JAVA-MISSING`, `RULE-MATRIX-JDK-MISMATCH`, `RULE-MATRIX-GRADLE-MISMATCH`, `RULE-MATRIX-COMPATIBLE`) and add **+2** declarative rule IDs (`RULE-RN-GRADLE-MISSING`, `RULE-RN-GRADLE-OK`).
- `internal/rules/tool_evaluators.go` (**baseline 12 -> target 12, delta 0** non-pack IDs; 5 Android/ADB duplicates excluded): 2 Git (`RULE-GIT-MISSING`, `RULE-GIT-OK`), 2 npm (`RULE-NPM-MISSING`, `RULE-NPM-OK`), 5 Java (`RULE-JAVA-MISSING`, `RULE-JAVA-VERSION-MISMATCH`, `RULE-JAVA-HOME-UNSET`, `RULE-JAVA-HOME-INVALID`, `RULE-JAVA-OK`), and 3 Win (`RULE-WIN-PS-RESTRICTED`, `RULE-WIN-PS-OK`, `RULE-WIN-STORE-SHADOWING`).
*(Target total after M6 Step 4: `4 + 5 + 2 + 7 + 12 = 30` distinct active `RULE-*` IDs — this is the M6 target, not the current count of 27. `PROBE-*-DEGRADED` normalization IDs from `cmd/devpilot/probes.go` and `FailureType`-based `Caution` findings supplement these when probes fail.)*

Corpus fixtures (**10 directories** in `testdata/corpus/`): retain `valid-node`, `broken-node`, `react-native-app`, `expo-app`, and add 6 targeted fixtures (`node-timeout`, `java-home-unset`, `android-sdk-missing`, `adb-timeout`, `rn-matrix-mismatch`, `windows-ps-restricted`).

## Consequences
- **Positive:** Gives `react_native.yaml` explicit rule IDs, adds `Caution` probe-degradation rule coverage, and hits 30 distinct rules cleanly without rewriting `tool_evaluators.go`.
- **Negative / Trade-offs:** `git`, `npm`, `java`, and `windows_env` rules remain in Go (`tool_evaluators.go`) rather than YAML packs for v0.1.

## Dissent Overruled
- **Steelman of Option B (30 YAML-Only Rule IDs):** Moving `git`, `npm`, `java`, and `windows_env` into YAML packs achieves the long-term goal of "rules live as data" and makes community rule authoring uniform. Overruled for M6 because `pack_loader.go` / `engine.go` would require extending the YAML condition DSL (`JAVA_HOME`, PowerShell execution policy, WindowsApps shadowing) alongside `Found=false` split and corpus harness work.

## Reversal Condition
Revisit in v0.2/v1.0 when extending the YAML rule DSL to cover `windows_env` and `java` checks, allowing `tool_evaluators.go` rules to migrate into `packs/*.yaml`.

---

## Engine Trigger Addendum
1. The three new rule IDs (`RULE-NODE-PROBE-DEGRADED`, `RULE-RN-GRADLE-MISSING`, `RULE-RN-GRADLE-OK`) are not YAML-only. Each requires an `internal/rules/engine.go` (`evaluateRule`) branch that reads `ctx.Node.FailureType` or the existing project flag (`ctx.Expected.IsReactNative` / `ctx.Expected.IsExpo`) alongside `ctx.Gradle`.
2. The counting method is unchanged (distinct active `RULE-*` IDs, pack-first deduplication).
3. **Fallback rule:** If an ID cannot be made reachable from data that already exists, that ID is dropped and the target becomes 29. Any such drop is recorded in an addendum, not made silently.
4. **Reversal condition:** Revisit if the RN/Expo signal is unavailable to the engine and cannot be added without changing `internal/infer` contracts.

---

## Decision: Drop RULE-NODE-PROBE-DEGRADED
1. `RULE-NODE-PROBE-DEGRADED` is dropped from the plan.
2. **Reason:** The failed-probe case is already reported by `PROBE-NODE-DEGRADED` (`cmd/devpilot/probes.go`), and `findingTiedToFailedProbe` removes any `RULE-NODE-*` finding when the node probe failed. Keeping the ID would either be dead on the case it was designed for, or duplicate `PROBE-NODE-DEGRADED`.
3. **Revised target:** **29** distinct active `RULE-*` IDs, using the same counting method. Arithmetic: `node` 3 + `android` 5 + `react_native` 2 (after adding the gradle pair) + matrix 7 + non-pack 12 = **29**.
4. `internal/rules/packs/node.yaml` is unchanged at 3 IDs. The node write-set item for `RULE-NODE-PROBE-DEGRADED` is removed.
5. The fallback in the Engine Trigger Addendum (Step 4-pre addendum) is applied and recorded here.

---

## Gradle Rules Must Carry Filter Keys
- `RULE-RN-GRADLE-MISSING` and `RULE-RN-GRADLE-OK` must emit evidence with `Source: "probe:gradle"` and `condition_target: "gradle"`, so `findingTiedToFailedProbe` (`cmd/devpilot/probes.go`) treats them consistently with the gradle probe.
- Each gradle rule needs a CLI-level test that proves its filter behavior when the gradle probe fails and when it succeeds.

---

## Addendum: Node Failure Reporting Ownership
1. **Decision:** A failed node probe (`FailureType != ""`) produces no engine finding. `RULE-NODE-MISSING` fires only on a genuine `LookPath` miss (`FailureType == ""`).
2. **Single source:** `PROBE-NODE-DEGRADED` (`cmd/devpilot/probes.go`) is the only finding for a failed node probe. This matches the earlier drop of `RULE-NODE-PROBE-DEGRADED`.
3. **Reason:** A timeout is not a missing binary (ADR 0005), and the CLI filter already removes `RULE-NODE-*` on a failed node probe, so the engine's finding would be dropped or would duplicate `PROBE-NODE-DEGRADED`.
4. **Consequence (known limit):** Engine-only callers see no node finding on a failed probe. The CLI is the only supported path that reports probe failures, so this is accepted.
5. **Reversal condition:** Revisit if an engine-only consumer needs a node finding on probe failure.
