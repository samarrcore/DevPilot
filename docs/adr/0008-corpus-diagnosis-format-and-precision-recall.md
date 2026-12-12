# ADR-0008: Corpus Expected-Diagnosis Format and Precision/Recall Definitions

**Status:** Accepted (M6 Design Round)  
**Date:** 2026-12-12  
**Milestone:** M6

---

## Context
The 4 existing fixtures under `testdata/corpus/` (`broken-node`, `expo-app`, `react-native-app`, `valid-node`) contain project manifests only and have no committed expected-diagnosis files or evaluation harness. To measure DevPilot's diagnostic accuracy deterministically without relying on whatever tools happen to be installed on a developer's or CI runner's workstation, M6 needs a committed expected-diagnosis format and exact precision/recall definitions.

## Options
- **Option A — Per-fixture `expected.yaml` with deterministic `fixture_probes` and strict `(ID, Severity)` matching:** Commit `testdata/corpus/<fixture>/expected.yaml` alongside each fixture's repo files; score `(ID, Severity)` pairs with TP/FP/FN, and record precision/recall in the M6 harness without hard-gating until calibration completes.
- **Option B — ID-only matching (ignore `Severity`) and host-live probing:** Match only `Finding.ID` regardless of whether a finding was `Grounded` vs. `Caution`, and run live host probes.

## Decision
**Choose Option A: Commit `testdata/corpus/<fixture>/expected.yaml` per corpus directory with strict `(ID, Severity)` matching; record precision/recall metrics without a hard CI gate in M6.**

1. **Expected-Diagnosis File (`testdata/corpus/<fixture>/expected.yaml`):**
   - `name` (`string`): human-readable fixture name.
   - `description` (`string`): scenario being simulated (e.g., `"Node timeout degrades to Caution"`).
   - `fixture_probes` (struct): deterministic probe outputs (`node`, `npm`, `git`, `java`, `adb`, `gradle`, `android_sdk`, `windows_env`) injected into the evaluation harness so corpus runs are 100% reproducible offline.
   - `expected_exit_code` (`int`, optional): expected CLI exit code (`0` or `1`).
   - `expected_findings` (list of `{id: string, severity: Clear|Caution|Grounded}`): exact set of expected `(ID, Severity)` pairs produced by `infer` + `rules` evaluation on that fixture.

2. **Precision & Recall Definitions (Strict `(ID, Severity)` Match):**
   - **True Positive (TP):** an emitted finding whose `(ID, Severity)` matches an entry in `expected_findings`.
   - **False Positive (FP):** an emitted finding whose `(ID, Severity)` is not present in `expected_findings`.
   - **False Negative (FN):** an entry in `expected_findings` with no matching `(ID, Severity)` in the emitted findings.
   - **Severity mismatch rule:** Severity **must** match. If an expected `ID` is emitted with the wrong `Severity` (e.g., `Grounded` instead of `Caution`), it counts as **1 FP** (wrong emitted pair) **and 1 FN** (missed expected pair).
   - `Precision = TP / (TP + FP)` (`1.0` when `TP + FP == 0`); `Recall = TP / (TP + FN)` (`1.0` when `TP + FN == 0`).

3. **Threshold Policy:**
   - Target benchmark: `Precision >= 0.90` and `Recall >= 0.90` aggregated across all corpus fixtures.
   - **Recorded, not gated in M6:** The harness logs per-fixture and aggregate TP/FP/FN, Precision, and Recall on `go test -v ./testdata/corpus/...` (or harness package), without failing the build on threshold during M6 calibration (individual fixture regressions are caught by deterministic unit tests).

## Consequences
- **Positive:** Corpus evaluation is deterministic across machines, catches `Caution` vs. `Grounded` misclassifications (essential for ADR 0006 timeout testing), and gives an objective accuracy baseline.
- **Negative / Trade-offs:** `expected.yaml` files must be kept in sync when new default rules are added to `internal/rules/`.

## Dissent Overruled
- **Steelman of Option B (ID-Only Matching & Hard Gate Immediately):** Matching only `ID` avoids double-penalizing a severity bug (1 FP + 1 FN), and a hard CI threshold enforces zero drift from day one. Overruled because M6's primary bug fix is distinguishing `Caution` from `Grounded` on probe timeouts (`ID` alone would hide `Grounded` regressions), and recording metrics first avoids brittle CI churn while tuning the 10 fixtures.

## Reversal Condition
Revisit at M6 closeout (or M7) to promote `Precision >= 0.90` and `Recall >= 0.90` from recorded to a hard CI gate once all 10 fixtures and 30 rules are calibrated.
