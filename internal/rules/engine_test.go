package rules

import (
	"testing"

	"devpilot/internal/infer"
	"devpilot/internal/model"
	"devpilot/internal/probe"
)

func findRule(findings []model.Finding, id string) (model.Finding, bool) {
	for _, f := range findings {
		if f.ID == id {
			return f, true
		}
	}
	return model.Finding{}, false
}

func TestEngine_NodeProbeDegradedFiresOnFailureType(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Positive: FailureType != "" produces RULE-NODE-PROBE-DEGRADED with Caution.
	degraded := eng.Evaluate(EvaluationContext{
		Node: probe.NodeResult{
			Found:       false,
			FailureType: probe.FailureTimeout,
			ProbeError:  "probe timed out",
			Error:       "probe timed out",
		},
	})
	f, ok := findRule(degraded, "RULE-NODE-PROBE-DEGRADED")
	if !ok {
		t.Fatalf("expected RULE-NODE-PROBE-DEGRADED when FailureType=%q, got findings: %+v", probe.FailureTimeout, degraded)
	}
	if f.Severity != model.SeverityCaution {
		t.Errorf("expected SeverityCaution for RULE-NODE-PROBE-DEGRADED, got %s", f.Severity)
	}

	// Negative: empty FailureType must not produce RULE-NODE-PROBE-DEGRADED (produces RULE-NODE-MISSING instead).
	missing := eng.Evaluate(EvaluationContext{
		Node: probe.NodeResult{
			Found: false,
			Error: "not found",
		},
	})
	if _, ok := findRule(missing, "RULE-NODE-PROBE-DEGRADED"); ok {
		t.Errorf("did not expect RULE-NODE-PROBE-DEGRADED when FailureType is empty")
	}
	if _, ok := findRule(missing, "RULE-NODE-MISSING"); !ok {
		t.Errorf("expected RULE-NODE-MISSING when FailureType is empty")
	}
}

func TestEngine_NodeMissingOnlyOnGenuineLookPathMiss(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Positive: Found=false with empty FailureType produces RULE-NODE-MISSING.
	missing := eng.Evaluate(EvaluationContext{
		Node: probe.NodeResult{Found: false, Error: "not found"},
	})
	if f, ok := findRule(missing, "RULE-NODE-MISSING"); !ok {
		t.Errorf("expected RULE-NODE-MISSING on genuine LookPath miss")
	} else if f.Severity != model.SeverityGrounded {
		t.Errorf("expected SeverityGrounded for RULE-NODE-MISSING, got %s", f.Severity)
	}

	// Negative: failed probe with FailureType set must NOT produce RULE-NODE-MISSING.
	failed := eng.Evaluate(EvaluationContext{
		Node: probe.NodeResult{
			Found:       false,
			FailureType: probe.FailureTimeout,
			ProbeError:  "probe timed out",
			Error:       "probe timed out",
		},
	})
	if _, ok := findRule(failed, "RULE-NODE-MISSING"); ok {
		t.Errorf("did not expect RULE-NODE-MISSING when FailureType=%q (should emit RULE-NODE-PROBE-DEGRADED)", probe.FailureTimeout)
	}
}

func TestEngine_RNGradleMissingFiresOnlyForReactNative(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	missingGradle := probe.ToolResult{Name: "gradle", Found: false, Error: "not found"}

	// Positive: IsReactNative=true or IsExpo=true with missing gradle produces RULE-RN-GRADLE-MISSING.
	for _, tc := range []struct {
		name     string
		expected *infer.ExpectedEnv
	}{
		{"react_native", &infer.ExpectedEnv{IsReactNative: true}},
		{"expo", &infer.ExpectedEnv{IsExpo: true}},
	} {
		findings := eng.Evaluate(EvaluationContext{
			Expected: tc.expected,
			Gradle:   missingGradle,
		})
		if _, ok := findRule(findings, "RULE-RN-GRADLE-MISSING"); !ok {
			t.Errorf("%s: expected RULE-RN-GRADLE-MISSING when gradle is missing, got findings: %+v", tc.name, findings)
		}
	}

	// Negative: non-RN project with missing gradle must not produce RULE-RN-GRADLE-MISSING.
	nonRN := eng.Evaluate(EvaluationContext{
		Expected: &infer.ExpectedEnv{IsReactNative: false, IsExpo: false},
		Gradle:   missingGradle,
	})
	if _, ok := findRule(nonRN, "RULE-RN-GRADLE-MISSING"); ok {
		t.Errorf("non-RN project must not emit RULE-RN-GRADLE-MISSING")
	}
}

func TestEngine_RNGradleOKFiresWhenReady(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	readyGradle := probe.ToolResult{Name: "gradle", Found: true, Version: "8.8", Path: `C:\gradle\bin\gradle.bat`}

	// Positive: RN or Expo project with ready gradle produces RULE-RN-GRADLE-OK.
	for _, tc := range []struct {
		name     string
		expected *infer.ExpectedEnv
	}{
		{"react_native", &infer.ExpectedEnv{IsReactNative: true}},
		{"expo", &infer.ExpectedEnv{IsExpo: true}},
	} {
		findings := eng.Evaluate(EvaluationContext{
			Expected: tc.expected,
			Gradle:   readyGradle,
		})
		f, ok := findRule(findings, "RULE-RN-GRADLE-OK");
		if !ok {
			t.Errorf("%s: expected RULE-RN-GRADLE-OK when gradle is ready, got findings: %+v", tc.name, findings)
		} else if f.Severity != model.SeverityClear {
			t.Errorf("%s: expected SeverityClear for RULE-RN-GRADLE-OK, got %s", tc.name, f.Severity)
		}
	}

	// Negative: non-RN project with ready gradle must not produce RULE-RN-GRADLE-OK.
	nonRN := eng.Evaluate(EvaluationContext{
		Expected: &infer.ExpectedEnv{IsReactNative: false, IsExpo: false},
		Gradle:   readyGradle,
	})
	if _, ok := findRule(nonRN, "RULE-RN-GRADLE-OK"); ok {
		t.Errorf("non-RN project must not emit RULE-RN-GRADLE-OK")
	}
}
