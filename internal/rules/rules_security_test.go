package rules

import (
	"context"
	"strings"
	"testing"

	"devpilot/internal/model"
	"devpilot/internal/probe"
)

type timeoutMockExecer struct{}

func (t *timeoutMockExecer) LookPath(file string) (string, error) {
	return `C:\Program Files\nodejs\` + file + `.exe`, nil
}

func (t *timeoutMockExecer) Run(ctx context.Context, command string, args ...string) (string, string, error) {
	return "", "", context.DeadlineExceeded
}

// Proves ADR 0005, ADR 0006 & ADR 0009 §2: A probe result with a timeout/failure marker maps to Caution, not Grounded.
func TestRulesSecurity_ProbeFailureMapsToCaution(t *testing.T) {
	execer := &timeoutMockExecer{}

	nodeRes := probe.ProbeNode(context.Background(), execer)
	nodeFinding := EvaluateNode(nodeRes, nil)
	if nodeFinding.Severity == model.SeverityGrounded {
		t.Errorf("EvaluateNode on timed-out probe returned Grounded, expected Caution (ID=%s)", nodeFinding.ID)
	}
	if nodeFinding.Severity != model.SeverityCaution {
		t.Errorf("EvaluateNode on timed-out probe returned %q, expected %q", nodeFinding.Severity, model.SeverityCaution)
	}

	npmRes := probe.ProbeNpm(context.Background(), execer)
	npmFinding := EvaluateNpm(npmRes)
	if npmFinding.Severity == model.SeverityGrounded {
		t.Errorf("EvaluateNpm on timed-out probe returned Grounded, expected Caution (ID=%s)", npmFinding.ID)
	}
	if npmFinding.Severity != model.SeverityCaution {
		t.Errorf("EvaluateNpm on timed-out probe returned %q, expected %q", npmFinding.Severity, model.SeverityCaution)
	}
}

// Proves ADR 0009 §2: Adversarial Probe Error/Path strings never leak raw paths, env secrets, or control sequences into Finding fields.
func TestRulesSecurity_NoEnvValueOrRawPathInFindingEvidence(t *testing.T) {
	adversarial := "\x1b[31mC:\\Users\\fakeuser99\\secret\x1b[0m \x1b]0;evil\x07 \u009b31m Bearer tok_secret_123456 ghp_1234567890abcdef1234567890abcdef1234 AKIAIOSFODNN7EXAMPLE"
	rawUserPath := `C:\Users\fakeuser99\AppData\Local\Android\Sdk`

	findings := []model.Finding{
		EvaluateNode(probe.NodeResult{Found: false, Path: rawUserPath, Error: adversarial}, nil),
		EvaluateGit(probe.ToolResult{Name: "git", Found: false, Path: rawUserPath, Error: adversarial}),
		EvaluateNpm(probe.ToolResult{Name: "npm", Found: false, Path: rawUserPath, Error: adversarial}),
		EvaluateJava(probe.ToolResult{Name: "java", Found: false, Path: rawUserPath, Error: adversarial}, probe.WindowsEnvResult{}, nil),
	}
	findings = append(findings, EvaluateAndroid(
		probe.AndroidSDKResult{DirectoryExists: false, RedactedPath: rawUserPath, Error: adversarial},
		probe.ToolResult{Name: "adb", Found: false, Path: rawUserPath, Error: adversarial},
		nil,
	)...)

	eng, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	findings = append(findings, eng.Evaluate(EvaluationContext{
		Node: probe.NodeResult{Found: false, Path: rawUserPath, Error: adversarial},
		Adb:  probe.ToolResult{Name: "adb", Found: false, Path: rawUserPath, Error: adversarial},
	})...)

	forbidden := []string{
		"fakeuser99",
		`C:\Users\`,
		"tok_secret_123456",
		"ghp_123456",
		"AKIAIOSFODNN7EXAMPLE",
		"\x1b",
		"\u009b",
	}

	for _, f := range findings {
		texts := []string{f.Title, f.Verify}
		if f.Fix != nil {
			texts = append(texts, f.Fix.Title, f.Fix.Explanation)
		}
		for _, ev := range f.Evidence {
			texts = append(texts, ev.Key, ev.Value, ev.Source)
		}
		for _, txt := range texts {
			for _, bad := range forbidden {
				if strings.Contains(txt, bad) {
					t.Errorf("Finding %s leaked %q in %q", f.ID, bad, txt)
				}
			}
		}
	}
}
