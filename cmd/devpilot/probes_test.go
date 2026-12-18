package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"devpilot/internal/model"
	"devpilot/internal/probe"
)

func createRNFixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	pkg := `{"name":"rn-filter-test","version":"1.0.0","dependencies":{"react-native":"0.76.0"}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600); err != nil {
		t.Fatalf("write package.json: %v", err)
	}
	return dir
}

func runPreflightJSON(t *testing.T, dir string, probes ProbeFuncs) (int, model.Report) {
	t.Helper()
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, probes)
	code := runCLI([]string{"preflight", "--json", "--dir", dir}, deps)
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("failed to unmarshal JSON (exit=%d): %v\nstdout=%s\nstderr=%s", code, err, out.String(), errBuf.String())
	}
	return code, rep
}

func hasFindingID(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestCLI_RNGradleMissingSurvivesOnlyWhenGradleNotFailed(t *testing.T) {
	dir := createRNFixtureDir(t)

	// Case 1: gradle probe fails (FailureType set + error) -> RULE-RN-GRADLE-MISSING is filtered, PROBE-GRADLE-DEGRADED is emitted.
	probesFailed := healthyProbeFuncs()
	probesFailed.Gradle = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{Name: "gradle", Found: false, FailureType: "timeout"}, context.DeadlineExceeded
	}
	_, repFailed := runPreflightJSON(t, dir, probesFailed)
	if hasFindingID(repFailed.Findings, "RULE-RN-GRADLE-MISSING") {
		t.Fatalf("expected RULE-RN-GRADLE-MISSING to be dropped when gradle probe failed; got findings: %+v", repFailed.Findings)
	}
	if !hasFindingID(repFailed.Findings, "PROBE-GRADLE-DEGRADED") {
		t.Fatalf("expected PROBE-GRADLE-DEGRADED when gradle probe failed; got findings: %+v", repFailed.Findings)
	}

	// Case 2: gradle probe succeeds with genuine miss (Found=false, FailureType="") -> RULE-RN-GRADLE-MISSING survives.
	probesMissing := healthyProbeFuncs()
	probesMissing.Gradle = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{Name: "gradle", Found: false, Error: "not found"}, nil
	}
	_, repMissing := runPreflightJSON(t, dir, probesMissing)
	if !hasFindingID(repMissing.Findings, "RULE-RN-GRADLE-MISSING") {
		t.Fatalf("expected RULE-RN-GRADLE-MISSING to survive when gradle probe did not fail; got findings: %+v", repMissing.Findings)
	}
}

func TestCLI_RNGradleOKSurvivesWhenGradleReady(t *testing.T) {
	dir := createRNFixtureDir(t)

	probes := healthyProbeFuncs()
	probes.Gradle = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{Name: "gradle", Found: true, Version: "8.8", Path: `~\gradle\bin\gradle`}, nil
	}

	code, rep := runPreflightJSON(t, dir, probes)
	if code != 0 {
		t.Fatalf("expected exit 0 for healthy RN gradle, got %d", code)
	}
	if !hasFindingID(rep.Findings, "RULE-RN-GRADLE-OK") {
		t.Fatalf("expected RULE-RN-GRADLE-OK to survive when gradle is ready; got findings: %+v", rep.Findings)
	}
}
