package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"devpilot/internal/model"
)

func sampleReport() *model.Report {
	r := &model.Report{
		Timestamp: time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC),
		TargetDir: `C:\sample-repo`,
		Findings: []model.Finding{
			{
				ID:       "RULE-NODE-OK",
				Title:    "Node.js runtime is flight-ready",
				Category: model.CategoryTooling,
				Severity: model.SeverityClear,
				Evidence: []model.Evidence{
					{Key: "version", Value: "20.11.0", Source: "probe:node"},
				},
				Verify: "node -v",
			},
			{
				ID:       "RULE-NODE-MISSING",
				Title:    "Node.js runtime is not installed",
				Category: model.CategoryTooling,
				Severity: model.SeverityGrounded,
				Evidence: []model.Evidence{
					{Key: "status", Value: "missing", Source: "probe:node"},
				},
				Fix: &model.Fix{
					ActionType:  model.ActionInstallToolVersion,
					Title:       "Install Node.js",
					Params:      map[string]string{"tool": "node", "version": "lts"},
					Explanation: "Node.js is required to execute project tools.",
				},
				Risk:   model.RiskLow,
				Verify: "node -v",
			},
		},
	}
	r.ComputeSummary()
	return r
}

func TestRenderPlain(t *testing.T) {
	rep := sampleReport()
	var buf bytes.Buffer
	err := RenderPlain(&buf, rep)
	if err != nil {
		t.Fatalf("unexpected error rendering plain report: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "DevPilot Preflight Inspection Report") {
		t.Errorf("missing header in plain report")
	}
	// Verify Grounded comes before Clear in output
	groundedIdx := strings.Index(out, "[GROUNDED]")
	clearIdx := strings.Index(out, "[CLEAR]")
	if groundedIdx == -1 || clearIdx == -1 {
		t.Fatalf("missing badges in report output")
	}
	if groundedIdx > clearIdx {
		t.Errorf("expected Grounded blocker to appear before Clear finding")
	}
}

func TestRenderJSON(t *testing.T) {
	rep := sampleReport()
	var buf bytes.Buffer
	err := RenderJSON(&buf, rep)
	if err != nil {
		t.Fatalf("unexpected error rendering json report: %v", err)
	}

	var parsed model.Report
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to unmarshal JSON output: %v", err)
	}
	if parsed.Summary.Grounded != 1 || parsed.Summary.Clear != 1 {
		t.Fatalf("expected 1 Grounded and 1 Clear, got %d and %d", parsed.Summary.Grounded, parsed.Summary.Clear)
	}
}

func assertNoControlChars(t *testing.T, s string) {
	t.Helper()
	if strings.ContainsRune(s, 0x1b) {
		t.Fatalf("output contains ESC (\\x1b): %q", s)
	}
	for _, bad := range []byte{'\r', 0x00, 0x07, 0x7f} {
		if strings.IndexByte(s, bad) >= 0 {
			t.Fatalf("output contains unsafe control byte 0x%02X: %q", bad, s)
		}
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if s[i] >= 0x80 && s[i] <= 0x9F {
				t.Fatalf("output contains raw C1 byte 0x%02X: %q", s[i], s)
			}
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9F {
			t.Fatalf("output contains C1 rune U+%04X: %q", r, s)
		}
		i += size
	}
}

func TestContractFixture_PlainAndJSON(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\contractpilot`)
	t.Setenv("HOME", "/home/contractpilot")
	t.Setenv("LOCALAPPDATA", `C:\Users\contractpilot\AppData\Local`)
	t.Setenv("APPDATA", `C:\Users\contractpilot\AppData\Roaming`)
	t.Setenv("USERNAME", "contractpilot")
	t.Setenv("COMPUTERNAME", "CONTRACT-BOX-01")

	fixedTime := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	clock := model.Clock(func() time.Time { return fixedTime })

	rep := ContractFixture(clock)
	if !rep.Timestamp.Equal(fixedTime) {
		t.Fatalf("expected deterministic timestamp %v, got %v", fixedTime, rep.Timestamp)
	}
	if rep.Summary.Total != 3 || rep.Summary.Grounded != 1 || rep.Summary.Caution != 1 || rep.Summary.Clear != 1 {
		t.Fatalf("unexpected contract summary: %+v", rep.Summary)
	}

	var plainBuf bytes.Buffer
	if err := RenderPlain(&plainBuf, rep); err != nil {
		t.Fatalf("RenderPlain failed: %v", err)
	}
	plainOut := plainBuf.String()
	assertNoControlChars(t, plainOut)

	var jsonBuf bytes.Buffer
	if err := RenderJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	jsonOut := jsonBuf.String()
	assertNoControlChars(t, jsonOut)

	// Ensure JSON does not encode escaped ANSI/NUL sequences either.
	for _, escaped := range []string{`\u001b`, `\u0000`, `\u0007`, `\u009b`, `\u009d`} {
		if strings.Contains(strings.ToLower(jsonOut), escaped) {
			t.Fatalf("JSON output contains escaped control sequence %s: %s", escaped, jsonOut)
		}
	}

	var parsed model.Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to unmarshal RenderJSON output: %v", err)
	}

	if !parsed.Timestamp.Equal(fixedTime) {
		t.Fatalf("JSON timestamp mismatch: got %v, want %v", parsed.Timestamp, fixedTime)
	}
	wantTarget := filepath.Join("~", "projects", "demo-app")
	if parsed.TargetDir != wantTarget {
		t.Fatalf("JSON TargetDir = %q, want %q", parsed.TargetDir, wantTarget)
	}
	if parsed.Summary.Total != 3 || parsed.Summary.Grounded != 1 || parsed.Summary.Caution != 1 || parsed.Summary.Clear != 1 {
		t.Fatalf("JSON summary mismatch: %+v", parsed.Summary)
	}

	// Verify deterministic timestamp and ASCII-only chrome in plain output.
	for _, want := range []string{
		"DevPilot Preflight Inspection Report",
		"Target: " + wantTarget,
		"Time:   2026-12-10 15:30:00 UTC",
		"    - binary_path:",
		"Summary: 3 Total | 1 Grounded | 1 Caution | 1 Clear",
	} {
		if !strings.Contains(plainOut, want) {
			t.Fatalf("plain output missing %q:\n%s", want, plainOut)
		}
	}
	if strings.ContainsAny(plainOut, "✈•") {
		t.Fatalf("plain output must use ASCII-safe header/bullets, got:\n%s", plainOut)
	}

	// Verify Grounded -> Caution -> Clear ordering in plain output.
	groundedIdx := strings.Index(plainOut, "[GROUNDED]")
	cautionIdx := strings.Index(plainOut, "[CAUTION]")
	clearIdx := strings.Index(plainOut, "[CLEAR]")
	if groundedIdx == -1 || cautionIdx == -1 || clearIdx == -1 {
		t.Fatalf("missing severity badges in plain output:\n%s", plainOut)
	}
	if !(groundedIdx < cautionIdx && cautionIdx < clearIdx) {
		t.Fatalf("expected Grounded < Caution < Clear order, got indices %d, %d, %d", groundedIdx, cautionIdx, clearIdx)
	}

	// Verify shared contract fields match across sanitized JSON and plain output.
	byID := make(map[string]model.Finding, len(parsed.Findings))
	for _, f := range parsed.Findings {
		byID[f.ID] = f
	}
	for _, id := range []string{"CONTRACT-NODE-MISSING", "CONTRACT-ANDROID-ENV", "CONTRACT-GIT-OK"} {
		f, ok := byID[id]
		if !ok {
			t.Fatalf("JSON missing finding %s", id)
		}
		if !strings.Contains(plainOut, f.ID) {
			t.Fatalf("plain output missing finding ID %s", f.ID)
		}
		if !strings.Contains(plainOut, f.Title) {
			t.Fatalf("plain output missing sanitized title %q for %s", f.Title, f.ID)
		}
		if !strings.Contains(plainOut, f.Verify) {
			t.Fatalf("plain output missing verify %q for %s", f.Verify, f.ID)
		}
		if f.Risk != "" && !strings.Contains(plainOut, strings.ToUpper(string(f.Risk))) {
			t.Fatalf("plain output missing risk %q for %s", f.Risk, f.ID)
		}
		for _, ev := range f.Evidence {
			if !strings.Contains(plainOut, ev.Key+": "+ev.Value) {
				t.Fatalf("plain output missing evidence %q: %q for %s", ev.Key, ev.Value, f.ID)
			}
		}
		if f.Fix != nil {
			if !strings.Contains(plainOut, string(f.Fix.ActionType)) {
				t.Fatalf("plain output missing fix action %q for %s", f.Fix.ActionType, f.ID)
			}
			if !strings.Contains(plainOut, f.Fix.Explanation) {
				t.Fatalf("plain output missing fix explanation %q for %s", f.Fix.Explanation, f.ID)
			}
			for k, v := range f.Fix.Params {
				if !strings.Contains(plainOut, k+"="+v) {
					t.Fatalf("plain output missing fix param %s=%s for %s", k, v, f.ID)
				}
			}
		}
	}

	// Verify zero PII/secret/control leaks in both outputs.
	for name, out := range map[string]string{"plain": plainOut, "json": jsonOut} {
		lower := strings.ToLower(out)
		for _, leaked := range []string{
			"contractpilot",
			"contract-box-01",
			"ghp_",
			"secrettok99",
			"secret123456",
			"hunter2_secret",
			"s3cr3t",
			"pwned",
		} {
			if strings.Contains(lower, leaked) {
				t.Fatalf("%s output leaked %q:\n%s", name, leaked, out)
			}
		}
	}
}

func TestRender_NilInputs(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderPlain(&buf, nil); err == nil {
		t.Fatal("expected RenderPlain(buf, nil) to return an error")
	}
	if err := RenderJSON(&buf, nil); err == nil {
		t.Fatal("expected RenderJSON(buf, nil) to return an error")
	}
	rep := sampleReport()
	if err := RenderPlain(nil, rep); err == nil {
		t.Fatal("expected RenderPlain(nil, rep) to return an error")
	}
	if err := RenderJSON(nil, rep); err == nil {
		t.Fatal("expected RenderJSON(nil, rep) to return an error")
	}
}
