package tui

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"devpilot/internal/model"
	"devpilot/internal/report"
)

var ansiEscapeRegex = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSIForContract(s string) string {
	return ansiEscapeRegex.ReplaceAllString(s, "")
}

func TestSharedContract_TUI_Plain_JSON(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\contractpilot`)
	t.Setenv("HOME", "/home/contractpilot")
	t.Setenv("LOCALAPPDATA", `C:\Users\contractpilot\AppData\Local`)
	t.Setenv("APPDATA", `C:\Users\contractpilot\AppData\Roaming`)
	t.Setenv("USERNAME", "contractpilot")
	t.Setenv("COMPUTERNAME", "CONTRACT-BOX-01")

	fixedClock := model.Clock(func() time.Time {
		return time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	})
	fixture := report.ContractFixture(fixedClock)

	var plainBuf, jsonBuf, tuiNoColorBuf, tuiColorBuf bytes.Buffer
	if err := report.RenderPlain(&plainBuf, fixture); err != nil {
		t.Fatalf("RenderPlain failed: %v", err)
	}
	if err := report.RenderJSON(&jsonBuf, fixture); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	if err := RenderStatic(&tuiNoColorBuf, fixture, RenderOptions{NoColor: true, Clock: fixedClock}); err != nil {
		t.Fatalf("RenderStatic(NoColor=true) failed: %v", err)
	}
	if err := RenderStatic(&tuiColorBuf, fixture, RenderOptions{NoColor: false, Clock: fixedClock}); err != nil {
		t.Fatalf("RenderStatic(NoColor=false) failed: %v", err)
	}

	var parsed model.Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if parsed.Summary.Total != 3 || parsed.Summary.Grounded != 1 || parsed.Summary.Caution != 1 || parsed.Summary.Clear != 1 {
		t.Fatalf("unexpected JSON summary: %+v", parsed.Summary)
	}

	plainOut := plainBuf.String()
	tuiNoColorText := stripANSIForContract(tuiNoColorBuf.String())
	tuiColorText := stripANSIForContract(tuiColorBuf.String())

	targets := map[string]string{
		"plain":         plainOut,
		"tui(no-color)": tuiNoColorText,
		"tui(color)":    tuiColorText,
	}

	expectedIDs := []string{"CONTRACT-NODE-MISSING", "CONTRACT-ANDROID-ENV", "CONTRACT-GIT-OK"}
	byID := make(map[string]model.Finding, len(parsed.Findings))
	for _, f := range parsed.Findings {
		byID[f.ID] = f
	}

	for _, id := range expectedIDs {
		f, ok := byID[id]
		if !ok {
			t.Fatalf("JSON missing expected finding ID %q", id)
		}
		for name, text := range targets {
			for _, want := range []string{
				f.ID,
				strings.ToUpper(string(f.Severity)),
				f.Title,
				f.Verify,
			} {
				if !strings.Contains(text, want) {
					t.Fatalf("%s missing %q for %s:\n%s", name, want, id, text)
				}
			}
			if f.Risk != "" && !strings.Contains(text, strings.ToUpper(string(f.Risk))) {
				t.Fatalf("%s missing risk %q for %s", name, f.Risk, id)
			}
			for _, ev := range f.Evidence {
				if !strings.Contains(text, ev.Key+": "+ev.Value) {
					t.Fatalf("%s missing evidence %q: %q for %s:\n%s", name, ev.Key, ev.Value, id, text)
				}
			}
			if f.Fix != nil {
				if !strings.Contains(text, string(f.Fix.ActionType)) {
					t.Fatalf("%s missing fix action %q for %s", name, f.Fix.ActionType, id)
				}
				if !strings.Contains(text, f.Fix.Explanation) {
					t.Fatalf("%s missing fix explanation %q for %s", name, f.Fix.Explanation, id)
				}
				for k, v := range f.Fix.Params {
					if !strings.Contains(text, k+"="+v) {
						t.Fatalf("%s missing fix param %s=%s for %s", name, k, v, id)
					}
				}
			}
		}
	}

	const wantSummary = "Summary: 3 Total | 1 Grounded | 1 Caution | 1 Clear"
	for name, text := range targets {
		if !strings.Contains(text, wantSummary) {
			t.Fatalf("%s missing summary %q:\n%s", name, wantSummary, text)
		}
	}
}

func TestContract_FindingOrderIdenticalAcrossOutputs(t *testing.T) {
	fixedClock := model.Clock(func() time.Time {
		return time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	})

	// Deliberately scrambled input order across severities and IDs.
	scrambled := &model.Report{
		Timestamp: fixedClock.Now(),
		TargetDir: `C:\projects\sample`,
		Findings: []model.Finding{
			{ID: "RULE-Z-CLEAR", Title: "Z clear", Category: model.CategoryTooling, Severity: model.SeverityClear, Verify: "git --version"},
			{ID: "RULE-B-CAUTION", Title: "B caution", Category: model.CategoryMachine, Severity: model.SeverityCaution, Verify: "java -version"},
			{ID: "RULE-Z-GROUNDED", Title: "Z grounded", Category: model.CategoryTooling, Severity: model.SeverityGrounded, Verify: "node -v"},
			{ID: "RULE-A-CLEAR", Title: "A clear", Category: model.CategoryTooling, Severity: model.SeverityClear, Verify: "npm -v"},
			{ID: "RULE-A-GROUNDED", Title: "A grounded", Category: model.CategoryTooling, Severity: model.SeverityGrounded, Verify: "adb version"},
			{ID: "RULE-A-CAUTION", Title: "A caution", Category: model.CategoryMachine, Severity: model.SeverityCaution, Verify: "gradle -v"},
		},
	}
	scrambled.ComputeSummary()

	wantOrder := []string{
		"RULE-A-GROUNDED",
		"RULE-Z-GROUNDED",
		"RULE-A-CAUTION",
		"RULE-B-CAUTION",
		"RULE-A-CLEAR",
		"RULE-Z-CLEAR",
	}

	var plainBuf, jsonBuf, tuiBuf bytes.Buffer
	if err := report.RenderPlain(&plainBuf, scrambled); err != nil {
		t.Fatalf("RenderPlain failed: %v", err)
	}
	if err := report.RenderJSON(&jsonBuf, scrambled); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	if err := RenderStatic(&tuiBuf, scrambled, RenderOptions{NoColor: true, Clock: fixedClock}); err != nil {
		t.Fatalf("RenderStatic failed: %v", err)
	}

	// 1. JSON order
	var parsed model.Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	jsonOrder := make([]string, len(parsed.Findings))
	for i, f := range parsed.Findings {
		jsonOrder[i] = f.ID
	}

	// 2. Plain and TUI order extracted from rendered byte offsets
	idPattern := regexp.MustCompile(`RULE-[ABZ]-(?:GROUNDED|CAUTION|CLEAR)`)
	plainOrder := idPattern.FindAllString(plainBuf.String(), -1)
	tuiOrder := idPattern.FindAllString(stripANSIForContract(tuiBuf.String()), -1)

	for name, got := range map[string][]string{
		"json":  jsonOrder,
		"plain": plainOrder,
		"tui":   tuiOrder,
	} {
		if len(got) != len(wantOrder) {
			t.Fatalf("%s order length = %d, want %d: %v", name, len(got), len(wantOrder), got)
		}
		for i := range wantOrder {
			if got[i] != wantOrder[i] {
				t.Fatalf("%s order[%d] = %q, want %q (full=%v)", name, i, got[i], wantOrder[i], got)
			}
		}
	}
}
