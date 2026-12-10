package tui

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"

	"devpilot/internal/model"
)

var literalSGRRegex = regexp.MustCompile(`\x1b\[([0-9;]*)m`)

func TestTUI_ImportBoundary(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("failed to read internal/tui directory: %v", err)
	}

	forbiddenPrefixes := []string{
		"devpilot/internal/probe",
		"devpilot/internal/infer",
		"devpilot/internal/rules",
	}

	fset := token.NewFileSet()
	checkedFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checkedFiles++
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("failed to parse %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbiddenPrefixes {
				if strings.HasPrefix(path, bad) {
					t.Fatalf("%s violates M5 model-only import boundary by importing %q", name, path)
				}
			}
		}
	}
	if checkedFiles == 0 {
		t.Fatal("expected at least one non-test Go file in internal/tui")
	}
}

func sampleTUIReport() *model.Report {
	r := &model.Report{
		Timestamp: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
		TargetDir: `~\projects\sample`,
		Findings: []model.Finding{
			{
				ID:       "RULE-GIT-OK",
				Title:    "Git is ready",
				Category: model.CategoryTooling,
				Severity: model.SeverityClear,
				Evidence: []model.Evidence{{Key: "version", Value: "2.45.0", Source: "probe:git"}},
				Verify:   "git --version",
			},
			{
				ID:       "RULE-ADB-WARN",
				Title:    "ADB missing from PATH",
				Category: model.CategoryTooling,
				Severity: model.SeverityCaution,
				Evidence: []model.Evidence{{Key: "status", Value: "missing", Source: "probe:adb"}},
				Fix: &model.Fix{
					ActionType:  model.ActionSetEnvVar,
					Title:       "Add platform-tools to PATH",
					Params:      map[string]string{"variable": "PATH"},
					Explanation: "Enables adb CLI.",
				},
				Risk:   model.RiskLow,
				Verify: "adb version",
			},
			{
				ID:       "RULE-NODE-MISSING",
				Title:    "Node.js runtime missing",
				Category: model.CategoryTooling,
				Severity: model.SeverityGrounded,
				Evidence: []model.Evidence{{Key: "status", Value: "missing", Source: "probe:node"}},
				Fix: &model.Fix{
					ActionType:  model.ActionInstallToolVersion,
					Title:       "Install Node.js LTS",
					Params:      map[string]string{"tool": "node", "version": "lts"},
					Explanation: "Required runtime.",
				},
				Risk:   model.RiskLow,
				Verify: "node -v",
			},
		},
	}
	r.ComputeSummary()
	return r
}

func TestRenderStatic_ColorAndNoColor_LiteralSpecRegex(t *testing.T) {
	rep := sampleTUIReport()

	var colorBuf bytes.Buffer
	if err := RenderStatic(&colorBuf, rep, RenderOptions{NoColor: false}); err != nil {
		t.Fatalf("RenderStatic(NoColor=false) failed: %v", err)
	}
	colorOut := colorBuf.String()
	if !hasForbiddenColorSGR(colorOut) {
		t.Fatalf("expected color SGR sequences when NoColor=false, got:\n%s", colorOut)
	}

	var noColorBuf bytes.Buffer
	if err := RenderStatic(&noColorBuf, rep, RenderOptions{NoColor: true}); err != nil {
		t.Fatalf("RenderStatic(NoColor=true) failed: %v", err)
	}
	noColorOut := noColorBuf.String()

	// Enforce M5.md Criterion 5 literal regex check: \x1b\[[0-9;]*m
	// Fail if any parameter is in 30-38, 40-48, 90-97, or 100-107.
	if hasForbiddenColorSGR(noColorOut) {
		t.Fatalf("NoColor=true emitted forbidden color SGR sequence:\n%q", noColorOut)
	}

	// Verify Grounded -> Caution -> Clear ordering.
	gIdx := strings.Index(noColorOut, "[GROUNDED]")
	cIdx := strings.Index(noColorOut, "[CAUTION]")
	okIdx := strings.Index(noColorOut, "[CLEAR]")
	if gIdx == -1 || cIdx == -1 || okIdx == -1 {
		t.Fatalf("missing severity badges in output:\n%s", noColorOut)
	}
	if !(gIdx < cIdx && cIdx < okIdx) {
		t.Fatalf("expected Grounded < Caution < Clear order, got %d, %d, %d", gIdx, cIdx, okIdx)
	}
}

func hasForbiddenColorSGR(s string) bool {
	matches := literalSGRRegex.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		if m[1] == "" {
			continue
		}
		for _, part := range strings.Split(m[1], ";") {
			if part == "" {
				continue
			}
			code, err := strconv.Atoi(part)
			if err != nil {
				continue
			}
			if (code >= 30 && code <= 38) ||
				(code >= 40 && code <= 48) ||
				(code >= 90 && code <= 97) ||
				(code >= 100 && code <= 107) {
				return true
			}
		}
	}
	return false
}

func TestRenderStatic_ConhostAndNarrowWidth(t *testing.T) {
	rep := sampleTUIReport()
	var buf bytes.Buffer
	err := RenderStatic(&buf, rep, RenderOptions{
		NoColor:   true,
		ASCIIOnly: true,
		Width:     52,
	})
	if err != nil {
		t.Fatalf("RenderStatic(ASCIIOnly=true, Width=52) failed: %v", err)
	}
	out := buf.String()

	// Verify ASCII border characters are used and box-drawing Unicode borders are absent.
	if !strings.Contains(out, "+---") || !strings.Contains(out, "|") {
		t.Fatalf("expected ASCII border in output:\n%s", out)
	}
	if strings.ContainsAny(out, "┌┐└┘─│✈•") {
		t.Fatalf("expected zero Unicode box/emoji characters under ASCIIOnly=true:\n%s", out)
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if w := lipgloss.Width(line); w > 52 {
			t.Fatalf("line exceeded Width=52 (got %d): %q", w, line)
		}
	}
}

func TestRenderStatic_DeterministicClockFallback(t *testing.T) {
	rep := sampleTUIReport()
	rep.Timestamp = time.Time{}

	fixed := time.Date(2026, 12, 10, 19, 15, 30, 0, time.UTC)
	var buf bytes.Buffer
	err := RenderStatic(&buf, rep, RenderOptions{
		NoColor: true,
		Clock:   func() time.Time { return fixed },
	})
	if err != nil {
		t.Fatalf("RenderStatic failed: %v", err)
	}
	if !strings.Contains(buf.String(), "2026-12-10 19:15:30 UTC") {
		t.Fatalf("expected injected clock timestamp in output:\n%s", buf.String())
	}
}

func TestRenderStatic_NilGuards(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderStatic(&buf, nil, RenderOptions{}); err == nil {
		t.Fatal("expected error for nil report")
	}
	if err := RenderStatic(nil, sampleTUIReport(), RenderOptions{}); err == nil {
		t.Fatal("expected error for nil writer")
	}
}
