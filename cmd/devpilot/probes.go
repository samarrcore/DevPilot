package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"devpilot/internal/model"
	"devpilot/internal/probe"
	"devpilot/internal/security"
)

const maxProbeDetailRunes = 160

// Injectable probe function types allow CLI tests to substitute fake failing or panicking probes
// without modifying internal/probe/ or internal/rules/ during M5.
type (
	NodeProbeFunc       func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error)
	ToolProbeFunc       func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error)
	AndroidSDKProbeFunc func() (probe.AndroidSDKResult, error)
	WindowsEnvProbeFunc func() (probe.WindowsEnvResult, error)
)

// ProbeFuncs holds the probe functions invoked by the CLI preflight coordinator.
type ProbeFuncs struct {
	Node       NodeProbeFunc
	Npm        ToolProbeFunc
	Git        ToolProbeFunc
	Java       ToolProbeFunc
	Adb        ToolProbeFunc
	Gradle     ToolProbeFunc
	AndroidSDK AndroidSDKProbeFunc
	WindowsEnv WindowsEnvProbeFunc
}

// DefaultProbeFuncs returns the production probe wrappers around internal/probe.
func DefaultProbeFuncs() ProbeFuncs {
	return ProbeFuncs{
		Node: func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			res := probe.ProbeNode(ctx, execer)
			if strings.Contains(strings.ToLower(res.Error), "security violation") {
				return res, errors.New("probe blocked by security policy")
			}
			return res, nil
		},
		Npm:        wrapToolProbe(probe.ProbeNpm),
		Git:        wrapToolProbe(probe.ProbeGit),
		Java:       wrapToolProbe(probe.ProbeJava),
		Adb:        wrapToolProbe(probe.ProbeAdb),
		Gradle:     wrapToolProbe(probe.ProbeGradle),
		AndroidSDK: func() (probe.AndroidSDKResult, error) { return probe.ProbeAndroidSDK(), nil },
		WindowsEnv: func() (probe.WindowsEnvResult, error) { return probe.ReadWindowsEnvironment(), nil },
	}
}

func wrapToolProbe(fn func(context.Context, probe.Execer) probe.ToolResult) ToolProbeFunc {
	return func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		res := fn(ctx, execer)
		if strings.Contains(strings.ToLower(res.Error), "security violation") {
			return res, errors.New("probe blocked by security policy")
		}
		return res, nil
	}
}

func fillProbeDefaults(p ProbeFuncs) ProbeFuncs {
	def := DefaultProbeFuncs()
	if p.Node == nil {
		p.Node = def.Node
	}
	if p.Npm == nil {
		p.Npm = def.Npm
	}
	if p.Git == nil {
		p.Git = def.Git
	}
	if p.Java == nil {
		p.Java = def.Java
	}
	if p.Adb == nil {
		p.Adb = def.Adb
	}
	if p.Gradle == nil {
		p.Gradle = def.Gradle
	}
	if p.AndroidSDK == nil {
		p.AndroidSDK = def.AndroidSDK
	}
	if p.WindowsEnv == nil {
		p.WindowsEnv = def.WindowsEnv
	}
	return p
}

// runSafely executes a probe function with panic recovery and error normalization,
// degrading any panic or error into a Caution finding (M5 Criterion 6 Option A).
func runSafely[T any](probeName string, fn func() (T, error)) (res T, failed *model.Finding) {
	defer func() {
		if r := recover(); r != nil {
			f := buildProbeFailureFinding(probeName, "panic", fmt.Sprintf("probe panicked: %v", r))
			failed = &f
		}
	}()

	out, err := fn()
	if err != nil {
		failureType := classifyProbeFailure(err)
		f := buildProbeFailureFinding(probeName, failureType, err.Error())
		return res, &f
	}
	return out, nil
}

func classifyProbeFailure(err error) string {
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "security") ||
		strings.Contains(lower, "allowlist") ||
		strings.Contains(lower, "relative path") ||
		strings.Contains(lower, "not allowed") ||
		strings.Contains(lower, "blocked") {
		return "security_blocked"
	}
	return "probe_error"
}

func sanitizeProbeDetail(raw string) string {
	redacted := security.RedactString(raw)
	collapsed := strings.Join(strings.Fields(redacted), " ")
	if collapsed == "" {
		return "probe execution failed"
	}
	runes := []rune(collapsed)
	if len(runes) > maxProbeDetailRunes {
		return string(runes[:maxProbeDetailRunes-3]) + "..."
	}
	return collapsed
}

type probeFailureSpec struct {
	ID          string
	Title       string
	Category    model.Category
	ActionType  model.ActionType
	FixTitle    string
	Params      map[string]string
	Explanation string
	Verify      string
}

var probeFailureSpecs = map[string]probeFailureSpec{
	"node": {
		ID:          "PROBE-NODE-DEGRADED",
		Title:       "Node.js probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionInstallToolVersion,
		FixTitle:    "Verify or reinstall Node.js runtime",
		Params:      map[string]string{"tool": "node", "version": "lts"},
		Explanation: "The Node.js probe did not complete cleanly. Verify Node.js is installed and accessible on PATH.",
		Verify:      "node -v",
	},
	"npm": {
		ID:          "PROBE-NPM-DEGRADED",
		Title:       "npm probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionInstallToolVersion,
		FixTitle:    "Verify or reinstall Node.js and npm",
		Params:      map[string]string{"tool": "npm", "version": "lts"},
		Explanation: "The npm probe did not complete cleanly. Verify npm is installed and accessible on PATH.",
		Verify:      "npm -v",
	},
	"git": {
		ID:          "PROBE-GIT-DEGRADED",
		Title:       "Git probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionInstallToolVersion,
		FixTitle:    "Verify or reinstall Git",
		Params:      map[string]string{"tool": "git"},
		Explanation: "The Git probe did not complete cleanly. Verify Git is installed and accessible on PATH.",
		Verify:      "git --version",
	},
	"java": {
		ID:          "PROBE-JAVA-DEGRADED",
		Title:       "Java JDK probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionInstallToolVersion,
		FixTitle:    "Verify or install Java Development Kit",
		Params:      map[string]string{"tool": "java", "version": "17"},
		Explanation: "The Java probe did not complete cleanly. Verify JDK is installed and accessible on PATH.",
		Verify:      "java -version",
	},
	"adb": {
		ID:          "PROBE-ADB-DEGRADED",
		Title:       "ADB probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionSetEnvVar,
		FixTitle:    "Verify Android platform-tools on PATH",
		Params:      map[string]string{"variable": "PATH"},
		Explanation: "The ADB probe did not complete cleanly. Verify Android platform-tools are installed and on PATH.",
		Verify:      "adb version",
	},
	"gradle": {
		ID:          "PROBE-GRADLE-DEGRADED",
		Title:       "Gradle probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionInstallToolVersion,
		FixTitle:    "Verify or install Gradle",
		Params:      map[string]string{"tool": "gradle"},
		Explanation: "The Gradle probe did not complete cleanly. Verify Gradle or project wrapper configuration.",
		Verify:      "gradle -v",
	},
	"android_sdk": {
		ID:          "PROBE-ANDROID-SDK-DEGRADED",
		Title:       "Android SDK probe degraded; check skipped",
		Category:    model.CategoryTooling,
		ActionType:  model.ActionSetEnvVar,
		FixTitle:    "Verify ANDROID_HOME configuration",
		Params:      map[string]string{"variable": "ANDROID_HOME"},
		Explanation: "The Android SDK probe did not complete cleanly. Verify ANDROID_HOME points to a valid SDK directory.",
		Verify:      "adb version",
	},
	"windows_env": {
		ID:          "PROBE-WINDOWS-ENV-DEGRADED",
		Title:       "Windows environment probe degraded; check skipped",
		Category:    model.CategoryMachine,
		ActionType:  model.ActionSetEnvVar,
		FixTitle:    "Verify JAVA_HOME and PATH configuration",
		Params:      map[string]string{"variable": "PATH"},
		Explanation: "The Windows environment probe did not complete cleanly. Verify system environment and PowerShell policy.",
		Verify:      "java -version",
	},
}

func buildProbeFailureFinding(probeName, failureType, rawDetail string) model.Finding {
	spec, ok := probeFailureSpecs[probeName]
	if !ok {
		spec = probeFailureSpec{
			ID:          "PROBE-" + strings.ToUpper(probeName) + "-DEGRADED",
			Title:       fmt.Sprintf("%s probe degraded; check skipped", probeName),
			Category:    model.CategoryTooling,
			ActionType:  model.ActionSetEnvVar,
			FixTitle:    "Verify environment configuration",
			Params:      map[string]string{"variable": "PATH"},
			Explanation: "The probe did not complete cleanly. Verify your local environment setup.",
			Verify:      "node -v",
		}
	}

	params := make(map[string]string, len(spec.Params))
	for k, v := range spec.Params {
		params[k] = v
	}

	return model.Finding{
		ID:       spec.ID,
		Title:    spec.Title,
		Category: spec.Category,
		Severity: model.SeverityCaution,
		Evidence: []model.Evidence{
			{Key: "probe", Value: probeName, Source: "probe:" + probeName},
			{Key: "failure_type", Value: failureType, Source: "probe:" + probeName},
			{Key: "detail", Value: sanitizeProbeDetail(rawDetail), Source: "probe:" + probeName},
		},
		Fix: &model.Fix{
			ActionType:  spec.ActionType,
			Title:       spec.FixTitle,
			Params:      params,
			Explanation: spec.Explanation,
		},
		Risk:   model.RiskLow,
		Verify: spec.Verify,
	}
}

func filterFindingsForFailedProbes(findings []model.Finding, failed map[string]bool) []model.Finding {
	if len(failed) == 0 {
		return findings
	}
	filtered := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if findingTiedToFailedProbe(f, failed) {
			continue
		}
		filtered = append(filtered, f)
	}
	return filtered
}

func findingTiedToFailedProbe(f model.Finding, failed map[string]bool) bool {
	if strings.HasPrefix(f.ID, "PROBE-") {
		return false
	}
	for _, ev := range f.Evidence {
		if strings.HasPrefix(ev.Source, "probe:") {
			probeName := strings.TrimPrefix(ev.Source, "probe:")
			if failed[probeName] {
				return true
			}
		}
		if ev.Key == "condition_target" && failed[ev.Value] {
			return true
		}
	}

	switch {
	case failed["node"] && (strings.HasPrefix(f.ID, "RULE-NODE-") || strings.HasPrefix(f.ID, "RULE-MATRIX-NODE-")):
		return true
	case failed["npm"] && strings.HasPrefix(f.ID, "RULE-NPM-"):
		return true
	case failed["git"] && strings.HasPrefix(f.ID, "RULE-GIT-"):
		return true
	case failed["java"] && (strings.HasPrefix(f.ID, "RULE-JAVA-") || strings.HasPrefix(f.ID, "RULE-MATRIX-JAVA-") || strings.HasPrefix(f.ID, "RULE-MATRIX-JDK-")):
		return true
	case failed["adb"] && strings.HasPrefix(f.ID, "RULE-ADB-"):
		return true
	case failed["gradle"] && (strings.HasPrefix(f.ID, "RULE-GRADLE-") || strings.HasPrefix(f.ID, "RULE-MATRIX-GRADLE-")):
		return true
	case failed["android_sdk"] && strings.HasPrefix(f.ID, "RULE-ANDROID-"):
		return true
	case failed["windows_env"] && (strings.HasPrefix(f.ID, "RULE-WIN-") || strings.HasPrefix(f.ID, "RULE-JAVA-HOME-")):
		return true
	}
	return false
}
