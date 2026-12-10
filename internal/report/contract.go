package report

import (
	"os"
	"path/filepath"

	"devpilot/internal/model"
)

// ContractFixture builds a deterministic model.Report fixture containing
// Grounded, Caution, and Clear findings with typed fixes, evidence, risk,
// verify commands, and synthetic sensitive paths/tokens/control sequences so
// plain, JSON, and TUI renderers can be verified against one shared contract.
func ContractFixture(clock model.Clock) *model.Report {
	baseHome := os.Getenv("USERPROFILE")
	if baseHome == "" {
		baseHome = os.Getenv("HOME")
	}
	if baseHome == "" {
		baseHome = `C:\Users\contractpilot`
	}

	r := &model.Report{
		Timestamp: clock.Now(),
		TargetDir: filepath.Join(baseHome, "projects", "demo-app"),
		Findings: []model.Finding{
			{
				ID:       "CONTRACT-ANDROID-ENV",
				Title:    "ANDROID_HOME points into user profile\x1b]0;pwned\x07",
				Category: model.CategoryMachine,
				Severity: model.SeverityCaution,
				Evidence: []model.Evidence{
					{
						Key:    "ANDROID_HOME",
						Value:  filepath.Join(baseHome, "Android", "Sdk") + "\x00",
						Source: "probe:env",
					},
				},
				Fix: &model.Fix{
					ActionType: model.ActionSetEnvVar,
					Title:      "Set ANDROID_HOME",
					Params: map[string]string{
						"name":  "ANDROID_HOME",
						"path":  filepath.Join(baseHome, "Android", "Sdk"),
						"proxy": "https://dev:s3cr3t@proxy.local:8080",
					},
					Explanation: "Point ANDROID_HOME to a shared SDK path without password=hunter2_secret\x1b[33m.",
				},
				Risk:   model.RiskMedium,
				Verify: "adb version",
			},
			{
				ID:       "CONTRACT-GIT-OK",
				Title:    "Git CLI is flight-ready",
				Category: model.CategoryTooling,
				Severity: model.SeverityClear,
				Evidence: []model.Evidence{
					{
						Key:    "version",
						Value:  "2.45.0",
						Source: "probe:git",
					},
				},
				Risk:   model.RiskLow,
				Verify: "git --version",
			},
			{
				ID:       "CONTRACT-NODE-MISSING",
				Title:    "Node.js runtime missing (token ghp_1234567890abcdef1234567890abcdef)\x1b[31m",
				Category: model.CategoryTooling,
				Severity: model.SeverityGrounded,
				Evidence: []model.Evidence{
					{
						Key:    "binary_path",
						Value:  filepath.Join(baseHome, "bin", "node") + "\x1b[2J",
						Source: "probe:node",
					},
					{
						Key:    "auth_header",
						Value:  "Bearer secretTok99\x9b31m",
						Source: "probe:env",
					},
				},
				Fix: &model.Fix{
					ActionType: model.ActionInstallToolVersion,
					Title:      "Install Node.js LTS",
					Params: map[string]string{
						"tool":        "node",
						"version":     "20",
						"mirror_auth": "ghp_1234567890abcdef1234567890abcdef\x1b[0m",
					},
					Explanation: "Install Node.js 20 LTS; never embed npm_token=secret123456\x1b[31m in config.",
				},
				Risk:   model.RiskLow,
				Verify: "node -v",
			},
		},
	}
	r.ComputeSummary()
	return r
}
