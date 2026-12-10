package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"devpilot/internal/model"
	"devpilot/internal/probe"
	"devpilot/internal/report"
	"devpilot/internal/security"
)

func assertCLIOutputNoControls(t *testing.T, label, s string) {
	t.Helper()

	if strings.ContainsRune(s, 0x1b) {
		t.Fatalf("%s contains ESC (\\x1b):\n%s", label, s)
	}
	for _, bad := range []byte{'\r', 0x00, 0x07, 0x7f} {
		if strings.IndexByte(s, bad) >= 0 {
			t.Fatalf("%s contains unsafe control byte 0x%02X:\n%s", label, bad, s)
		}
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b := s[i]
			if b >= 0x80 && b <= 0x9F {
				t.Fatalf("%s contains raw C1 control byte 0x%02X at offset %d", label, b, i)
			}
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9F {
			t.Fatalf("%s contains C1 control rune U+%04X at offset %d", label, r, i)
		}
		i += size
	}
	if err := security.ValidateNoColorOutput(s); err != nil {
		t.Fatalf("%s failed ValidateNoColorOutput: %v", label, err)
	}
	for _, esc := range []string{`\u001b`, `\u0000`, `\u0007`, `\u000d`, `\u009b`, `\u009d`} {
		if strings.Contains(strings.ToLower(s), esc) {
			t.Fatalf("%s contains JSON-escaped control %s:\n%s", label, esc, s)
		}
	}
}

func TestMode_NoEnvVarValuesLeakedInAnyMode(t *testing.T) {
	dir := t.TempDir()

	sentinels := map[string]string{
		"NO_COLOR":       "SECRET_NOCOLOR_VAL",
		"CI":             "SECRET_CI_VAL",
		"GITHUB_ACTIONS": "SECRET_GHA_VAL",
		"TF_BUILD":       "SECRET_TFB_VAL",
		"TERM":           "xterm-256color-SECRET_TERM_VAL",
		"JAVA_HOME":      `C:\Users\secretdev\jdk_secret_val`,
		"ANDROID_HOME":   `C:\Users\secretdev\sdk_secret_val`,
		"PATH":           `C:\Users\secretdev\secret_path_entry;C:\Windows\System32`,
	}

	modes := []struct {
		name  string
		args  []string
		isTTY bool
		ciOn  bool
	}{
		{name: "plain_flag", args: []string{"preflight", "--plain", "--dir", dir}, isTTY: false, ciOn: false},
		{name: "json_flag", args: []string{"preflight", "--json", "--dir", dir}, isTTY: false, ciOn: false},
		{name: "tty_simulated_nocolor", args: []string{"preflight", "--dir", dir}, isTTY: true, ciOn: false},
		{name: "tty_with_ci_fallback", args: []string{"preflight", "--dir", dir}, isTTY: true, ciOn: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			deps := testDeps(&out, &errBuf, healthyProbeFuncs())
			deps.IsTTY = func() bool { return mode.isTTY }
			deps.Getenv = func(k string) string {
				if !mode.ciOn && (k == "CI" || k == "GITHUB_ACTIONS" || k == "TF_BUILD") {
					return ""
				}
				return sentinels[k]
			}
			deps.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
				if !noColor {
					return errors.New("expected noColor=true when NO_COLOR sentinel is non-empty")
				}
				return report.RenderPlain(w, r)
			}

			code := runCLI(mode.args, deps)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d (stderr: %s)", code, errBuf.String())
			}

			combined := out.String() + "\n" + errBuf.String()
			assertCLIOutputNoControls(t, mode.name, combined)

			for envName, sentinelVal := range sentinels {
				if sentinelVal == "" {
					continue
				}
				if strings.Contains(combined, sentinelVal) {
					t.Fatalf("%s leaked env var %s value %q in output:\n%s", mode.name, envName, sentinelVal, combined)
				}
			}
			for _, fragment := range []string{"secretdev", "jdk_secret_val", "sdk_secret_val", "secret_path_entry"} {
				if strings.Contains(strings.ToLower(combined), fragment) {
					t.Fatalf("%s leaked env fragment %q:\n%s", mode.name, fragment, combined)
				}
			}
		})
	}
}

func TestCLI_StderrErrorsAndFlagParseRedacted(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\secretdev`)
	t.Setenv("USERNAME", "secretdev")
	t.Setenv("COMPUTERNAME", "PILOT-BOX-99")

	t.Run("invalid_dir_redacts_username_and_escapes", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		badDir := "C:\\Users\\secretdev\\missing_\x1b[31m\xc2\x9b31m"
		code := runCLI([]string{"preflight", "--dir", badDir}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		errOut := errBuf.String()
		assertCLIOutputNoControls(t, "invalid_dir/stderr", errOut)
		if strings.Contains(strings.ToLower(errOut), "secretdev") {
			t.Fatalf("stderr leaked username: %q", errOut)
		}
	})

	t.Run("invalid_flag_and_value_redacted", func(t *testing.T) {
		for _, args := range [][]string{
			{"preflight", "--bad=ghp_1234567890abcdef1234567890abcdef"},
			{"preflight", "--json=ghp_1234567890abcdef1234567890abcdef"},
			{"preflight", "--ghp_1234567890abcdef1234567890abcdef"},
		} {
			var out, errBuf bytes.Buffer
			deps := testDeps(&out, &errBuf, healthyProbeFuncs())
			code := runCLI(args, deps)
			if code != 2 {
				t.Fatalf("args=%v: expected exit 2, got %d", args, code)
			}
			errOut := errBuf.String()
			assertCLIOutputNoControls(t, "invalid_flag/stderr", errOut)
			if strings.Contains(errOut, "ghp_") {
				t.Fatalf("args=%v: stderr leaked GitHub token: %q", args, errOut)
			}
		}
	})

	t.Run("unknown_command_strips_osc_and_exits_2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI([]string{"badcmd\x1b]0;pwn\x07\xc2\x9b31m"}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		errOut := errBuf.String()
		assertCLIOutputNoControls(t, "unknown_cmd/stderr", errOut)
		if strings.Contains(strings.ToLower(errOut), "pwn") {
			t.Fatalf("stderr leaked OSC payload: %q", errOut)
		}
	})

	t.Run("project_custom_rules_symlink_or_traversal_error_redacted", func(t *testing.T) {
		base := t.TempDir()
		repoDir := filepath.Join(base, "Users", "secretdev", "repo")
		agentsDir := filepath.Join(repoDir, ".agents")
		if err := os.MkdirAll(agentsDir, 0755); err != nil {
			t.Fatalf("mkdir .agents: %v", err)
		}
		outsideDir := filepath.Join(base, "outside-rules")
		if err := os.MkdirAll(outsideDir, 0755); err != nil {
			t.Fatalf("mkdir outside: %v", err)
		}

		rulesLink := filepath.Join(agentsDir, "rules")
		if err := os.Symlink(outsideDir, rulesLink); err != nil {
			// On Windows hosts without symlink privilege, trigger a LoadProjectRules error
			// by creating .agents/rules as a regular file instead of a directory.
			if writeErr := os.WriteFile(rulesLink, []byte("not-a-dir"), 0644); writeErr != nil {
				t.Fatalf("create .agents/rules fallback file: %v (symlink err: %v)", writeErr, err)
			}
		}

		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, healthyProbeFuncs())
		code := runCLI([]string{"preflight", "--plain", "--dir", repoDir}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0 with custom rules warning, got %d (stderr: %s)", code, errBuf.String())
		}
		errOut := errBuf.String()
		if !strings.Contains(errOut, "Warning: failed to load project custom rules") {
			t.Fatalf("expected LoadProjectRules warning on stderr, got %q", errOut)
		}
		assertCLIOutputNoControls(t, "custom_rules/stderr", errOut)
		if strings.Contains(strings.ToLower(errOut), "secretdev") {
			t.Fatalf("stderr leaked username from rules path: %q", errOut)
		}
	})
}

func TestCLI_InjectedFailingProbeSanitizesSecretsAndStack(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\secretdev`)
	t.Setenv("USERNAME", "secretdev")
	t.Setenv("COMPUTERNAME", "PILOT-BOX-99")

	dir := t.TempDir()

	makeFailingProbes := func() ProbeFuncs {
		probes := healthyProbeFuncs()
		probes.Node = func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			return probe.NodeResult{}, errors.New(
				"PATH=C:\\Users\\secretdev\\bin;C:\\Windows\\System32 failed with Bearer mySecretBearerToken99 on PILOT-BOX-99 \x1b[31mRED\x1b[0m",
			)
		}
		probes.Git = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
			panic("crash at C:\\Users\\secretdev\\app token=secret_panic_token Bearer panicSecretTok99 \x1b]0;pwn\x07")
		}
		return probes
	}

	for _, modeFlag := range []string{"--json", "--plain"} {
		t.Run("mode_"+strings.TrimPrefix(modeFlag, "--"), func(t *testing.T) {
			var out, errBuf bytes.Buffer
			deps := testDeps(&out, &errBuf, makeFailingProbes())
			deps.Clock = func() time.Time { return time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC) }

			code := runCLI([]string{"preflight", modeFlag, "--dir", dir}, deps)
			if code != 0 {
				t.Fatalf("expected exit 0 on degraded probes, got %d\nstdout=%s\nstderr=%s",
					code, out.String(), errBuf.String())
			}

			stdout := out.String()
			stderr := errBuf.String()
			assertCLIOutputNoControls(t, modeFlag+"/stdout", stdout)
			assertCLIOutputNoControls(t, modeFlag+"/stderr", stderr)

			combinedLower := strings.ToLower(stdout + "\n" + stderr)
			for _, leaked := range []string{
				"secretdev",
				"pilot-box-99",
				"mysecretbearertoken99",
				"secret_panic_token",
				"panicsecrettok99",
				"goroutine ",
				"runtime/debug",
				"pwn",
			} {
				if strings.Contains(combinedLower, leaked) {
					t.Fatalf("%s leaked %q:\nstdout=%s\nstderr=%s", modeFlag, leaked, stdout, stderr)
				}
			}

			if modeFlag == "--json" {
				var rep model.Report
				if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
					t.Fatalf("invalid JSON: %v", err)
				}
				if rep.Summary.Grounded != 0 || rep.Summary.Caution < 2 {
					t.Fatalf("expected Grounded==0 and Caution>=2, got %+v", rep.Summary)
				}
				seen := map[string]bool{}
				for _, f := range rep.Findings {
					if f.ID == "PROBE-NODE-DEGRADED" || f.ID == "PROBE-GIT-DEGRADED" {
						seen[f.ID] = true
						if f.Severity != model.SeverityCaution {
							t.Fatalf("%s expected Caution, got %q", f.ID, f.Severity)
						}
					}
				}
				if !seen["PROBE-NODE-DEGRADED"] || !seen["PROBE-GIT-DEGRADED"] {
					t.Fatalf("expected both degraded Caution findings, saw %+v", seen)
				}
			} else {
				if !strings.Contains(stdout, "[CAUTION]") || strings.Contains(stdout, "[GROUNDED]") {
					t.Fatalf("expected [CAUTION] and no [GROUNDED] in plain output:\n%s", stdout)
				}
				if !strings.Contains(stdout, "PROBE-NODE-DEGRADED") || !strings.Contains(stdout, "PROBE-GIT-DEGRADED") {
					t.Fatalf("expected degraded probe IDs in plain output:\n%s", stdout)
				}
			}
		})
	}
}

func TestNoUserProfilePathInAnyOutput(t *testing.T) {
	dir := t.TempDir()
	pkg := `{"name":"profile-path-fixture","engines":{"node":">=18.0.0"}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600); err != nil {
		t.Fatalf("failed to write package.json fixture: %v", err)
	}

	userProfile := os.Getenv("USERPROFILE")
	if userProfile == "" {
		userProfile = `C:\Users\profilepilot`
		t.Setenv("USERPROFILE", userProfile)
		t.Setenv("USERNAME", "profilepilot")
	}
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		localAppData = filepath.Join(userProfile, "AppData", "Local")
		t.Setenv("LOCALAPPDATA", localAppData)
	}
	appData := os.Getenv("APPDATA")
	if appData == "" {
		appData = filepath.Join(userProfile, "AppData", "Roaming")
		t.Setenv("APPDATA", appData)
	}

	// Verify the fixture or probe paths actually exercise a C:\Users\ path before redaction.
	probeNodePath := filepath.Join(userProfile, "tools", "node.exe")
	probeNpmPath := filepath.Join(appData, "npm", "npm.cmd")
	probeSDKPath := filepath.Join(localAppData, "Android", "Sdk")
	probeADBPath := filepath.Join(localAppData, "Android", "Sdk", "platform-tools", "adb.exe")

	probes := healthyProbeFuncs()
	probes.Node = func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
		return probe.NodeResult{
			Found:   true,
			Version: "20.11.0",
			Path:    probeNodePath,
		}, nil
	}
	probes.Npm = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{
			Name:    "npm",
			Found:   true,
			Version: "10.2.4",
			Path:    probeNpmPath,
		}, nil
	}
	probes.Adb = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{
			Name:    "adb",
			Found:   true,
			Version: "1.0.41",
			Path:    probeADBPath,
		}, nil
	}
	probes.AndroidSDK = func() (probe.AndroidSDKResult, error) {
		return probe.AndroidSDKResult{
			EnvSet:           true,
			EnvName:          "ANDROID_HOME",
			DirectoryExists:  true,
			HasPlatformTools: true,
			RedactedPath:     probeSDKPath,
		}, nil
	}
	probes.Java = func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		return probe.ToolResult{Name: "java", Found: true, Version: "17.0.10", Path: `~\jdk\bin\java.exe`}, nil
	}
	probes.WindowsEnv = func() (probe.WindowsEnvResult, error) {
		return probe.WindowsEnvResult{
			EffectivePSPolicy: "RemoteSigned",
			JavaHomeSet:       true,
			JavaHomeValid:     true,
			JavaHomeRedacted:  filepath.Join(userProfile, "jdk-17"),
		}, nil
	}

	modes := []struct {
		name  string
		args  []string
		isTTY bool
	}{
		{name: "plain", args: []string{"preflight", "--plain", "--dir", dir}, isTTY: false},
		{name: "json", args: []string{"preflight", "--json", "--dir", dir}, isTTY: false},
		{name: "tui", args: []string{"preflight", "--dir", dir}, isTTY: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			deps := testDeps(&out, &errBuf, probes)
			deps.IsTTY = func() bool { return mode.isTTY }
			deps.Getenv = func(k string) string {
				switch k {
				case "CI", "GITHUB_ACTIONS", "TF_BUILD", "TERM", "NO_COLOR":
					return ""
				default:
					return os.Getenv(k)
				}
			}

			code := runCLI(mode.args, deps)
			if code != 0 {
				t.Fatalf("%s expected exit 0, got %d (stderr: %s)", mode.name, code, errBuf.String())
			}

			combined := out.String() + "\n" + errBuf.String()
			lower := strings.ToLower(combined)
			if strings.Contains(lower, `c:\users\`) || strings.Contains(lower, `c:\\users\\`) {
				t.Fatalf("%s leaked user profile path (C:\\Users\\):\n%s", mode.name, combined)
			}
			if !strings.Contains(combined, `~\`) && !strings.Contains(combined, `~\\`) {
				t.Fatalf("%s expected redacted ~\\ user profile path in output:\n%s", mode.name, combined)
			}
		})
	}
}
