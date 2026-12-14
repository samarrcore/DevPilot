package security

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"devpilot/internal/model"
)

func assertNoUnsafeControls(t *testing.T, got string) {
	t.Helper()
	if strings.ContainsRune(got, 0x1b) {
		t.Fatalf("output contains ESC (\\x1b): %q", got)
	}
	for _, bad := range []byte{'\r', 0x00, 0x07, 0x7f} {
		if strings.IndexByte(got, bad) >= 0 {
			t.Fatalf("output contains unsafe control byte 0x%02X: %q", bad, got)
		}
	}
	for i := 0; i < len(got); {
		r, size := utf8.DecodeRuneInString(got[i:])
		if r == utf8.RuneError && size == 1 {
			b := got[i]
			if b >= 0x80 && b <= 0x9F {
				t.Fatalf("output contains raw C1 control byte 0x%02X: %q", b, got)
			}
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9F {
			t.Fatalf("output contains C1 control rune U+%04X: %q", r, got)
		}
		i += size
	}
}

func TestRedactString_StripsANSI_CSI_OSC_C1_C0(t *testing.T) {
	input := strings.Join([]string{
		"\x1b[31mERROR\x1b[0m",
		"\x1b[2J\x1b[1A[CLEAR]",
		"\x1b]8;;https://evil.example\x07click\x1b]8;;\x07",
		"\x1b]0;pwned\x1b\\title",
		"\x1bP1;2|dcs\x1b\\",
		"\x1b_apc\x1b\\",
		"\x1b^pm\x1b\\",
		"\x1bXsos\x1b\\",
		"\x1b(Bcharset",
		"\x1bMesc2",
		"\x9b31mc1raw\x9b0m",
		"\xc2\x9b38:2::255:0:0mc1utf8\xc2\x9b0m",
		"\x9d0;pwned\x07c1osc",
		"\xc2\x85c1nel",
		"line1\r\nline2\rstray\x00nul\x07bel\x7fdel\tkeep",
		"utf8: ✈ • café",
		"trailing\x1b",
	}, " | ")

	got := RedactString(input)
	assertNoUnsafeControls(t, got)

	for _, want := range []string{
		"ERROR",
		"[CLEAR]",
		"click",
		"title",
		"charset",
		"esc2",
		"c1raw",
		"c1utf8",
		"c1osc",
		"c1nel",
		"line1\nline2 straynulbeldel\tkeep",
		"utf8: ✈ • café",
		"trailing",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q to remain intact in %q", want, got)
		}
	}

	for _, leaked := range []string{"https://evil.example", "pwned", "dcs", "apc", "pm", "sos"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("expected sequence payload %q to be stripped, got: %q", leaked, got)
		}
	}
}

func TestRedactString_HomeAndLocalAppDataAndTokens(t *testing.T) {
	t.Setenv("HOME", "/home/pilotuser")
	t.Setenv("LOCALAPPDATA", `C:\Users\PilotUser\AppData\Local`)
	t.Setenv("APPDATA", `C:\Users\PilotUser\AppData\Roaming`)
	t.Setenv("USERPROFILE", `C:\Users\PilotUser`)
	t.Setenv("USERNAME", "PilotUser")
	t.Setenv("COMPUTERNAME", "PILOT-BOX-99")

	samples := []string{
		"home=/home/pilotuser/.npmrc",
		`local=c:\users\pilotuser\appdata\local\Cache`,
		`roam=C:\Users\PilotUser\AppData\Roaming\npm`,
		"host=pilot-box-99 and PILOT-BOX-99.corp.local",
		"auth=Bearer shortTok99",
		"gh_pat=github_pat_11ABCDEFGH_1234567890abcdef1234567890",
		"gh_s=ghs_1234567890abcdef1234567890abcdef",
		"gh_u=ghu_1234567890abcdef1234567890abcdef",
		"gh_r=ghr_1234567890abcdef1234567890abcdef",
		"slack=xoxb-1234567890-abcdef1234",
		"aws=AKIAIOSFODNN7EXAMPLE",
		"gcp=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGtQe0",
		"npm=npm_1234567890abcdef",
		"openai=sk-proj1234567890abcdef123456",
		"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"proxy=https://dev:s3cr3t@proxy.local:8080",
		`kv1 token="my secret value"`,
		"kv2 api_key=raw_api_secret_123",
		"kv3 access_token='space access secret'",
		"kv4 refresh_token=rt_secret_999",
		"kv5 client_secret=cs_secret_888",
		`kv6 private_key="pk secret material"`,
		"kv7 npm_token=nt_secret_777",
		"kv8 password=hunter2_secret",
	}

	got := RedactString(strings.Join(samples, "\n"))
	lower := strings.ToLower(got)

	forbidden := []string{
		"pilotuser",
		"pilot-box-99",
		"shorttok99",
		"github_pat_",
		"ghs_",
		"ghu_",
		"ghr_",
		"xoxb-",
		"akiaiosfodnn7example",
		"aizasydagmwka4jsxz",
		"npm_1234567890abcdef",
		"sk-proj",
		"sflkxwrjsmekkf2qt4fwpmejf36pok6yjv",
		"s3cr3t",
		"my secret value",
		"raw_api_secret_123",
		"space access secret",
		"rt_secret_999",
		"cs_secret_888",
		"pk secret material",
		"nt_secret_777",
		"hunter2_secret",
	}
	for _, f := range forbidden {
		if strings.Contains(lower, f) {
			t.Fatalf("RedactString leaked %q in:\n%s", f, got)
		}
	}

	for _, marker := range []string{"~", "<host>", "<redacted-token>", "<redacted-secret>"} {
		if !strings.Contains(got, marker) {
			t.Fatalf("expected placeholder %q in:\n%s", marker, got)
		}
	}
}

func TestRedactPath_SeparatorBoundary(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\sam`)
	t.Setenv("HOME", "/home/sam")
	t.Setenv("LOCALAPPDATA", `C:\Users\sam\AppData\Local`)
	t.Setenv("APPDATA", `C:\Users\sam\AppData\Roaming`)
	t.Setenv("USERNAME", "sam")

	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "userprofile_with_subpath",
			in:   `C:\Users\sam\proj\app`,
			want: filepath.Join("~", `proj\app`),
		},
		{
			name: "userprofile_exact",
			in:   `C:\Users\sam`,
			want: "~",
		},
		// The generic user-segment rule redacts all user names; this test still guarantees replacePathPrefix never produces `~_other`.
		{
			name: "userprofile_sibling_must_not_match",
			in:   `C:\Users\sam_other\file`,
			want: `C:\Users\<redacted-user>\file`,
		},
		{
			name: "home_with_subpath",
			in:   "/home/sam/proj",
			want: filepath.Join("~", "proj"),
		},
		// The generic user-segment rule redacts all user names; this test still guarantees replacePathPrefix never produces `~_other`.
		{
			name: "home_sibling_must_not_match",
			in:   "/home/sam_other/file",
			want: "/home/<redacted-user>/file",
		},
		{
			name: "strips_control_sequences",
			in:   "\x1b[31mC:\\Users\\sam\\file\x1b[0m",
			want: filepath.Join("~", "file"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactPath(tc.in)
			if strings.Contains(got, "~_other") {
				t.Fatalf("RedactPath(%q) produced ~_other: %q", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("RedactPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	t.Run("localappdata_boundary_when_userprofile_differs", func(t *testing.T) {
		t.Setenv("USERPROFILE", `C:\Users\different`)
		t.Setenv("LOCALAPPDATA", `C:\Users\PilotUser\AppData\Local`)
		t.Setenv("USERNAME", "PilotUser")

		if got, want := RedactPath(`C:\Users\PilotUser\AppData\Local\Programs\node.exe`), filepath.Join("~", "AppData", "Local", `Programs\node.exe`); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		// Ensure boundary on LOCALAPPDATA: ...\AppData\Local_other should not match LOCALAPPDATA prefix.
		other := RedactPath(`C:\Users\PilotUser\AppData\Local_other\x`)
		if strings.Contains(strings.ToLower(other), "pilotuser") {
			t.Fatalf("leaked username in %q", other)
		}
		if strings.Contains(other, "~") {
			t.Fatalf("LOCALAPPDATA matched across non-separator boundary: %q", other)
		}
	})

	t.Run("case_insensitive_home_and_users_username", func(t *testing.T) {
		t.Setenv("USERPROFILE", `C:\Users\unrelated`)
		t.Setenv("HOME", "/home/unrelated")
		t.Setenv("LOCALAPPDATA", `C:\Users\unrelated\AppData\Local`)
		t.Setenv("APPDATA", `C:\Users\unrelated\AppData\Roaming`)
		t.Setenv("USERNAME", "AlexSmith")

		gotWin := RedactPath(`c:\users\alexsmith\repo`)
		if gotWin != `c:\users\<user>\repo` {
			t.Fatalf("gotWin = %q, want %q", gotWin, `c:\users\<user>\repo`)
		}
		gotNix := RedactPath(`/home/ALEXSMITH/repo`)
		if gotNix != `/home/<user>/repo` {
			t.Fatalf("gotNix = %q, want %q", gotNix, `/home/<user>/repo`)
		}
	})
}

func TestSanitizeReport_PreservesIDsAndRedactsContent(t *testing.T) {
	if SanitizeReport(nil) != nil {
		t.Fatal("SanitizeReport(nil) must return nil")
	}

	t.Run("short_reserved_hostnames_do_not_corrupt_ids_or_verify", func(t *testing.T) {
		for _, host := range []string{"node", "dev", "clear"} {
			t.Setenv("COMPUTERNAME", host)

			orig := &model.Report{
				Timestamp: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
				TargetDir: `C:\repo`,
				Findings: []model.Finding{
					{
						ID:       "RULE-NODE-OK",
						Title:    "Node dev check clear",
						Category: model.CategoryTooling,
						Severity: model.SeverityClear,
						Risk:     model.RiskLow,
						Verify:   "node -v",
						Evidence: []model.Evidence{
							{Key: "tool", Value: "node", Source: "probe:node"},
						},
						Fix: &model.Fix{
							ActionType:  model.ActionInstallToolVersion,
							Title:       "Install node dev",
							Explanation: "Use node 20",
							Params:      map[string]string{"tool": "node", "version": "20"},
						},
					},
				},
			}
			orig.ComputeSummary()

			got := SanitizeReport(orig)
			f := got.Findings[0]
			if f.ID != "RULE-NODE-OK" {
				t.Fatalf("host=%q corrupted ID: %q", host, f.ID)
			}
			if f.Verify != "node -v" {
				t.Fatalf("host=%q corrupted Verify: %q", host, f.Verify)
			}
			if f.Title != "Node dev check clear" {
				t.Fatalf("host=%q corrupted Title: %q", host, f.Title)
			}
			if f.Fix.Params["tool"] != "node" {
				t.Fatalf("host=%q corrupted Fix.Params: %#v", host, f.Fix.Params)
			}
		}
	})

	t.Run("deep_copy_and_full_sanitization", func(t *testing.T) {
		t.Setenv("USERPROFILE", `C:\Users\secretdev`)
		t.Setenv("HOME", "/home/secretdev")
		t.Setenv("LOCALAPPDATA", `C:\Users\secretdev\AppData\Local`)
		t.Setenv("USERNAME", "secretdev")
		t.Setenv("COMPUTERNAME", "PILOT-BOX-99")

		orig := &model.Report{
			Timestamp: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
			TargetDir: "\x1b[31mC:\\Users\\secretdev\\proj\x1b[0m",
			Findings: []model.Finding{
				{
					ID:       "\x1b[31mRULE-CUSTOM-01\x1b[0m\xc2\x9b31m",
					Title:    "Host PILOT-BOX-99 failed\x1b]8;;https://evil.example\x07click\x1b]8;;\x07 with ghp_1234567890abcdef1234567890abcdef",
					Category: model.Category("tooling\x07"),
					Severity: model.Severity("Grounded\x00\x1b[31m"),
					Risk:     model.RiskLevel("high\x1b[2J"),
					Verify:   "node -v && echo api_key=supersecret123\x1b[31m",
					Evidence: []model.Evidence{
						{
							Key:    "err\x1b[31m_key",
							Value:  "C:\\Users\\secretdev\\bin\\tool.exe on PILOT-BOX-99\r[CLEAR]",
							Source: "probe:node\x1b[1A",
						},
					},
					Fix: &model.Fix{
						ActionType:  model.ActionType("set_env_var\x1b[31m"),
						Title:       "Fix on PILOT-BOX-99\x00",
						Explanation: "Remove Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 from C:\\Users\\secretdev\\.npmrc",
						Params: map[string]string{
							"token\x1b[31m": "ghp_1234567890abcdef1234567890abcdef",
							"path":          `C:\Users\secretdev\AppData\Local\npm`,
						},
					},
				},
			},
		}
		orig.ComputeSummary()

		got := SanitizeReport(orig)
		if got == orig {
			t.Fatal("SanitizeReport must return a new Report pointer")
		}
		if got.TargetDir != filepath.Join("~", "proj") {
			t.Fatalf("unexpected TargetDir: %q", got.TargetDir)
		}

		f := got.Findings[0]
		if f.ID != "RULE-CUSTOM-01" {
			t.Fatalf("unexpected ID: %q", f.ID)
		}
		if f.Category != model.CategoryTooling || f.Severity != model.SeverityGrounded || f.Risk != model.RiskHigh {
			t.Fatalf("unexpected enums: cat=%q sev=%q risk=%q", f.Category, f.Severity, f.Risk)
		}
		if f.Fix.ActionType != model.ActionSetEnvVar {
			t.Fatalf("unexpected ActionType: %q", f.Fix.ActionType)
		}
		if !strings.HasPrefix(f.Verify, "node -v") || strings.Contains(f.Verify, "supersecret123") {
			t.Fatalf("unexpected Verify: %q", f.Verify)
		}

		// Verify all string fields are free of escapes and PII/secrets.
		fields := []string{
			got.TargetDir,
			f.ID,
			f.Title,
			string(f.Category),
			string(f.Severity),
			string(f.Risk),
			f.Verify,
			f.Evidence[0].Key,
			f.Evidence[0].Value,
			f.Evidence[0].Source,
			string(f.Fix.ActionType),
			f.Fix.Title,
			f.Fix.Explanation,
			f.Fix.Params["token"],
			f.Fix.Params["path"],
		}
		for idx, val := range fields {
			assertNoUnsafeControls(t, val)
			lower := strings.ToLower(val)
			for _, secret := range []string{"secretdev", "pilot-box-99", "ghp_", "eyjhbgci", "supersecret123", "evil.example"} {
				if strings.Contains(lower, secret) {
					t.Fatalf("field[%d] leaked %q: %q", idx, secret, val)
				}
			}
		}

		// Verify deep copy independence.
		f.Evidence[0].Value = "mutated"
		f.Fix.Params["path"] = "mutated"
		if strings.Contains(orig.Findings[0].Evidence[0].Value, "mutated") {
			t.Fatal("mutating sanitized Evidence mutated original Report")
		}
		if orig.Findings[0].Fix.Params["path"] == "mutated" {
			t.Fatal("mutating sanitized Fix.Params mutated original Report")
		}
	})
}

func TestColorAndEscapeValidator_ExtendedSGRAndC1(t *testing.T) {
	mustFail := []struct {
		name string
		out  string
	}{
		{"fg_16color", "\x1b[31mGrounded\x1b[0m"},
		{"bg_16color", "\x1b[41mGrounded\x1b[0m"},
		{"fg_bright", "\x1b[92mClear\x1b[0m"},
		{"bg_bright", "\x1b[103mCaution\x1b[0m"},
		{"fg_256_semicolon", "\x1b[38;5;196mfail\x1b[0m"},
		{"bg_rgb_semicolon", "\x1b[48;2;255;0;0mfail\x1b[0m"},
		{"fg_rgb_colon", "\x1b[38:2::255:0:0mfail\x1b[0m"},
		{"bg_256_colon", "\x1b[48:5:196mfail\x1b[0m"},
		{"underline_color_58_semicolon", "\x1b[4;58;2;255;128;0mwarn\x1b[0m"},
		{"underline_color_58_256", "\x1b[58;5;196mwarn\x1b[0m"},
		{"underline_color_58_colon", "\x1b[58:2::255:128:0mwarn\x1b[0m"},
		{"c1_raw_csi_0x9b", "\x9b31mfail\x9b0m"},
		{"c1_utf8_csi_u009b", "\xc2\x9b31mfail\xc2\x9b0m"},
		{"c1_utf8_osc_u009d", "\xc2\x9d0;title\x07"},
		{"osc_10_fg_color", "\x1b]10;#ff0000\x07"},
		{"osc_11_bg_color", "\x1b]11;#000000\x1b\\"},
	}

	for _, tc := range mustFail {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if err := ValidateNoColorOutput(tc.out); err == nil {
				t.Fatalf("expected ValidateNoColorOutput to reject %q, got nil", tc.out)
			}
		})
	}

	mustPass := []struct {
		name string
		out  string
	}{
		{"plain_ascii", "[CLEAR] Node 20.11.0"},
		{"bold_and_underline_sgr", "\x1b[1mPilot\x1b[0m \x1b[4mPreflight\x1b[0m"},
		{"bold_underline_combined", "\x1b[1;4mHeader\x1b[22;24m"},
		{"default_fg_bg_reset", "\x1b[39;49mText\x1b[0m"},
		{"cursor_hide_clear_alt_screen", "\x1b[?25l\x1b[2K\x1b[?1049hReady\x1b[?1049l\x1b[?25h"},
		{"valid_utf8_symbols", "✈ Pilot • café — ✓"},
	}

	for _, tc := range mustPass {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if err := ValidateNoColorOutput(tc.out); err != nil {
				t.Fatalf("expected ValidateNoColorOutput to allow %q, got: %v", tc.out, err)
			}
		})
	}
}

func TestRedactString_GenericUserSegmentWithoutEnv(t *testing.T) {
	for _, envName := range []string{"USERNAME", "USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA", "USER"} {
		t.Setenv(envName, "")
	}

	winGot := RedactString(`C:\Users\fakeuser99\repo`)
	if strings.Contains(winGot, "fakeuser99") {
		t.Errorf("RedactString leaked generic Windows user segment: %q", winGot)
	}

	posixGot := RedactString(`/home/fakeuser99/repo`)
	if strings.Contains(posixGot, "fakeuser99") {
		t.Errorf("RedactString leaked generic POSIX user segment: %q", posixGot)
	}

	pathGot := RedactPath(`C:\Users\fakeuser99\tools\node.exe`)
	if strings.Contains(pathGot, "fakeuser99") {
		t.Errorf("RedactPath leaked generic Windows user segment: %q", pathGot)
	}

	projectPath := `C:\my folder\projects\DevPilot`
	if got := RedactString(projectPath); got != projectPath {
		t.Errorf("RedactString over-redacted non-user path: got %q, want %q", got, projectPath)
	}
	if got := RedactPath(projectPath); got != projectPath {
		t.Errorf("RedactPath over-redacted non-user path: got %q, want %q", got, projectPath)
	}
}
