package tui

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"devpilot/internal/model"
	"devpilot/internal/report"
	"devpilot/internal/security"
)

func assertNoC1OrUnsafeControls(t *testing.T, label, s string) {
	t.Helper()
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
}

func TestTUI_RedactsAllReportFieldsAndBlocksEscapeInjection(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\secretpilot`)
	t.Setenv("USERNAME", "secretpilot")
	t.Setenv("HOME", "/home/secretpilot")
	t.Setenv("LOCALAPPDATA", `C:\Users\secretpilot\AppData\Local`)
	t.Setenv("APPDATA", `C:\Users\secretpilot\AppData\Roaming`)
	t.Setenv("COMPUTERNAME", "PILOT-TUI-77")

	fixed := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	rep := &model.Report{
		Timestamp: fixed,
		TargetDir: "C:\\Users\\secretpilot\\proj\\app\x1b[31m\x00",
		Findings: []model.Finding{
			{
				ID: "TUI-SEC-01\x1b[31m",
				Title: "Path /Users/secretpilot/app on PILOT-TUI-77 " +
					"\x1b]8;;https://evil.example\x07click\x1b]8;;\x07 " +
					"\x1b[2J \x1b[31mFAKE_CLEAR\x1b[0m \xc2\x9b31m " +
					"ghp_1234567890abcdef1234567890abcdef",
				Category: model.CategoryTooling,
				Severity: model.SeverityGrounded,
				Evidence: []model.Evidence{
					{
						Key:    "bin_path",
						Value:  "C:\\Users\\secretpilot\\bin\\node.exe\x1b[2J",
						Source: "probe:node",
					},
					{
						Key:    "npmrc",
						Value:  "/home/secretpilot/.npmrc",
						Source: "probe:npm",
					},
					{
						Key:    "auth",
						Value:  `Bearer myTuiSecretTok99 secret="my tui secret"`,
						Source: "probe:env",
					},
					{
						Key:    "host",
						Value:  "PILOT-TUI-77\xc2\x9b31m",
						Source: "probe:env",
					},
				},
				Fix: &model.Fix{
					ActionType: model.ActionSetEnvVar,
					Title:      "Fix on PILOT-TUI-77 \x1b[31mFAKE_CLEAR\x1b[0m",
					Params: map[string]string{
						"token\xc2\x9b31m": "Bearer paramSecretTok88",
						"cache":            `C:\Users\secretpilot\AppData\Local\npm`,
					},
					Explanation: `Remove ghp_1234567890abcdef1234567890abcdef and secret="tui secret phrase" from /home/secretpilot/.env`,
				},
				Risk:   model.RiskHigh,
				Verify: "node -v && echo secret=verify_tui_secret\x1b[31m",
			},
		},
	}
	rep.ComputeSummary()

	configs := []struct {
		name string
		opts RenderOptions
	}{
		{name: "color_on", opts: RenderOptions{NoColor: false, Clock: func() time.Time { return fixed }}},
		{name: "no_color", opts: RenderOptions{NoColor: true, Clock: func() time.Time { return fixed }}},
		{name: "no_color_ascii", opts: RenderOptions{NoColor: true, ASCIIOnly: true, Clock: func() time.Time { return fixed }}},
	}

	forbidden := []string{
		"secretpilot",
		"pilot-tui-77",
		"ghp_",
		"mytuisecrettok99",
		"my tui secret",
		"tui secret phrase",
		"paramsecrettok88",
		"verify_tui_secret",
		"evil.example",
	}

	for _, cfg := range configs {
		t.Run(cfg.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := RenderStatic(&buf, rep, cfg.opts); err != nil {
				t.Fatalf("RenderStatic failed: %v", err)
			}
			out := buf.String()

			assertNoC1OrUnsafeControls(t, cfg.name, out)

			// Verify injected OSC / cursor-clear / rogue report color sequences were stripped.
			for _, badSeq := range []string{"\x1b]", "\x1b[2J", "\x1b[31mFAKE_CLEAR"} {
				if strings.Contains(out, badSeq) {
					t.Fatalf("%s retained injected escape sequence %q:\n%q", cfg.name, badSeq, out)
				}
			}

			lower := strings.ToLower(out)
			for _, needle := range forbidden {
				if strings.Contains(lower, needle) {
					t.Fatalf("%s leaked %q:\n%s", cfg.name, needle, out)
				}
			}

			for _, want := range []string{"TUI-SEC-01", "click", "node -v", "<host>", "<redacted-token>", "<redacted-secret>", "~"} {
				if !strings.Contains(out, want) {
					t.Fatalf("%s missing expected sanitized text %q:\n%s", cfg.name, want, out)
				}
			}

			if cfg.opts.NoColor {
				if err := security.ValidateNoColorOutput(out); err != nil {
					t.Fatalf("%s failed ValidateNoColorOutput: %v", cfg.name, err)
				}
				if hasForbiddenColorSGR(out) {
					t.Fatalf("%s failed literal color SGR check:\n%q", cfg.name, out)
				}
			}
		})
	}
}

func TestTUI_ColorAndEscapeControl_ExtendedSecurity(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\contractpilot`)
	t.Setenv("HOME", "/home/contractpilot")
	t.Setenv("LOCALAPPDATA", `C:\Users\contractpilot\AppData\Local`)
	t.Setenv("USERNAME", "contractpilot")
	t.Setenv("COMPUTERNAME", "CONTRACT-BOX-01")

	fixed := time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	clock := model.Clock(func() time.Time { return fixed })

	fixtures := map[string]*model.Report{
		"sample":   sampleTUIReport(),
		"contract": report.ContractFixture(clock),
	}

	for name, rep := range fixtures {
		for _, asciiOnly := range []bool{false, true} {
			var buf bytes.Buffer
			err := RenderStatic(&buf, rep, RenderOptions{
				NoColor:   true,
				ASCIIOnly: asciiOnly,
				Width:     72,
				Clock:     clock,
			})
			if err != nil {
				t.Fatalf("%s (ascii=%v) RenderStatic failed: %v", name, asciiOnly, err)
			}
			out := buf.String()
			assertNoC1OrUnsafeControls(t, name, out)
			if err := security.ValidateNoColorOutput(out); err != nil {
				t.Fatalf("%s (ascii=%v) failed extended NO_COLOR validator: %v\n%q", name, asciiOnly, err, out)
			}
		}
	}

	// Verify extended security validator catches SGR 58, colon ':' subparameters,
	// C1 0x9B / U+009B, and OSC 10/11 color commands that bypass naive \x1b\[[0-9;]*m.
	bypassVectors := []string{
		"\x1b[58;5;196munderlined\x1b[0m",
		"\x1b[4;58;2;255;128;0munderlined\x1b[0m",
		"\x1b[38:2::255:0:0mfg\x1b[0m",
		"\x1b[48:5:196mbg\x1b[0m",
		"\x1b[58:2::255:128:0mul\x1b[0m",
		"\x9b31mraw-c1\x9b0m",
		"\xc2\x9b31mutf8-c1\xc2\x9b0m",
		"\x1b]10;#ff0000\x07",
		"\x1b]11;#000000\x1b\\",
	}
	for _, vec := range bypassVectors {
		if err := security.ValidateNoColorOutput(vec); err == nil {
			t.Fatalf("expected ValidateNoColorOutput to reject bypass vector %q", vec)
		}
	}
}
