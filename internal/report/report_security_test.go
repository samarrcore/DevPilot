package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

func assertReportOutputClean(t *testing.T, label, out string, forbidden []string) {
	t.Helper()

	if strings.ContainsRune(out, 0x1b) {
		t.Fatalf("%s contains ESC (\\x1b):\n%s", label, out)
	}
	for _, bad := range []byte{'\r', 0x00, 0x07, 0x7f} {
		if strings.IndexByte(out, bad) >= 0 {
			t.Fatalf("%s contains unsafe control byte 0x%02X:\n%s", label, bad, out)
		}
	}
	for i := 0; i < len(out); {
		r, size := utf8.DecodeRuneInString(out[i:])
		if r == utf8.RuneError && size == 1 {
			b := out[i]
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
	if err := security.ValidateNoColorOutput(out); err != nil {
		t.Fatalf("%s failed ValidateNoColorOutput: %v", label, err)
	}

	lower := strings.ToLower(out)
	for _, needle := range forbidden {
		if strings.Contains(lower, strings.ToLower(needle)) {
			t.Fatalf("%s leaked %q:\n%s", label, needle, out)
		}
	}
}

func poisonedSecurityReport(t *testing.T) (*model.Report, []string) {
	t.Helper()

	t.Setenv("USERPROFILE", `C:\Users\secretpilot`)
	t.Setenv("USERNAME", "secretpilot")
	t.Setenv("HOME", "/home/secretpilot")
	t.Setenv("LOCALAPPDATA", `C:\Users\secretpilot\AppData\Local`)
	t.Setenv("APPDATA", `C:\Users\secretpilot\AppData\Roaming`)
	t.Setenv("COMPUTERNAME", "PILOT-SEC-42")

	rep := &model.Report{
		Timestamp: time.Date(2026, 12, 10, 15, 20, 0, 0, time.UTC),
		TargetDir: "C:\\Users\\secretpilot\\workspace\\app\x1b[31m\x00",
		Findings: []model.Finding{
			{
				ID: "SEC-TEST-01\x1b[31m",
				Title: "Path /Users/secretpilot/proj on PILOT-SEC-42 failed \x1b[31m[FAKE]\x1b[0m " +
					"\x1b]8;;https://evil.example\x07click\x1b]8;;\x07 " +
					"\x9b31mraw\x9b0m \xc2\x9b31mutf8\xc2\x9b0m \r[CLEAR]\x00 " +
					"with ghp_1234567890abcdef1234567890abcdef",
				Category: model.CategoryTooling,
				Severity: model.SeverityGrounded,
				Evidence: []model.Evidence{
					{
						Key:    "bin_path\x1b[31m",
						Value:  "C:\\Users\\secretpilot\\bin\\node.exe\r\x00",
						Source: "probe:node\x1b[2J",
					},
					{
						Key:    "npmrc",
						Value:  "/home/secretpilot/.npmrc",
						Source: "probe:npm",
					},
					{
						Key:    "auth",
						Value:  "Bearer mySecretBearer99 api_key=my_api_key_999",
						Source: "probe:env",
					},
					{
						Key:    "proxy",
						Value:  "https://proxyuser:pR0xyS3cr3t@proxy.corp.local:8080 on PILOT-SEC-42\xc2\x9b31m",
						Source: "probe:env",
					},
				},
				Fix: &model.Fix{
					ActionType: model.ActionSetEnvVar,
					Title:      "Fix on PILOT-SEC-42\x1b[2J",
					Params: map[string]string{
						"token\xc2\x9b31m": "Bearer anotherTok123\xc2\x9b31m",
						"proxy":            "https://u:s3cr3t99@proxy.local:8080",
						"cache":            `C:\Users\secretpilot\AppData\Local\npm`,
					},
					Explanation: `Remove ghp_1234567890abcdef1234567890abcdef and password="my secret pass" from /home/secretpilot/.env`,
				},
				Risk:   model.RiskHigh,
				Verify: "node -v && echo api_key=verify_secret_999\x1b[31m",
			},
		},
	}
	rep.ComputeSummary()

	forbidden := []string{
		"secretpilot",
		"pilot-sec-42",
		"ghp_",
		"mysecretbearer99",
		"anothertok123",
		"my_api_key_999",
		"verify_secret_999",
		"pr0xys3cr3t",
		"s3cr3t99",
		"my secret pass",
		"evil.example",
	}
	return rep, forbidden
}

func TestRenderPlain_UniversalRedactionAndNoEscapes(t *testing.T) {
	rep, forbidden := poisonedSecurityReport(t)

	var buf bytes.Buffer
	if err := RenderPlain(&buf, rep); err != nil {
		t.Fatalf("RenderPlain failed: %v", err)
	}
	out := buf.String()

	assertReportOutputClean(t, "RenderPlain", out, forbidden)

	for _, want := range []string{"SEC-TEST-01", "node -v", "<redacted-token>", "<redacted-secret>", "<host>", "~"} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderPlain output missing expected safe text/placeholder %q:\n%s", want, out)
		}
	}
}

func TestRenderJSON_UniversalRedactionAndNoControlChars(t *testing.T) {
	rep, forbidden := poisonedSecurityReport(t)

	var buf bytes.Buffer
	if err := RenderJSON(&buf, rep); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	raw := buf.String()

	assertReportOutputClean(t, "RenderJSON(raw)", raw, forbidden)

	lowerRaw := strings.ToLower(raw)
	for _, escaped := range []string{`\u001b`, `\u0000`, `\u0007`, `\u000d`, `\u009b`, `\u009d`} {
		if strings.Contains(lowerRaw, escaped) {
			t.Fatalf("RenderJSON output contains escaped control sequence %s:\n%s", escaped, raw)
		}
	}

	var parsed model.Report
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("RenderJSON produced invalid JSON: %v\n%s", err, raw)
	}

	if len(parsed.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(parsed.Findings))
	}
	f := parsed.Findings[0]
	if f.ID != "SEC-TEST-01" {
		t.Fatalf("unexpected finding ID after JSON round-trip: %q", f.ID)
	}

	checkStrings := []string{
		parsed.TargetDir,
		f.ID,
		f.Title,
		string(f.Category),
		string(f.Severity),
		string(f.Risk),
		f.Verify,
		f.Fix.Title,
		f.Fix.Explanation,
		string(f.Fix.ActionType),
	}
	for _, ev := range f.Evidence {
		checkStrings = append(checkStrings, ev.Key, ev.Value, ev.Source)
	}
	for k, v := range f.Fix.Params {
		checkStrings = append(checkStrings, k, v)
	}
	for i, s := range checkStrings {
		assertReportOutputClean(t, "RenderJSON(unmarshaled)["+string(rune('0'+i%10))+"]", s, forbidden)
	}
}

func TestContractFixture_NoLeaks(t *testing.T) {
	fixedTime := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	clock := model.Clock(func() time.Time { return fixedTime })

	cases := []struct {
		name        string
		userProfile string
		home        string
		localApp    string
		userName    string
		compName    string
		forbidden   []string
	}{
		{
			name:        "windows_profile_fixture",
			userProfile: `C:\Users\contractpilot`,
			home:        "/home/contractpilot",
			localApp:    `C:\Users\contractpilot\AppData\Local`,
			userName:    "contractpilot",
			compName:    "CONTRACT-BOX-01",
			forbidden: []string{
				"contractpilot",
				"contract-box-01",
				"ghp_",
				"secrettok99",
				"secret123456",
				"hunter2_secret",
				"s3cr3t",
				"pwned",
			},
		},
		{
			name:        "posix_home_only_fixture",
			userProfile: "",
			home:        "/home/nixpilot",
			localApp:    "",
			userName:    "nixpilot",
			compName:    "NIX-BOX-02",
			forbidden: []string{
				"nixpilot",
				"nix-box-02",
				"ghp_",
				"secrettok99",
				"secret123456",
				"hunter2_secret",
				"s3cr3t",
				"pwned",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("USERPROFILE", tc.userProfile)
			t.Setenv("HOME", tc.home)
			t.Setenv("LOCALAPPDATA", tc.localApp)
			t.Setenv("USERNAME", tc.userName)
			t.Setenv("COMPUTERNAME", tc.compName)

			rep := ContractFixture(clock)

			var plainBuf bytes.Buffer
			if err := RenderPlain(&plainBuf, rep); err != nil {
				t.Fatalf("RenderPlain failed: %v", err)
			}
			assertReportOutputClean(t, tc.name+"/plain", plainBuf.String(), tc.forbidden)

			var jsonBuf bytes.Buffer
			if err := RenderJSON(&jsonBuf, rep); err != nil {
				t.Fatalf("RenderJSON failed: %v", err)
			}
			jsonOut := jsonBuf.String()
			assertReportOutputClean(t, tc.name+"/json", jsonOut, tc.forbidden)

			lowerJSON := strings.ToLower(jsonOut)
			for _, escaped := range []string{`\u001b`, `\u0000`, `\u0007`, `\u000d`, `\u009b`, `\u009d`} {
				if strings.Contains(lowerJSON, escaped) {
					t.Fatalf("%s/json contains escaped control %s:\n%s", tc.name, escaped, jsonOut)
				}
			}
			var parsed model.Report
			if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
				t.Fatalf("%s/json invalid JSON: %v", tc.name, err)
			}
		})
	}
}
