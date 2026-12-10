# Position Paper: Security Auditor — Milestone 5 (Interactive TUI & Terminal Mode Selection)

**Author:** Security Auditor  
**Milestone:** M5 (M5a + M5b)  
**Date:** 2026-12-10  
**Scope:** Threat enumeration, redaction gap analysis (`internal/security`, `internal/report`, `cmd/devpilot`, `internal/probe`, `internal/rules`, `internal/infer`), Criterion 5 regex/escape audit, probe-failure-to-`Caution` disclosure review, mandatory `*_security_test.go` matrix, and M5 veto conditions.

---

## 1. Leakage & Injection Threat Enumeration (TUI, Plain, JSON, Logging)

### 1.1 Current Codebase Audit (`plain.go`, `json.go`, `main.go`, `redact.go`, and Upstream Producers)

Direct inspection of the current codebase shows that **universal redaction (Security Rule 8) is NOT yet enforced at the rendering or CLI boundary**:

1. **`internal/report/plain.go` (lines 14–77):**
   - Does **not** import `internal/security`.
   - Prints `r.TargetDir` (line 16), `f.Title` and `f.ID` (line 29), `ev.Key` / `ev.Value` / `ev.Source` (line 34), `f.Fix.Title` (line 39), `f.Fix.ActionType` (line 40), `f.Fix.Params` keys and values (lines 43–44), `f.Fix.Explanation` (line 51), `f.Risk` (line 56), and `f.Verify` (line 60) **verbatim** via `fmt.Fprintf`.
   - Neither PII/token redaction nor ANSI/control-sequence stripping is performed. Any caller passing an unredacted `model.Report` to `RenderPlain` leaks secrets, usernames, hostnames, and raw terminal escape sequences directly to `w`.

2. **`internal/report/json.go` (lines 11–16):**
   - Does **not** import `internal/security`.
   - Calls `encoder.Encode(r)` directly after `encoder.SetEscapeHTML(false)` (line 14).
   - **Zero** redaction is performed on `TargetDir`, `Finding.ID`, `Finding.Title`, `Evidence.{Key,Value,Source}`, `Fix.{Title,Params,Explanation}`, or `Verify`.
   - While Go's `encoding/json` escapes C0 bytes `< 0x20` (turning `\x1b` into `\u001b`), **two critical gaps remain**:
     1. Downstream consumers (`jq -r`, log viewers, terminal JSON pretty-printers) decode `\u001b` back into raw ESC unless stripped before serialization.
     2. Go's `encoding/json` does **not** escape 8-bit / UTF-8 C1 control characters (`U+0080–U+009F`, including `U+009B` CSI and `U+009D` OSC).

3. **`cmd/devpilot/main.go` (lines 21–169):**
   - **Redaction gap in `Report` construction (lines 142–146):** Only `TargetDir` passes through `security.RedactPath(targetDir)` (line 144). `rep.Findings` is **never** passed through a report-level sanitizer before `RenderJSON` or `RenderPlain` (and in M5, TUI).
   - **Unredacted `os.Stderr` error/warning paths:**
     - Line 44: `Unknown command %q` prints raw `os.Args[1]` (`command`).
     - Line 65: `flag.NewFlagSet("preflight", flag.ExitOnError)` lets `flag` print raw invalid flag names/values (e.g., `--dir=C:\Users\<user>\...` or ANSI/token strings) directly to `os.Stderr` without redaction.
     - Line 74: `Error resolving directory: %v` prints raw `err` from `filepath.Abs(*dirFlag)`.
     - Line 80: `Error: directory %q does not exist` prints raw `*dirFlag` (leaks `C:\Users\<user>\...` or terminal escapes).
     - Line 87: `Warning: failed to read project manifests: %v` prints raw `err`.
     - Line 121: `Warning: failed to initialize YAML rule engine: %v` prints raw `err`.
     - Line 124: `Warning: failed to load project custom rules: %v` — critically, `rules.LoadProjectRules` (`internal/rules/pack_loader.go:132`) embeds the full unredacted `rulesDir` (`C:\Users\<user>\...\repo\.agents\rules`) in its error string, which `main.go:124` prints unredacted to `stderr`.
     - Lines 152, 159: `Error rendering JSON: %v` / `Error rendering report: %v` print raw `err`.

4. **`internal/security/redact.go` (lines 10–80) gaps:**
   - **No ANSI / CSI / OSC / C1 / C0 control-character stripping** in either `RedactString` or `RedactPath`.
   - **`RedactString` does not redact `$HOME`** (`RedactPath` checks `HOME` at lines 28–32, but `RedactString` only checks `USERPROFILE` and `[\\/]Users[\\/]<USERNAME>`). On non-Windows or Git Bash/WSL environments where `HOME` is set and `USERPROFILE` is absent/different, `RedactString` leaks `/home/<user>` or `/Users/<user>`.
   - **`RedactPath` gaps:** Does not redact `LOCALAPPDATA` / `APPDATA` if they differ from `USERPROFILE`, does not check `COMPUTERNAME` / `os.Hostname()` or tokens, and its `strings.HasPrefix` check (`redact.go:23,29`) lacks a path-separator boundary (e.g., `USERPROFILE=C:\Users\sam` matches `C:\Users\sam_other` and produces `~_other`).
   - **Incomplete token/secret patterns (`redact.go:11–12`):**
     - `tokenRegex` misses `github_pat_...`, `ghs_...`, `ghu_...`, `ghr_...`, `AKIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z\-_]{35}`, `npm_...`, `sk-[a-zA-Z0-9_-]{20,}`, raw JWTs (`eyJ...\.eyJ...\....`) without `Bearer `, and short bearer tokens (`<20` chars).
     - `secretEnvRegex` only matches `(api[_-]?key|secret|password|auth[_-]?token)\s*[:=]\s*\S+` — it misses `token=`, `access_token=`, `refresh_token=`, `client_secret=`, `private_key=`, `NPM_TOKEN=`, `HTTP_PROXY=http://user:pass@...`, and quoted secrets containing spaces (`secret="foo bar"`).

5. **Upstream Producer Gaps (`internal/infer`, `internal/rules`, `internal/probe`):**
   - `internal/infer/infer.go:76–105`: `expected.ProjectName` (`package.json` `name`), `NodeRange`, `NodeSource`, `RNVersion`, `ExpoSdkVersion`, `GradleSource`, `JavaSource` are ingested from untrusted manifests without ANSI/control-char stripping or redaction.
   - `internal/rules/node_evaluator.go:64–83`, `internal/rules/tool_evaluators.go`, and `internal/rules/engine.go:134–351` (`evaluateMatrix`): construct `Finding.Title`, `Evidence.Value`, `Evidence.Source`, `Fix.Title`, `Fix.Params`, `Fix.Explanation` from `ctx.Expected` and `probe` outputs **without** calling `security.RedactString`.
   - `internal/rules/pack_loader.go:222–279` (`sanitizeRulePack`) + `engine.go:577–601` (`evaluateRule`):
     - `sanitizeRulePack` does **not** sanitize `r.Category`, `r.Severity`, `r.Risk`, or `r.Evidence` (relying on `evaluateRule` lines 552–554, which misses `r.Verify` at line 590).
     - `sanitizeRulePack` line 234 checks `strings.ContainsAny(r.Verify, "&;|><$`")` — this permits `\x1b`, `\r`, `\x00`, and C1 `0x9B` inside `Verify`.
     - `evaluateRule` lines 577–582 does **not** redact `rule.Fix.Title`, `rule.Fix.Params`, or `rule.Fix.Explanation` for built-in/dynamically formatted fixes.
   - `internal/probe/*.go`: Unrecognized `stdout` when `err == nil` is copied raw into `Version` (`node.go:55`, `npm.go:43`, `git.go:43`) and `RawOutput` (`node.go:47`, `java.go:38`, `adb.go:37`, `gradle.go:37`, `npm.go:36`, `git.go:36`) without `RedactString` or ANSI stripping.

---

### 1.2 Threat Enumeration Matrix (TUI, Plain, JSON, Logging)

| # | Threat Category | Specific Leakage / Injection Path | Affected Surfaces | Required M5 Control |
|---|---|---|---|---|
| **T1** | **Env Var Value Leakage (Rule 3)** | M5 mode detection reads `NO_COLOR`, `CI`, `GITHUB_ACTIONS`, `TF_BUILD`, `TERM`, `COLORTERM`, `WT_SESSION`; existing probes/rules read `JAVA_HOME`, `ANDROID_HOME`, `ANDROID_SDK_ROOT`, `LOCALAPPDATA`, `PATH`, `USERPROFILE`, `HOME`, `USERNAME`, `COMPUTERNAME`, and YAML `env` target (`engine.go:449`). Values could leak via debug footers (`"NO_COLOR=1"`, `"CI=true"`), flag/env error messages, `Evidence.Value`, or `stderr` warnings. | TUI footer/banner, `RenderPlain`, `RenderJSON`, `stderr` logs | Never print, store, or serialize any env var value. Report only variable name + `set`/`unset` (or selected output mode name). Treat path-valued env vars (`JAVA_HOME`, `ANDROID_HOME`, `PATH`) strictly via `RedactPath` + `RedactString`. |
| **T2** | **Filesystem Paths & Windows Usernames** | `TargetDir` (`C:\Users\Alice\proj`), `Evidence.Value` (`executable_path`, `sdk_path`, `java_home_path`, `error`), `Fix.Explanation` / `Params`, `stderr` warnings (`main.go:74,80,87,121,124`), or panic stack traces (`C:/Users/Alice/...`) contain case-variant `C:\Users\<user>`, `USERPROFILE`, `HOME`, or `LOCALAPPDATA`. | TUI, `RenderPlain`, `RenderJSON`, `stderr`, panic output | Extend `RedactString` and `RedactPath` to handle `USERPROFILE`, `HOME`, `LOCALAPPDATA`, and case-insensitive `([\\/])Users[\\/]<USERNAME>` (with separator boundary). Route **all** `Report` fields via `security.SanitizeReport` and **all** `stderr` output via `security.RedactString`. |
| **T3** | **Hostnames** | `COMPUTERNAME` or `os.Hostname()` (e.g., `CORP-LAPTOP-42`) appears in probe `stderr` (Java/Gradle/adb daemon errors, proxy/network errors), repo rule files, or `err.Error()`. | TUI, `RenderPlain`, `RenderJSON`, `stderr` | Apply `RedactString` (case-insensitive `COMPUTERNAME` and `os.Hostname()`) across every `Report` string field and `stderr` message. |
| **T4** | **Token-Like Strings & Credentials** | `Bearer ...`, `ghp_...`, `github_pat_...`, `gho_...`, `ghs_...`, `xoxb-...`, `AKIA...`, `AIza...`, `api_key=...`, `secret=...`, `password=...`, `token=...`, or proxy URLs (`https://user:pass@...`) appear in probe `stderr`, `.agents/rules/*.yaml`, `package.json`, or `Fix.Explanation` / `Params`. | TUI, `RenderPlain`, `RenderJSON`, `stderr` | Expand `tokenRegex` and `secretEnvRegex` in `internal/security/redact.go`; enforce `SanitizeReport` before TUI, `RenderPlain`, and `RenderJSON`. |
| **T5** | **ANSI / CSI / OSC / C1 / C0 Control Injection (Rules 4 & 8)** | Untrusted `package.json` (`name`, `engines.node`, `dependencies.react-native`), `.nvmrc`, `.agents/rules/*.yaml` (`id`, `title`, `category`, `evidence`, `fix.title/params/explanation`, `verify`), or probe `stdout`/`stderr` embeds: (a) color SGR `\x1b[31m` (bypassing `NO_COLOR`), (b) cursor/clear `\x1b[2J` / `\x1b[1A` / `\r` (spoofing `[GROUNDED]` as `[CLEAR]`), (c) OSC 8 hyperlinks `\x1b]8;;https://evil\x07` or OSC 0/2 title spoofing `\x1b]0;...\x07`, (d) 8-bit C1 CSI `\x9b` / UTF-8 `U+009B`, or (e) NUL `\x00`. | TUI (`lipgloss` View), `RenderPlain`, `RenderJSON` (decoded or C1), `stderr` | Add `StripControlSequences(s string) string` in `internal/security` (called inside `RedactString` and `SanitizeReport`) stripping all ESC sequences (CSI, OSC, DCS/APC/PM/SOS, 2-byte Fe/Fp/Fs), all C1 (`\x80–\x9f` / `U+0080–U+009F`), and unsafe C0 (`\x00–\x08`, `\x0b–\x1f`, `\x7f`; normalize `\r` to space/strip). |
| **T6** | **TUI Panic & Debug Logging Leaks** | (a) Bubble Tea panic inside `View`/`Update`/M5b worker dumps unredacted stack trace + `model.Report` to `stderr` or leaves terminal in raw mode / alt-screen / hidden cursor. (b) Accidental `tea.LogToFile` or debug logging writes unredacted paths/env/tokens to disk (violating Rules 1 & 8). | `stderr`, terminal tty state, disk files | Enforce `defer` terminal restoration + `recover()` printing only a `RedactString`-sanitized one-line panic notice to `stderr`. Prohibit `tea.LogToFile` or unredacted file logging in production code. |

---

## 2. Concrete `*_security_test.go` Matrix

Every threat path in Section 1 maps to a mandatory adversarial test in `*_security_test.go` (owned by Security Auditor, executed in CI via `go test -v ./...`):

| # | Test Name | Target File | Attack Input | Mandatory Assertion |
|---|---|---|---|---|
| 1 | `TestRedactString_StripsANSI_CSI_OSC_C1_C0` | `internal/security/redact_security_test.go` | Strings with CSI SGR (`\x1b[31m`), CSI cursor/clear (`\x1b[2J\x1b[1A`), OSC 8 (`\x1b]8;;https://evil.example\x07click\x1b]8;;\x07`), OSC 0 (`\x1b]0;pwned\x1b\\`), C1 CSI (`\x9b31m` & `\xc2\x9b31m`), C0 (`\r`, `\x00`, `\x07`). | Output contains zero `\x1b`, zero `U+0080–U+009F`, zero `\r`/`\x00`/`\x07`; benign visible text (`click`) remains intact without breaking layout. |
| 2 | `TestRedactString_HomeAndLocalAppDataAndTokens` | `internal/security/redact_security_test.go` | Env set to `HOME=/home/pilotuser`, `LOCALAPPDATA=C:\Users\PilotUser\AppData\Local`, `COMPUTERNAME=PILOT-BOX-99`; input contains all three (mixed case) plus `github_pat_...`, `ghs_...`, `AKIAIOSFODNN7EXAMPLE`, `npm_...`, `token="my secret value"`, `https://dev:s3cr3t@proxy.local:8080`. | Output contains zero occurrences (case-insensitive) of `pilotuser`, `PILOT-BOX-99`, or any token/credential substring; returns `<redacted-token>` / `<redacted-secret>` / `~` / `<host>`. |
| 3 | `TestRenderPlain_UniversalRedactionAndNoEscapes` | `internal/report/report_security_test.go` | `model.Report` with synthetic `USERPROFILE` path in `TargetDir`, `USERNAME` in `Finding.Title`, hostname in `Evidence.Value`, `ghp_...` in `Fix.Explanation`, `Bearer ...` in `Fix.Params["token"]`, `api_key=...` in `Verify`, and `\x1b[31m` / `\x1b]8;;https://evil\x07` / `\r[CLEAR]` in `Title` and `Evidence.Value`. | Rendered bytes contain zero `\x1b`, zero `\r`, zero C1 controls, zero `USERNAME`/`USERPROFILE`/hostname, and zero token/secret substrings; `<redacted-token>` / `<redacted-secret>` / `<host>` present. |
| 4 | `TestRenderJSON_UniversalRedactionAndNoControlChars` | `internal/report/report_security_test.go` | Same poisoned `model.Report` fixture as above plus UTF-8 `U+009B` (`\xc2\x9b31m`) in `Finding.Title` and `Fix.Params`. | Output is valid JSON; raw bytes contain zero `\u001b`, zero `\x1b`, zero `U+009B`, zero `USERNAME`/hostname/tokens/secrets in raw JSON or after `json.Unmarshal` into `model.Report`. |
| 5 | `TestTUI_RedactsAllReportFieldsAndBlocksEscapeInjection` | `internal/tui/tui_security_test.go` | Poisoned `model.Report` containing `USERPROFILE`, `USERNAME`, hostname, `ghp_...`, `Bearer ...`, `secret=...`, OSC 8 hyperlink `\x1b]8;;https://evil\x07`, cursor clear `\x1b[2J`, and rogue color `\x1b[31mFAKE_CLEAR\x1b[0m` inside `Title`, `Evidence.Value`, `Fix`, `Verify`, `TargetDir`. | Rendered TUI view (both `NO_COLOR=1` and normal color profile) contains zero leaked PII/host/tokens and zero unstripped OSC/cursor/rogue-color sequences from report data; under `NO_COLOR=1`, zero color SGR across entire output. |
| 6 | `TestMode_NoEnvVarValuesLeakedInAnyMode` | `cmd/devpilot/cli_security_test.go` | Set `NO_COLOR=SECRET_NOCOLOR_VAL`, `CI=SECRET_CI_VAL`, `GITHUB_ACTIONS=SECRET_GHA_VAL`, `TERM=xterm-256color`, `JAVA_HOME=C:\Users\secretdev\jdk_secret_val`, `ANDROID_HOME=C:\Users\secretdev\sdk_secret_val`, `PATH=...`. Run CLI routing / report pipeline in `--plain`, `--json`, and TTY-simulated modes. | Neither `stdout` nor `stderr` contains `SECRET_NOCOLOR_VAL`, `SECRET_CI_VAL`, `SECRET_GHA_VAL`, `secretdev`, `jdk_secret_val`, `sdk_secret_val`, or raw `PATH` entries. |
| 7 | `TestCLI_StderrErrorsAndFlagParseRedacted` | `cmd/devpilot/cli_security_test.go` | Invoke CLI with invalid `--dir=C:\Users\secretdev\missing_\x1b[31m`, invalid flag `--bad=ghp_1234567890abcdef1234567890abcdef`, and symlink/traversal `.agents/rules` failure inside `C:\Users\secretdev\repo`. | `stderr` contains zero `secretdev`, zero `ghp_...`, and zero `\x1b`; exits with expected code (`2` for flag/dir errors). |
| 8 | `TestManifestAndYAML_UntrustedEscapeAndSecretInjection` | `internal/rules/rules_security_test.go` | Temp repo with `package.json` (`name` and `engines.node` containing `\x1b]0;PWN\x07\x1b[31m>=20`) and `.agents/rules/evil.yaml` (`id`, `title`, `evidence`, `fix.params`, `verify` containing `\x1b[2J`, `U+009B`, `ghp_...`, `C:\Users\<user>\...`). | Evaluated `[]model.Finding` contains zero `\x1b`, zero `U+009B`, zero unredacted username/tokens across all fields (`ID`, `Title`, `Evidence`, `Fix`, `Verify`). |
| 9 | `TestProbeFailure_CautionSanitizesStderrPathAndPanic` | `internal/probe/probe_security_test.go` | Mock `Execer` returning: (a) `ExitError` with `stderr` containing `PATH=...`, `C:\Users\secretdev\...`, `COMPUTERNAME`, `Bearer ...`, and `\x1b[31m`; (b) `context.DeadlineExceeded`; (c) `LookPath` error with `C:\Users\secretdev\bin\node.exe`; (d) `err == nil` with malicious `stdout`; (e) forced panic inside probe. | All cases return cleanly with zero unhandled panic; produced `Caution` findings/errors contain zero raw `stderr`, zero `PATH` contents, zero `secretdev`, zero hostname/tokens, zero `\x1b`, and length-bounded error summary. |
| 10 | `TestTUI_ColorAndEscapeControl_Strict` | `internal/tui/tui_security_test.go` | Forced color profile with `NO_COLOR=1`, `NO_COLOR=0`, and `TERM=dumb`, plus `--plain` / piped writer. | Checks Criterion 5 + extended SGR (`30–38`, `40–48`, `58`, `90–97`, `100–107`, colon `:` subparameters, C1 `0x9B`); `TERM=dumb` and `--plain` emit zero `\x1b` and zero C1 bytes. |

---

## 3. Review of Acceptance Criterion 5's Regex & Escape Controls

Criterion 5 in `docs/milestones/M5.md` (lines 62–66) specifies:
- Under `NO_COLOR` (non-empty) or `TERM=dumb`: match `\x1b\[[0-9;]*m` and fail if any parameter is in `30–38`, `40–48`, `90–97`, or `100–107` (bold/underline SGR and cursor-hide/line-clear/alt-screen are permitted).
- Under `TERM=dumb`: do not start Bubble Tea; fall back to plain mode.
- In plain mode (`--plain`, piped, CI): zero `\x1b`.

### Confirmation of What Works
1. **Standard 16-color & semicolon-delimited 256/truecolor SGR:** For `\x1b[31m`, `\x1b[1;92m`, `\x1b[48;5;196m`, `\x1b[38;2;255;0;0m`, `\x1b\[[0-9;]*m` matches, and splitting parameters on `;` detects `31`, `92`, `48`, and `38` because `38` and `48` are included in `30–38` and `40–48`.
2. **Plain mode (`--plain`, piped, CI):** Asserting zero `\x1b` catches all 7-bit ESC sequences (SGR, CSI, OSC, DCS).

### Concrete Gaps & Bypass Vectors Flagged (Must Be Closed in Security Tests)

1. **Gap 1 — Colon-separated ITU-T T.416 SGR subparameters (`:` instead of `;`) bypass `\x1b\[[0-9;]*m` completely:**
   - Modern terminals and color libraries emit colon-delimited extended color SGR, e.g.:
     - `\x1b[38:2::255:0:0m` (truecolor foreground)
     - `\x1b[48:5:196m` (256-color background)
     - `\x1b[38:5:42m`
   - Because `:` is not in `[0-9;]*`, `\x1b\[[0-9;]*m` **does not match** these sequences at all — a color leak passes Criterion 5's regex silently!
   - **Fix:** Match `\x1b\[[0-9;:]*m`, split on `;` first, and for each parameter split on `:` to inspect its leading SGR code.

2. **Gap 2 — SGR `58` (Underline Color: `58;5;N`, `58;2;R;G;B`, `58:2::R:G:Bm`) is omitted from the forbidden ranges:**
   - Criterion 5 explicitly permits underline (`4`), **but** SGR `58` sets an explicit 256-color or 24-bit RGB underline color (e.g., `\x1b[4;58;2;255;128;0m` or `\x1b[58;5;196m`).
   - None of `58`, `2`, `255`, `128`, `0`, `5`, `196` fall in `30–38`, `40–48`, `90–97`, or `100–107`! Thus colored underlines slip past Criterion 5.
   - **Fix:** Add `58` (and `59` if tracking color resets, though `58` is the color setter) to the forbidden SGR codes under `NO_COLOR`.

3. **Gap 3 — Naive `;`-splitting vs extended parameter parsing ambiguity (`38;2;R;G;B` / `38;5;N`):**
   - If a test validates `\x1b[38;2;31;40;91m`, `38` is flagged so it fails as expected; however, if someone writes a *stateful* SGR parser incorrectly (e.g. skipping `38` or treating `38;5;31` differently from `1;31`), or conversely permits `58;2;255;255;255`, behavior diverges.
   - **Correct parser rule:** Walk SGR parameters sequentially (handling both `;` and `:` subparameters):
     - If code is `38`, `48`, or `58`: **immediately fail** under `NO_COLOR` (and consume `5;N` or `2;R;G;B` / `2;CS;R;G;B` so payload bytes aren't misparsed as separate SGR attributes).
     - If code is in `30–37`, `40–47`, `90–97`, `100–107`: **immediately fail**.
     - Permitted under `NO_COLOR` TTY chrome only: `0` (reset), `1` (bold), `2` (faint), `3` (italic), `4` (underline), `7` (reverse), `22`/`23`/`24`/`27`, `39`/`49` (default reset if emitted by lipgloss).

4. **Gap 4 — 8-bit C1 CSI (`0x9B` / UTF-8 `U+009B` = `\xc2\x9b`) and C1 OSC (`0x9D` / `U+009D`):**
   - `\x9b31m` or `\xc2\x9b31m` is an alternate CSI introducer that bypasses `\x1b\[...` in both the `NO_COLOR` regex and the plain-mode `zero \x1b` check!
   - **Fix:** Both `NO_COLOR` and `--plain` tests must additionally assert zero C1 control characters (`U+0080–U+009F`, raw bytes `0x80–0x9F` outside valid multi-byte UTF-8 non-control runes — specifically decode runes and reject `r >= 0x80 && r <= 0x9F`, plus invalid UTF-8 bytes in `0x80–0x9F`).

5. **Gap 5 — Non-SGR Color & Dangerous Terminal Escape Sequences (OSC 10/11, OSC 8, Untrusted CSI):**
   - OSC sequences like `\x1b]10;#ff0000\x07` / `\x1b]11;#000000\x1b\\` change terminal foreground/background colors without using SGR `m`.
   - OSC 8 (`\x1b]8;;https://evil.example\x07`) creates clickable phishing hyperlinks in Windows Terminal.
   - Criterion 5 permits cursor-hide / line-clear / alt-screen for **TUI chrome only** under `NO_COLOR` TTY mode, **never** from untrusted `model.Report` data, and **never** under `TERM=dumb` (which falls back to plain mode and therefore must contain **zero** `\x1b` of any kind, stricter than Criterion 5 bullet 1 alone implies).
   - **Fix:** Enforce two distinct layers: (a) **input/data layer** (`StripControlSequences` strips *all* CSI/OSC/ESC/C1/unsafe C0 from `model.Report` fields before rendering in *any* mode), and (b) **output layer** (`NO_COLOR` TTY allows only non-color TUI chrome; `TERM=dumb` and `--plain` allow zero `\x1b`, zero C1 controls, and zero `\r`/`\x00`).

---

## 4. Review of Probe-Failure-to-`Caution` Decision for Information Disclosure

### 4.1 Current Behavior & Disclosure Risks

Examining `internal/probe/` and `internal/rules/` reveals five distinct failure modes when a probe fails or misbehaves:

1. **`execer.Run` returns `err != nil` (`exec.ExitError`, permission error, binary crash):**
   - Currently (`node.go:37–45`, `npm.go:26–34`, `git.go:26–34`, `java.go:27–35`, `adb.go:26–34`, `gradle.go:26–34`), probes set `Found = false` and assign:
     ```go
     errMsg := err.Error()
     if stderr != "" {
         errMsg = stderr
     }
     result.Error = security.RedactString(errMsg)
     ```
   - **Information disclosure risks:**
     - `stderr` is capped only at `MaxOutputBytes = 64 * 1024` (`exec.go:32`). A failing shim/wrapper (`npm`, `gradle`, `nvm`, `volta`, `java`) can dump up to 64 KB of `PATH`, `JAVA_HOME`, `HTTP_PROXY` credentials, `$HOME` paths, hostnames, or ANSI color/OSC sequences into `result.Error`, which `EvaluateNode` (`node_evaluator.go:27`) / `EvaluateJava` (`tool_evaluators.go:108`) / `EvaluateGit` (`tool_evaluators.go:21`) / `EvaluateNpm` (`tool_evaluators.go:59`) writes directly into `Evidence{Key: "error", Value: actual.Error}`!
     - As shown in Section 1.1, `security.RedactString` currently does **not** strip ANSI/OSC escapes, `$HOME`, `LOCALAPPDATA`, or `PATH=...` / `JAVA_HOME=...` / proxy credential assignments.
     - Worse, if `Found = false` is conflated with "missing", `EvaluateNode` / `EvaluateNpm` / `EvaluateJava` emit `SeverityGrounded` (exit `1`) instead of degrading to `SeverityCaution` (exit `0`) when a tool *exists* but its probe failed/timed out.

2. **`context.DeadlineExceeded` (probe timeout):**
   - `exec.CommandContext` kills the process after `OSExecer.Timeout` (`3s`, `exec.go:67`) or parent `10s` (`main.go:92`).
   - `err.Error()` or partial `stderr` flushed before kill may contain `cmd.Path` (`C:\Users\<user>\...`) or partial sensitive output.

3. **`LookPath` error (`exec.go:109–120`):**
   - `OSExecer.LookPath` returns `security violation: executable %q resolved to relative path %q` (`exec.go:117`) when a binary resolves via relative path / CWD, or standard `exec.LookPath` errors (`executable file not found in %PATH%`).
   - If a future `Caution` builder copies `err.Error()` verbatim when `LookPath` fails or encounters `ErrDot`/permission error, it could expose resolved paths or `PATH`-related details if not redacted.

4. **Malformed / unexpected `stdout` when `err == nil`:**
   - Currently **unredacted**: `node.go:55` (`result.Version = strings.TrimPrefix(stdout, "v")`), `npm.go:43` (`res.Version = strings.TrimSpace(stdout)`), and `git.go:43` (`res.Version = strings.TrimPrefix(strings.TrimSpace(stdout), "git version ")`) copy arbitrary `stdout` up to 64 KB directly into `Version`, which then appears verbatim in `Finding.Title` and `Evidence.Value` (`EvaluateNode:102`, `EvaluateNpm:77`, `EvaluateGit:38`)! `RawOutput` also retains raw `stdout`/`stderr`.

5. **Panic during probe or evaluation:**
   - Without `recover()`, a panic crashes the CLI, dumps an unredacted Go stack trace (containing `C:/Users/<user>/...` source paths and internal values) to `stderr`, and—in M5 interactive mode—leaves the terminal in raw mode / alt-screen / hidden cursor.
   - Even *with* `recover()`, copying `fmt.Sprintf("%v", r)` or `debug.Stack()` directly into `Caution` `Finding.Evidence` or `Title` would leak internal file paths, usernames, or probe variables.

### 4.2 Mandatory Sanitization & Redaction Rules for Probe-Failure `Caution` Findings

When any probe fails (`LookPath` error other than benign not-found, `ExitError`, timeout, malformed output, or recovered panic) and degrades to a `model.Finding` with `Severity: model.SeverityCaution`:

1. **Structured Reason Only — Never Raw `stderr`/`stdout`/`debug.Stack()`:**
   - Populate `Evidence` with bounded, typed diagnostic facts:
     - `probe`: allowlisted tool name (e.g., `node`, `java`)
     - `failure_type`: fixed enum (`timeout`, `exit_error`, `relative_path_blocked`, `invalid_output`, `panic`)
     - `exit_code` (integer string, if `exec.ExitError`)
   - **Never** include `debug.Stack()`, raw `PATH` contents, raw `cmd.Path` (always `security.RedactPath`), or unbounded `stdout`/`stderr` (64 KB).
2. **If a Diagnostic Detail Snippet Is Included:**
   - It must pass through: `StripControlSequences` → `security.RedactString` (including `PATH=`, `JAVA_HOME=`, `ANDROID_HOME=`, `HTTP_PROXY=`, `HOME`, `USERPROFILE`, `LOCALAPPDATA`, `USERNAME`, `COMPUTERNAME`, `os.Hostname()`, tokens/secrets) → newline/tab collapse to single space → truncation to `<= 160` characters.
3. **Malformed `stdout` Protection (`err == nil`):**
   - If version regex fails to match, set `Version = "unknown"` (or emit a `Caution` finding with `failure_type: invalid_output`) instead of copying unvalidated `stdout` into `Version` and `Finding.Title`. Sanitize `RawOutput` or omit it from `Report`.
4. **Required Factual Contract (`devpilot-guide` + Criterion 6):**
   - Every probe-failure `Caution` finding must still populate `ID`, `Title` (static or redacted), `Category`, `Severity: SeverityCaution`, `Evidence`, `Fix` (typed `ActionType` + redacted `Params` + `Explanation`), `Risk`, and `Verify`.
5. **Security Test:**
   - Covered by `TestProbeFailure_CautionSanitizesStderrPathAndPanic` in `internal/probe/probe_security_test.go` (row 9 of Section 2).

---

## 5. Non-Negotiable Veto Conditions for M5 Build & Review Rounds

The Security Auditor will exercise an immediate **VETO** on M5a or M5b if any of the following conditions is violated:

1. **Incomplete Universal Redaction (Rule 8):**
   - Any `Report` field (`TargetDir`, `Finding.ID`, `Finding.Title`, `Evidence.{Key,Value,Source}`, `Fix.{Title,Params,Explanation}`, `Verify`) in TUI, `RenderPlain`, or `RenderJSON`, or any `os.Stderr` output (including `flag` parse errors and `LoadProjectRules` errors) in `cmd/devpilot/main.go`, is not routed through the shared `internal/security` redactor and control-sequence stripper.
2. **Control-Sequence / ANSI Injection in Untrusted Data (Rules 4 & 8):**
   - Any `\x1b` (CSI/OSC/DCS/etc.), C1 control (`0x80–0x9F`, including `0x9B` / `U+009B`), bare `\r`, or NUL `\x00` inside repo manifests (`package.json`, `.agents/rules/*.yaml`), probe `stdout`/`stderr`, or `model.Report` survives into TUI rendering, `RenderPlain`, `RenderJSON` (C1 or unstripped `\u001b`), or `stderr`.
3. **Color & Escape Control Regressions (Criterion 5 + Audit Gaps):**
   - Output under `NO_COLOR` (non-empty) emits any color SGR (`30–38`, `40–48`, `58`, `90–97`, `100–107`, including colon-separated `:` subparameters) or C1 `0x9B`.
   - `TERM=dumb` starts Bubble Tea instead of falling back to plain mode, or emits any `\x1b` / C1 byte.
   - `--plain` / piped / CI output emits any `\x1b`, C1 byte, or bare `\r`.
4. **Environment Variable Value Disclosure (Rule 3):**
   - Any env var value (`NO_COLOR`, `CI`, `GITHUB_ACTIONS`, `TF_BUILD`, `TERM`, `COLORTERM`, `PATH`, `JAVA_HOME`, `ANDROID_HOME`, `LOCALAPPDATA`, `USERPROFILE`, `HOME`, etc.) is printed, logged, or serialized to JSON.
5. **Probe-Failure / Panic Disclosure or Unrestored Terminal (Rules 1, 2, 8 & Criteria 6, 7):**
   - Probe failures, timeouts, `LookPath` relative-path blocks, malformed `stdout`, or panics crash the process, leak raw `stderr`/`PATH`/`debug.Stack()`/usernames into `Caution` findings or `stderr`, or fail to restore terminal raw mode, cursor visibility, and alt-screen state.
   - Any unrequested file logging (`tea.LogToFile` or debug log files) is enabled.
6. **Architectural / Dependency Boundary Violations (Rule 10 & Criterion 1):**
   - `internal/tui` imports `internal/probe`, `internal/infer`, or `internal/rules`.
   - `go.mod` / `go.sum` adds unpinned deps, `cobra`, install-time hooks, or packages outside the approved Charm stack (`bubbletea`, `lipgloss`, `bubbles`).
   - Any test in the Section 2 `*_security_test.go` matrix is missing, skipped, or failing, or `go vet ./...` / `go test -v ./...` fails.
