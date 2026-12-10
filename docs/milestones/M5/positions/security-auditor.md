# Position Paper: Security Auditor — Milestone 5 (Interactive TUI)

**Author:** Security Auditor  
**Milestone:** M5  
**Date:** 2026-12-10  

---

## 1. Threat Model for M5 (TUI, Logging, Output Modes, Dependencies)

Review against all 7 security rules in `.agents/skills/devpilot-security/SKILL.md`:

1. **Output & Redaction Leakage (Rule 8):**
   - Attack/Leak vector: `model.Report` contains unredacted paths (`TargetDir`, `Evidence.Value`), hostnames, usernames, or accidental token strings in `Fix.Explanation` / `Title`, or custom `.agents/rules/*.yaml` injects ANSI escape sequences (terminal injection / title spoofing) into TUI or `--plain`.
   - Required control & test:
2. **Environment Variable Leakage (Rule 3):**
   - Attack/Leak vector: `NO_COLOR`, `CI`, `TERM`, `COLORTERM`, or debug error messages leak env var values into TUI footer, stderr warnings, or `--json`.
   - Required control & test:
3. **TUI Panic / Raw Terminal State & Unhandled Errors (Rules 1 & 8):**
   - Attack/Leak vector: Bubble Tea panic leaves terminal in raw mode or dumps raw stack trace / unredacted paths to stderr; or `cmd/devpilot` writes debug logs to disk containing secrets.
   - Required control & test:
4. **Terminal Control / ANSI Escape Injection via Untrusted Repo Data (Rules 4 & 8):**
   - Attack/Leak vector: Malicious `package.json` `name` or `.agents/rules/*.yaml` embeds `\x1b[...` OSC/CSI sequences rendered verbatim in TUI or `--plain`.
   - Required control & test:
5. **Supply-Chain / Dependency Hygiene (Rule 10):**
   - Review new Charm dependencies (`bubbletea`, `lipgloss`, `bubbles`, transitive `x/*` packages) — pinned in `go.mod`/`go.sum`, no install-time scripts.

---

## 2. Mandatory `*_security_test.go` Matrix
*(List each adversarial test case to be added in M5 and its expected pass criteria.)*

| Test Name | Target File | Threat Covered |
|---|---|---|
| `Test...` | `..._security_test.go` | ... |

---

## 3. Non-Negotiable Conditions (Veto Criteria)
*(State conditions under which Security Auditor will exercise veto.)*
