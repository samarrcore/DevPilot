# ADR-0001: Adopt Charm v2 Stack and Terminal Compatibility Rules

**Status:** Accepted (Design Round — pins not yet applied to `go.mod`)  
**Date:** 2026-12-10  
**Milestone:** M5 (M5a + M5b)

---

## Context
Milestone 5 introduces the **Pilot** preflight TUI in `internal/tui/` (`M5a` static boxed findings and terminal mode routing, followed by `M5b` live-ticking checklist with spinner). Dependencies must satisfy Security Rule 10 (minimal, pinned, no install-time scripts), build cleanly on Go `1.26` (`GOTOOLCHAIN=go1.26.0`), and render legibly on both Windows Terminal and legacy `conhost.exe`.

## Decision
1. **Charm v2 Stack Pins (applied to `go.mod` only in Step 3 Build Round by TUI Engineer):**
   - `charm.land/bubbletea/v2 v2.3.0`
   - `charm.land/lipgloss/v2 v2.1.1`
   - `charm.land/bubbles/v2 v2.2.2`
2. **TTY Detection Without Extra Direct Dependencies:**
   - Use Go standard library `os.Stdout.Stat()` (`Mode() & os.ModeCharDevice != 0`) plus `os.Stdin` interactivity checks (so piped `stdin` or `NUL` redirection does not launch Bubble Tea raw input unexpectedly), avoiding a direct `golang.org/x/term` dependency in `go.mod`.
3. **Bubble Tea v2 API & `conhost.exe` Rendering Strategy:**
   - Implement `Model.View() tea.View` (via `tea.NewView(...)`), handle `tea.KeyPressMsg` / `tea.KeyMsg` and `tea.WindowSizeMsg`, and wrap `tea.Program` execution with `defer` terminal restoration + `recover()`.
   - Use conservative `lipgloss.NormalBorder()` and ASCII-safe severity badges (`[GROUNDED]`, `[CAUTION]`, `[CLEAR]`) so layout does not depend on emoji or Nerd Font glyphs.
   - **Legacy `conhost.exe` note *(from source reading, unverified on hardware)*:** From reading `bubbletea/v2@v2.3.0` (`tty_windows.go`, `termios_windows.go`, `ultraviolet/terminal_reader_windows.go`) and `colorprofile@v0.4.3` (`env_windows.go`), Bubble Tea v2 enables `ENABLE_VIRTUAL_TERMINAL_INPUT`, `ENABLE_VIRTUAL_TERMINAL_PROCESSING`, and `DISABLE_NEWLINE_AUTO_RETURN`, uses `ultraviolet` for Win32 `InputRecord` streaming, and enables `TrueColor` on Windows 10 build >= 14931 (`ANSI256` on 10586–14930, `NoTTY` < 10586). Legacy `conhost.exe` fonts can still misalign wide Unicode/emoji runes (including `✈` and `•` in `plain.go` if rendered in older code pages). All `conhost.exe` behavior in this ADR is **from source reading, unverified on hardware** until manual verification by the user.

## Consequences
- **Positive:** Active non-deprecated Charm v2 line; Lip Gloss v2 avoids global stdout/stdin races; zero extra direct TTY dependency in `go.mod`; isolated temp-directory build and `go vet` already verified on `GOTOOLCHAIN=go1.26.0`.
- **Negative / Trade-offs:** v2 `View() tea.View` and `tea.KeyPressMsg` APIs differ from v1 examples; MSYS2/Mintty pseudo-terminals report `os.ModeCharDevice == 0` under `os.Stdout.Stat()` and will safely fall back to `--plain`.

## Overruled Dissent
- **Devil's Advocate (`devils-advocate.md` §1.3.2) — "Charm v2 pins unverified":** Overruled. Prior to the design round, all three exact pins (`v2.3.0`, `v2.1.1`, `v2.2.2`) were resolved from `proxy.golang.org`, built, and vetted with `GOTOOLCHAIN=go1.26.0` in an isolated temp directory with exit code `0`.
- **Devil's Advocate (`devils-advocate.md` §1.3.2) — MSYS2/Mintty named-pipe fallback:** Accepted as a documented trade-off; falling back to `--plain` when `os.Stdout.Stat()` is not a character device is safer for piped CI scripts than risking raw-mode hangs on Windows.
- **Devil's Advocate (`devils-advocate.md` §4 row 8) — `plain.go` Unicode symbols (`✈`, `•`):** Noted for TUI Engineer within `internal/report/` (within M5 write-set) to verify/provide ASCII-safe rendering where appropriate.

## Reversal Condition
**Revisit if these versions fail to build or misbehave on Windows `conhost.exe` during manual verification** (falling back to the tested Charm v1 pins `bubbletea v1.3.11`, `lipgloss v1.1.1`, `bubbles v1.0.1`, or adjusting border/ASCII rendering).
