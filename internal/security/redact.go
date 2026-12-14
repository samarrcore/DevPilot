package security

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"devpilot/internal/model"
)

var (
	proxyURLRegex = regexp.MustCompile(`(?i)(https?://)[^:\s/@"']+?:[^\s/@"']+@`)
	tokenRegex    = regexp.MustCompile(
		`\b(?i:bearer)\s+[A-Za-z0-9_\-\.=+/]{6,}` +
			`|\bgh[pousr]_[A-Za-z0-9]{20,}` +
			`|\bgithub_pat_[A-Za-z0-9_]{20,}` +
			`|\bxox[baprs]-[0-9A-Za-z-]{10,}` +
			`|\bAKIA[0-9A-Z]{16}\b` +
			`|\bAIza[0-9A-Za-z\-_]{35}\b` +
			`|\bnpm_[A-Za-z0-9]{10,}` +
			`|\bsk-[A-Za-z0-9_\-]{20,}` +
			`|\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`,
	)
	secretEnvRegex = regexp.MustCompile(
		`(?i)\b(access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|npm[_-]?token|auth[_-]?token|api[_-]?key|secret|password|token)\s*[:=]\s*(?:"[^"\r\n]+"|'[^'\r\n]+'|"[^"\r\n]*$|'[^'\r\n]*$|\S+)`,
	)
	sgrSequenceRegex        = regexp.MustCompile(`\x1b\[([0-9;:]*)m`)
	oscColorRegex           = regexp.MustCompile(`\x1b\](?:10|11|12);`)
	genericUserSegmentRegex = regexp.MustCompile(`(?i)([\\/]Users[\\/]|/home/)([^\\/"'\s,;:\)\]]+)`)
)

// reservedHostWords lists common short words, tool names, and DevPilot domain
// terms that must never be replaced if a workstation happens to use one as its
// hostname (prevents corrupting rule IDs like RULE-NODE-OK or Verify commands
// like "node -v").
var reservedHostWords = map[string]bool{
	"dev":          true,
	"node":         true,
	"npm":          true,
	"git":          true,
	"java":         true,
	"adb":          true,
	"gradle":       true,
	"expo":         true,
	"clear":        true,
	"caution":      true,
	"grounded":     true,
	"low":          true,
	"medium":       true,
	"high":         true,
	"tool":         true,
	"version":      true,
	"rule":         true,
	"tooling":      true,
	"dependencies": true,
	"machine":      true,
	"code":         true,
	"user":         true,
	"host":         true,
	"probe":        true,
	"file":         true,
	"env":          true,
	"path":         true,
	"error":        true,
	"info":         true,
	"warn":         true,
	"localhost":    true,
}

// StripControlSequences removes terminal escape sequences and unsafe control
// characters while preserving safe layout whitespace (\n and \t) and valid
// multi-byte UTF-8 text.
func StripControlSequences(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))

	i := 0
	for i < len(s) {
		ch := s[i]
		if ch == 0x1b {
			i = skipESCSequence(s, i)
			continue
		}
		if ch == '\r' {
			if i+1 < len(s) && s[i+1] == '\n' {
				b.WriteByte('\n')
				i += 2
			} else {
				b.WriteByte(' ')
				i++
			}
			continue
		}
		if ch == '\n' || ch == '\t' {
			b.WriteByte(ch)
			i++
			continue
		}
		if ch < 0x20 || ch == 0x7f {
			i++
			continue
		}
		if ch < 0x80 {
			b.WriteByte(ch)
			i++
			continue
		}

		// Decode UTF-8 so continuation bytes (0x80-0x9F) inside valid runes like
		// '•' or '✈' are preserved, while C1 runes (U+0080-U+009F) and invalid raw
		// C1 bytes (0x80-0x9F) are stripped.
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if ch >= 0x80 && ch <= 0x9F {
				i = skipC1Sequence(s, i+1, rune(ch))
				continue
			}
			b.WriteByte(ch)
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9F {
			i = skipC1Sequence(s, i+size, r)
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func skipESCSequence(s string, idx int) int {
	if idx+1 >= len(s) {
		return idx + 1
	}
	next := s[idx+1]
	switch {
	case next == '[':
		// CSI: ESC [ params (0x30-0x3F) intermediates (0x20-0x2F) final (0x40-0x7E)
		j := idx + 2
		for j < len(s) {
			c := s[j]
			if c >= 0x40 && c <= 0x7E {
				return j + 1
			}
			if (c >= 0x30 && c <= 0x3F) || (c >= 0x20 && c <= 0x2F) {
				j++
				continue
			}
			break
		}
		return idx + 2

	case next == ']' || next == 'P' || next == 'X' || next == '^' || next == '_':
		// OSC, DCS, SOS, PM, APC terminated by ST (ESC \) or BEL (0x07 for OSC) or C1 ST.
		j := idx + 2
		for j < len(s) {
			c := s[j]
			if c == 0x07 {
				return j + 1
			}
			if c == 0x1b {
				if j+1 < len(s) && s[j+1] == '\\' {
					return j + 2
				}
				break
			}
			if c == 0x9c {
				return j + 1
			}
			if c == 0xc2 && j+1 < len(s) && s[j+1] == 0x9c {
				return j + 2
			}
			if c == '\n' || c == '\r' {
				break
			}
			j++
		}
		return idx + 2

	case next >= 0x20 && next <= 0x2F:
		// nF escape sequence: ESC + intermediate bytes (0x20-0x2F) + final (0x30-0x7E)
		j := idx + 2
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2F {
			j++
		}
		if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7E {
			return j + 1
		}
		return idx + 1

	case next >= 0x30 && next <= 0x7E:
		// 2-byte Fp / Fe / Fs escape sequence.
		return idx + 2

	default:
		return idx + 1
	}
}

func skipC1Sequence(s string, afterStart int, r rune) int {
	switch r {
	case 0x9B: // C1 CSI
		j := afterStart
		for j < len(s) {
			c := s[j]
			if c >= 0x40 && c <= 0x7E {
				return j + 1
			}
			if (c >= 0x30 && c <= 0x3F) || (c >= 0x20 && c <= 0x2F) {
				j++
				continue
			}
			break
		}
		return afterStart

	case 0x9D, 0x90, 0x98, 0x9E, 0x9F: // C1 OSC, DCS, SOS, PM, APC
		j := afterStart
		for j < len(s) {
			c := s[j]
			if r == 0x9D && c == 0x07 {
				return j + 1
			}
			if c == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2
			}
			if c == 0x9c {
				return j + 1
			}
			if c == 0xc2 && j+1 < len(s) && s[j+1] == 0x9c {
				return j + 2
			}
			if c == '\n' || c == '\r' || c == 0x1b {
				break
			}
			j++
		}
		return afterStart

	default:
		return afterStart
	}
}

// RedactPath replaces user profile directories and usernames in file paths
// with generic placeholders (~, <user>) to prevent leaking PII, and strips
// any terminal control sequences.
func RedactPath(path string) string {
	path = StripControlSequences(path)
	if path == "" {
		return ""
	}

	var matched bool
	path, matched = replacePathPrefix(path, os.Getenv("USERPROFILE"), "~")
	if !matched {
		path, matched = replacePathPrefix(path, os.Getenv("HOME"), "~")
	}
	if !matched {
		path, matched = replacePathPrefix(path, os.Getenv("LOCALAPPDATA"), filepath.Join("~", "AppData", "Local"))
	}
	if !matched {
		path, _ = replacePathPrefix(path, os.Getenv("APPDATA"), filepath.Join("~", "AppData", "Roaming"))
	}

	path = redactUsersHomeInText(path, os.Getenv("USERNAME"))
	if user := os.Getenv("USER"); user != "" && !strings.EqualFold(user, os.Getenv("USERNAME")) {
		path = redactUsersHomeInText(path, user)
	}
	path = redactGenericUserSegments(path)

	return path
}

func trimNonRootTrailingSlashes(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "~" || p == "/" || p == `\` {
		return ""
	}
	if len(p) == 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return ""
	}
	trimmed := strings.TrimRight(p, `/\`)
	if trimmed == "" || (len(trimmed) == 2 && trimmed[1] == ':') {
		return ""
	}
	return trimmed
}

func replacePathPrefix(path, rawPrefix, replacement string) (string, bool) {
	prefix := trimNonRootTrailingSlashes(rawPrefix)
	if prefix == "" || len(path) < len(prefix) {
		return path, false
	}
	if !equalFoldNormalizedSlashes(path[:len(prefix)], prefix) {
		return path, false
	}
	if len(path) > len(prefix) && path[len(prefix)] != '/' && path[len(prefix)] != '\\' {
		return path, false
	}
	rel := path[len(prefix):]
	return filepath.Join(replacement, rel), true
}

func equalFoldNormalizedSlashes(a, b string) bool {
	na := strings.ReplaceAll(a, "/", `\`)
	nb := strings.ReplaceAll(b, "/", `\`)
	return strings.EqualFold(na, nb)
}

func redactUsersHomeInText(s, username string) string {
	username = strings.TrimSpace(username)
	if username == "" {
		return s
	}
	reUser := regexp.MustCompile(`(?i)([\\/](?:Users|home)[\\/])` + regexp.QuoteMeta(username) + `([\\/]|["'\s,;:\)\]]|$)`)
	return reUser.ReplaceAllString(s, "${1}<user>${2}")
}

func redactGenericUserSegments(s string) string {
	return genericUserSegmentRegex.ReplaceAllStringFunc(s, func(m string) string {
		sub := genericUserSegmentRegex.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		if sub[2] == "<user>" || sub[2] == "<redacted-user>" {
			return m
		}
		return sub[1] + "<redacted-user>"
	})
}

// RedactString sanitizes arbitrary string output from probes, error logs,
// reports, and JSON by stripping control sequences and redacting paths,
// usernames, tokens/secrets, and hostnames.
func RedactString(s string) string {
	s = StripControlSequences(s)
	if s == "" {
		return ""
	}
	s = redactPathsAndSecrets(s)
	s = redactHostnames(s)
	return s
}

func redactPathsAndSecrets(s string) string {
	if s == "" {
		return ""
	}

	// 1. Redact user/app-data directory prefixes with separator/delimiter boundaries.
	s = replacePathPrefixInText(s, os.Getenv("USERPROFILE"), "~")
	s = replacePathPrefixInText(s, os.Getenv("HOME"), "~")
	s = replacePathPrefixInText(s, os.Getenv("LOCALAPPDATA"), "~/AppData/Local")
	s = replacePathPrefixInText(s, os.Getenv("APPDATA"), "~/AppData/Roaming")

	// 2. Redact username in standard /Users/<user> or /home/<user> paths.
	s = redactUsersHomeInText(s, os.Getenv("USERNAME"))
	if user := os.Getenv("USER"); user != "" && !strings.EqualFold(user, os.Getenv("USERNAME")) {
		s = redactUsersHomeInText(s, user)
	}
	s = redactGenericUserSegments(s)

	// 3. Redact proxy credentials, tokens, and key/value secrets before hostnames
	// so a hostname inside a credential cannot split a token match.
	s = proxyURLRegex.ReplaceAllString(s, "${1}<redacted-secret>@")
	s = tokenRegex.ReplaceAllString(s, "<redacted-token>")
	s = secretEnvRegex.ReplaceAllString(s, "${1}: <redacted-secret>")

	return s
}

func replacePathPrefixInText(s, rawPrefix, replacement string) string {
	prefix := trimNonRootTrailingSlashes(rawPrefix)
	if prefix == "" {
		return s
	}

	var pattern strings.Builder
	pattern.WriteString("(?i)")
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if c == '/' || c == '\\' {
			pattern.WriteString(`[\\/]`)
		} else {
			pattern.WriteString(regexp.QuoteMeta(string(c)))
		}
	}

	re := regexp.MustCompile(pattern.String())
	matches := re.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return s
	}

	var out strings.Builder
	last := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if start > 0 && isAlphaNumOrUnderscore(s[start-1]) {
			continue
		}
		if end < len(s) && !isPathBoundaryChar(s[end]) {
			continue
		}
		out.WriteString(s[last:start])
		out.WriteString(replacement)
		last = end
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

func isAlphaNumOrUnderscore(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isPathBoundaryChar(b byte) bool {
	switch b {
	case '/', '\\', ' ', '\t', '\n', '"', '\'', ';', ':', ',', ')', ']', '}':
		return true
	default:
		return false
	}
}

func redactHostnames(s string) string {
	candidates := collectHostnameCandidates()
	for _, host := range candidates {
		s = replaceHostnameWithBoundaries(s, host)
	}
	return s
}

func collectHostnameCandidates() []string {
	seen := make(map[string]bool)
	var list []string
	add := func(h string) {
		h = strings.TrimSpace(h)
		if len(h) <= 2 {
			return
		}
		lower := strings.ToLower(h)
		if reservedHostWords[lower] || seen[lower] {
			return
		}
		seen[lower] = true
		list = append(list, h)
	}

	if comp := os.Getenv("COMPUTERNAME"); comp != "" {
		add(comp)
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		add(host)
		if dot := strings.IndexByte(host, '.'); dot > 0 {
			add(host[:dot])
		}
	}

	// Replace longest hostnames first (e.g. FQDN before short hostname).
	sort.Slice(list, func(i, j int) bool {
		return len(list[i]) > len(list[j])
	})
	return list
}

func replaceHostnameWithBoundaries(s, host string) string {
	re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(host))
	matches := re.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return s
	}

	var out strings.Builder
	last := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if start > 0 && isHostTokenChar(s[start-1]) {
			continue
		}
		if end < len(s) && isHostTokenChar(s[end]) {
			continue
		}
		out.WriteString(s[last:start])
		out.WriteString("<host>")
		last = end
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

func isHostTokenChar(b byte) bool {
	return isAlphaNumOrUnderscore(b) || b == '-'
}

// SanitizeReport returns a nil-safe deep copy of r with all fields sanitized
// against PII/secret leakage and terminal escape injection. Structural IDs,
// enums, and fixed verify commands avoid hostname replacement so machine-readable
// identifiers like RULE-NODE-OK and "node -v" are never corrupted.
func SanitizeReport(r *model.Report) *model.Report {
	if r == nil {
		return nil
	}

	out := &model.Report{
		Timestamp: r.Timestamp,
		TargetDir: RedactString(RedactPath(r.TargetDir)),
		Summary:   r.Summary,
	}

	if r.Findings != nil {
		out.Findings = make([]model.Finding, len(r.Findings))
		for i, f := range r.Findings {
			nf := model.Finding{
				ID:       StripControlSequences(f.ID),
				Title:    RedactString(f.Title),
				Category: model.Category(StripControlSequences(string(f.Category))),
				Severity: model.Severity(StripControlSequences(string(f.Severity))),
				Risk:     model.RiskLevel(StripControlSequences(string(f.Risk))),
				Verify:   redactPathsAndSecrets(StripControlSequences(f.Verify)),
			}

			if f.Evidence != nil {
				nf.Evidence = make([]model.Evidence, len(f.Evidence))
				for j, ev := range f.Evidence {
					val := ev.Value
					if looksLikePathOrHome(val) {
						val = RedactPath(val)
					}
					nf.Evidence[j] = model.Evidence{
						Key:    StripControlSequences(ev.Key),
						Value:  RedactString(val),
						Source: RedactString(ev.Source),
					}
				}
			}

			if f.Fix != nil {
				nfix := &model.Fix{
					ActionType:  model.ActionType(StripControlSequences(string(f.Fix.ActionType))),
					Title:       RedactString(f.Fix.Title),
					Explanation: RedactString(f.Fix.Explanation),
				}
				if f.Fix.Params != nil {
					nfix.Params = make(map[string]string, len(f.Fix.Params))
					for k, v := range f.Fix.Params {
						nfix.Params[StripControlSequences(k)] = RedactString(v)
					}
				}
				nf.Fix = nfix
			}

			out.Findings[i] = nf
		}
	}

	return out
}

func looksLikePathOrHome(s string) bool {
	if strings.ContainsAny(s, `/\`) {
		return true
	}
	for _, envName := range []string{"USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA"} {
		if v := os.Getenv(envName); v != "" && strings.Contains(strings.ToLower(s), strings.ToLower(v)) {
			return true
		}
	}
	return false
}

// ValidateNoColorOutput enforces extended NO_COLOR and escape-control checks:
// it rejects any C1 control byte/rune (0x80-0x9F / U+0080-U+009F), any color
// OSC sequence (10/11/12), and any SGR sequence (including semicolon ';' and
// ITU-T T.416 colon ':' subparameters) setting foreground, background, or
// underline color (30-38, 40-48, 58, 90-97, 100-107).
func ValidateNoColorOutput(s string) error {
	for i := 0; i < len(s); {
		ch := s[i]
		if ch < 0x80 {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if ch >= 0x80 && ch <= 0x9F {
				return fmt.Errorf("forbidden raw C1 control byte 0x%02X at offset %d", ch, i)
			}
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9F {
			return fmt.Errorf("forbidden C1 control rune U+%04X at offset %d", r, i)
		}
		i += size
	}

	if loc := oscColorRegex.FindString(s); loc != "" {
		return fmt.Errorf("forbidden OSC color sequence %q", loc)
	}

	matches := sgrSequenceRegex.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		params := m[1]
		if params == "" {
			continue
		}
		parts := strings.Split(params, ";")
		for idx := 0; idx < len(parts); idx++ {
			part := parts[idx]
			if part == "" {
				continue
			}
			subparts := strings.Split(part, ":")
			if subparts[0] == "" {
				continue
			}
			code, err := strconv.Atoi(subparts[0])
			if err != nil {
				continue
			}
			if isForbiddenColorSGR(code) {
				return fmt.Errorf("forbidden color SGR code %d in %q", code, m[0])
			}
		}
	}

	return nil
}

func isForbiddenColorSGR(code int) bool {
	return (code >= 30 && code <= 38) ||
		(code >= 40 && code <= 48) ||
		code == 58 ||
		(code >= 90 && code <= 97) ||
		(code >= 100 && code <= 107)
}
