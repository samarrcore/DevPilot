package probe

import (
	"strings"
	"unicode/utf8"

	"devpilot/internal/security"
)

const maxProbeDetailRunes = 160

// sanitizeProbeDetail truncates multi-line output at the first newline, strips
// terminal control sequences, redacts paths/usernames/secrets, and caps length
// to 160 runes.
func sanitizeProbeDetail(s string) string {
	if idx := strings.IndexAny(s, "\r\n"); idx != -1 {
		s = s[:idx]
	}
	s = security.StripControlSequences(s)
	s = security.RedactString(s)
	if utf8.RuneCountInString(s) > maxProbeDetailRunes {
		runes := []rune(s)
		s = string(runes[:maxProbeDetailRunes])
	}
	return s
}
