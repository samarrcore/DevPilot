package probe

import (
	"context"
	"regexp"
	"strings"

	"devpilot/internal/security"
)

var adbVersionRegex = regexp.MustCompile(`(?i)Android Debug Bridge version (\d+\.\d+\.\d+)`)

// ProbeAdb safely checks for the presence and version of Android Debug Bridge (ADB).
func ProbeAdb(ctx context.Context, execer Execer) ToolResult {
	res := ToolResult{Name: "adb"}

	path, err := execer.LookPath("adb")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyLookPathError(err, "adb executable was not found on PATH")
		res.Error = res.ProbeError
		return res
	}
	res.Path = sanitizeProbeDetail(security.RedactPath(path))

	stdout, stderr, err := execer.Run(ctx, "adb", "version")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyRunFailure(err, stderr)
		res.Error = res.ProbeError
		return res
	}

	combined := strings.TrimSpace(stdout + "\n" + stderr)
	res.RawOutput = sanitizeProbeDetail(combined)

	matches := adbVersionRegex.FindStringSubmatch(combined)
	if len(matches) >= 2 {
		res.Found = true
		res.Version = matches[1]
	} else {
		res.Found = false
		res.FailureType = FailureMalformedOutput
		res.ProbeError = sanitizeProbeDetail("unrecognized adb version output: " + combined)
		res.Error = res.ProbeError
	}

	return res
}
