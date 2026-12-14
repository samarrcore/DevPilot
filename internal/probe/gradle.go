package probe

import (
	"context"
	"regexp"
	"strings"

	"devpilot/internal/security"
)

var gradleVersionRegex = regexp.MustCompile(`(?i)Gradle\s+(\d+\.\d+(?:\.\d+)?)`)

// ProbeGradle safely checks for the presence and version of system Gradle.
func ProbeGradle(ctx context.Context, execer Execer) ToolResult {
	res := ToolResult{Name: "gradle"}

	path, err := execer.LookPath("gradle")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyLookPathError(err, "gradle executable was not found on PATH")
		res.Error = res.ProbeError
		return res
	}
	res.Path = sanitizeProbeDetail(security.RedactPath(path))

	stdout, stderr, err := execer.Run(ctx, "gradle", "-v")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyRunFailure(err, stderr)
		res.Error = res.ProbeError
		return res
	}

	combined := strings.TrimSpace(stdout + "\n" + stderr)
	res.RawOutput = sanitizeProbeDetail(combined)

	matches := gradleVersionRegex.FindStringSubmatch(combined)
	if len(matches) >= 2 {
		res.Found = true
		res.Version = matches[1]
	} else {
		res.Found = false
		res.FailureType = FailureMalformedOutput
		res.ProbeError = sanitizeProbeDetail("unrecognized gradle version output: " + combined)
		res.Error = res.ProbeError
	}

	return res
}
