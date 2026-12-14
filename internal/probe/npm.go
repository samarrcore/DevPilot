package probe

import (
	"context"
	"regexp"
	"strings"

	"devpilot/internal/security"
)

var npmVersionRegex = regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)

// ProbeNpm safely checks for the presence and version of npm on the system.
func ProbeNpm(ctx context.Context, execer Execer) ToolResult {
	res := ToolResult{Name: "npm"}

	path, err := execer.LookPath("npm")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyLookPathError(err, "npm executable was not found on PATH")
		res.Error = res.ProbeError
		return res
	}
	res.Path = sanitizeProbeDetail(security.RedactPath(path))

	stdout, stderr, err := execer.Run(ctx, "npm", "-v")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyRunFailure(err, stderr)
		res.Error = res.ProbeError
		return res
	}

	res.RawOutput = sanitizeProbeDetail(stdout)
	matches := npmVersionRegex.FindStringSubmatch(stdout)
	if len(matches) >= 2 {
		res.Found = true
		res.Version = matches[1]
	} else {
		res.Found = false
		res.FailureType = FailureMalformedOutput
		res.ProbeError = sanitizeProbeDetail("unrecognized npm version output: " + strings.TrimSpace(stdout))
		res.Error = res.ProbeError
	}

	return res
}
