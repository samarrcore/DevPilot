package probe

import (
	"context"
	"regexp"
	"strings"

	"devpilot/internal/security"
)

var gitVersionRegex = regexp.MustCompile(`git version (\d+\.\d+\.\d+)`)

// ProbeGit safely checks for the presence and version of git on the system.
func ProbeGit(ctx context.Context, execer Execer) ToolResult {
	res := ToolResult{Name: "git"}

	path, err := execer.LookPath("git")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyLookPathError(err, "git executable was not found on PATH")
		res.Error = res.ProbeError
		return res
	}
	res.Path = sanitizeProbeDetail(security.RedactPath(path))

	stdout, stderr, err := execer.Run(ctx, "git", "--version")
	if err != nil {
		res.Found = false
		res.FailureType, res.ProbeError = classifyRunFailure(err, stderr)
		res.Error = res.ProbeError
		return res
	}

	res.RawOutput = sanitizeProbeDetail(stdout)
	matches := gitVersionRegex.FindStringSubmatch(stdout)
	if len(matches) >= 2 {
		res.Found = true
		res.Version = matches[1]
	} else {
		res.Found = false
		res.FailureType = FailureMalformedOutput
		res.ProbeError = sanitizeProbeDetail("unrecognized git version output: " + strings.TrimSpace(stdout))
		res.Error = res.ProbeError
	}

	return res
}
