package probe

import (
	"context"
	"regexp"

	"devpilot/internal/security"
)

// NodeResult contains probed information about the local Node runtime.
type NodeResult struct {
	Found       bool   `json:"found"`
	FailureType string `json:"failure_type,omitempty"`
	Version     string `json:"version"`    // e.g. "20.11.0" (without leading 'v')
	RawOutput   string `json:"raw_output"` // e.g. "v20.11.0"
	Path        string `json:"path"`       // Redacted path to binary
	Error       string `json:"error,omitempty"`       // Redacted error message if failed
	ProbeError  string `json:"probe_error,omitempty"` // Redacted bounded probe error detail
}

var nodeVersionRegex = regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)

// ProbeNode safely checks for the presence and version of node.js on the system.
func ProbeNode(ctx context.Context, execer Execer) NodeResult {
	result := NodeResult{}

	// Locate binary path
	path, err := execer.LookPath("node")
	if err != nil {
		result.Found = false
		result.FailureType, result.ProbeError = classifyLookPathError(err, "Node.js executable was not found on PATH")
		result.Error = result.ProbeError
		return result
	}
	result.Path = sanitizeProbeDetail(security.RedactPath(path))

	// Run version probe
	stdout, stderr, err := execer.Run(ctx, "node", "-v")
	if err != nil {
		result.Found = false
		result.FailureType, result.ProbeError = classifyRunFailure(err, stderr)
		result.Error = result.ProbeError
		return result
	}

	result.RawOutput = sanitizeProbeDetail(stdout)
	matches := nodeVersionRegex.FindStringSubmatch(stdout)
	if len(matches) >= 2 {
		result.Found = true
		result.Version = matches[1]
	} else {
		// Found binary, but output was not recognized
		result.Found = false
		result.FailureType = FailureMalformedOutput
		result.ProbeError = sanitizeProbeDetail("unrecognized node version output: " + stdout)
		result.Error = result.ProbeError
	}

	return result
}
