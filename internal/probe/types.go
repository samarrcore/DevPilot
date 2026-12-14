package probe

import (
	"context"
	"errors"
)

const (
	FailureTimeout         = "timeout"
	FailureExecError       = "exec_error"
	FailureSecurityBlocked = "security_blocked"
	FailureMalformedOutput = "malformed_output"
)

// ToolResult represents the outcome of probing a CLI tool or runtime.
type ToolResult struct {
	Name        string `json:"name"`
	Found       bool   `json:"found"`
	FailureType string `json:"failure_type,omitempty"`
	Version     string `json:"version"`
	RawOutput   string `json:"raw_output"`
	Path        string `json:"path"`
	Error       string `json:"error,omitempty"`
	ProbeError  string `json:"probe_error,omitempty"`
}

func classifyExecError(err error) string {
	switch {
	case errors.Is(err, ErrProbeTimeout) || errors.Is(err, context.DeadlineExceeded):
		return FailureTimeout
	case errors.Is(err, ErrSecurityViolation):
		return FailureSecurityBlocked
	default:
		return FailureExecError
	}
}

func classifyLookPathError(err error, missingMsg string) (failureType, detail string) {
	if errors.Is(err, ErrSecurityViolation) {
		return FailureSecurityBlocked, sanitizeProbeDetail(err.Error())
	}
	return "", sanitizeProbeDetail(missingMsg)
}

func classifyRunFailure(err error, stderr string) (failureType, detail string) {
	errMsg := err.Error()
	if stderr != "" && !errors.Is(err, ErrProbeTimeout) && !errors.Is(err, ErrSecurityViolation) {
		errMsg = stderr
	}
	return classifyExecError(err), sanitizeProbeDetail(errMsg)
}
