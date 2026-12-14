package rules

import (
	"regexp"

	"devpilot/internal/model"
	"devpilot/internal/security"
)

var redactedProfilePrefixRegex = regexp.MustCompile(`(?i)[A-Za-z]:[\\/]Users[\\/](?:<redacted-user>|<user>)`)

// failureSeverity maps any non-empty probe FailureType to Caution (ADR 0006),
// returning missingSeverity when FailureType is empty (genuine LookPath miss).
func failureSeverity(failureType string, missingSeverity model.Severity) model.Severity {
	if failureType != "" {
		return model.SeverityCaution
	}
	return missingSeverity
}

// probeReady reports whether a probe succeeded without a failure marker.
func probeReady(found bool, failureType string) bool {
	return found && failureSeverity(failureType, "") == ""
}

func failureStatusAndDetail(failureType, probeErr, legacyErr string) (string, string) {
	detail := probeErr
	if detail == "" {
		detail = legacyErr
	}
	detail = sanitizeRuleText(detail)
	if failureType == "" {
		return "missing", detail
	}
	return "probe_" + sanitizeRuleText(failureType), detail
}

func sanitizeRuleText(s string) string {
	s = security.RedactString(s)
	return redactedProfilePrefixRegex.ReplaceAllString(s, "~")
}

func sanitizeRulePath(p string) string {
	p = security.RedactPath(p)
	p = security.RedactString(p)
	return redactedProfilePrefixRegex.ReplaceAllString(p, "~")
}

func sanitizeFinding(f model.Finding) model.Finding {
	f.ID = security.StripControlSequences(f.ID)
	f.Title = sanitizeRuleText(f.Title)
	f.Verify = security.StripControlSequences(f.Verify)
	for i := range f.Evidence {
		f.Evidence[i].Key = security.StripControlSequences(f.Evidence[i].Key)
		f.Evidence[i].Value = sanitizeRulePath(f.Evidence[i].Value)
		f.Evidence[i].Source = sanitizeRuleText(f.Evidence[i].Source)
	}
	if f.Fix != nil {
		f.Fix.Title = sanitizeRuleText(f.Fix.Title)
		f.Fix.Explanation = sanitizeRuleText(f.Fix.Explanation)
	}
	return f
}
