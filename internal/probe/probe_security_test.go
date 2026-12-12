package probe

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Proves ADR 0009 §1 & ADR 0006: OSExecer.Run wraps forced timeouts with a timeout-identifying error.
func TestProbeSecurity_ForcedTimeout(t *testing.T) {
	execer := &OSExecer{Timeout: 1 * time.Nanosecond}
	_, _, err := execer.Run(context.Background(), "git", "--version")
	if err == nil {
		t.Fatalf("expected timeout error from OSExecer.Run, got nil")
	}
	lower := strings.ToLower(err.Error())
	if !strings.Contains(lower, "timeout") && !strings.Contains(lower, "timed out") {
		t.Fatalf("expected timeout-identifying error message (e.g. ErrProbeTimeout), got: %q", err.Error())
	}
}

// Proves ADR 0009 §1: Probe Error detail length is bounded (<= 160 runes) and strips raw stack traces.
func TestProbeSecurity_BoundedErrorAndNoRawStack(t *testing.T) {
	longStack := "fatal error: unexpected signal\ngoroutine 1 [running]:\nruntime/debug.Stack()\n" + strings.Repeat("A", 240)
	mock := &mockExecer{
		lookPathFn: func(file string) (string, error) {
			return `C:\Program Files\nodejs\node.exe`, nil
		},
		runFn: func(ctx context.Context, command string, args ...string) (string, string, error) {
			return "", longStack, errors.New("exit status 2")
		},
	}

	nodeRes := ProbeNode(context.Background(), mock)
	if utf8.RuneCountInString(nodeRes.Error) > 160 {
		t.Errorf("ProbeNode.Error exceeds 160 runes (%d): %q", utf8.RuneCountInString(nodeRes.Error), nodeRes.Error)
	}
	if strings.Contains(nodeRes.Error, "goroutine ") || strings.Contains(nodeRes.Error, "runtime/debug") {
		t.Errorf("ProbeNode.Error leaked raw stack trace markers: %q", nodeRes.Error)
	}

	gitRes := ProbeGit(context.Background(), mock)
	if utf8.RuneCountInString(gitRes.Error) > 160 {
		t.Errorf("ProbeGit.Error exceeds 160 runes (%d): %q", utf8.RuneCountInString(gitRes.Error), gitRes.Error)
	}
	if strings.Contains(gitRes.Error, "goroutine ") || strings.Contains(gitRes.Error, "runtime/debug") {
		t.Errorf("ProbeGit.Error leaked raw stack trace markers: %q", gitRes.Error)
	}
}

// Proves ADR 0009 §1: Probe Error and RawOutput redact usernames, tokens, and ANSI/OSC/C1 control sequences.
func TestProbeSecurity_RedactsSecretsAndControls(t *testing.T) {
	adversarial := "\x1b[31mC:\\Users\\fakeuser99\\repo\x1b[0m \x1b]0;title\x07 \u009b31m Bearer tok_secret_123456 ghp_1234567890abcdef1234567890abcdef1234 AKIAIOSFODNN7EXAMPLE"
	mock := &mockExecer{
		lookPathFn: func(file string) (string, error) {
			return `C:\Users\fakeuser99\tools\node.exe`, nil
		},
		runFn: func(ctx context.Context, command string, args ...string) (string, string, error) {
			return adversarial, adversarial, errors.New(adversarial)
		},
	}

	res := ProbeNode(context.Background(), mock)
	for _, field := range []struct {
		name string
		val  string
	}{
		{"Error", res.Error},
		{"RawOutput", res.RawOutput},
		{"Path", res.Path},
	} {
		for _, forbidden := range []string{"fakeuser99", "tok_secret_123456", "ghp_123456", "AKIAIOSFODNN7EXAMPLE", "\x1b", "\u009b"} {
			if strings.Contains(field.val, forbidden) {
				t.Errorf("ProbeNode.%s leaked %q: %q", field.name, forbidden, field.val)
			}
		}
	}
}

// Proves ADR 0009 §1 & ADR 0006: OSExecer security blocks redact paths/usernames and wrap a sentinel error.
func TestProbeSecurity_SecurityBlockRedactedAndTyped(t *testing.T) {
	execer := NewOSExecer()

	_, _, err := execer.Run(context.Background(), `C:\Users\fakeuser99\evil.exe`, "-v")
	if err == nil {
		t.Fatalf("expected security error for unallowlisted command, got nil")
	}
	if strings.Contains(err.Error(), "fakeuser99") {
		t.Errorf("security block error leaked username: %q", err.Error())
	}
	if errors.Unwrap(err) == nil {
		t.Errorf("expected security block error to wrap a typed sentinel (ErrSecurityViolation), got unwrapped error: %q", err.Error())
	}

	_, _, argErr := execer.Run(context.Background(), "node", "--eval", "C:\\Users\\fakeuser99\\secret")
	if argErr == nil {
		t.Fatalf("expected security error for disallowed args, got nil")
	}
	if strings.Contains(argErr.Error(), "fakeuser99") {
		t.Errorf("security arg block error leaked username: %q", argErr.Error())
	}
	if errors.Unwrap(argErr) == nil {
		t.Errorf("expected security arg block error to wrap a typed sentinel, got unwrapped error: %q", argErr.Error())
	}
}
