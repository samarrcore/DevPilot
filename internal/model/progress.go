package model

import "time"

// Clock returns the current wall-clock or deterministic test time.
// Callers may pass time.Now directly since func() time.Time is assignable to Clock.
type Clock func() time.Time

// Now returns c() when c is non-nil, falling back to time.Now().
func (c Clock) Now() time.Time {
	if c != nil {
		return c()
	}
	return time.Now()
}
