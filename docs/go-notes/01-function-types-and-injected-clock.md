# Function Types and Injected Dependencies (`Clock` & `ProbeFuncs`)

In Go, a named function type can have methods just like a struct. In `internal/model/progress.go`, `Clock` is defined as `type Clock func() time.Time` with `func (c Clock) Now() time.Time`, which calls `c()` when non-nil or falls back to `time.Now()`. Because `time.Now` has the exact signature `func() time.Time`, `cmd/devpilot/main.go` assigns `d.Clock = time.Now` directly with no adapter.

```go
type Clock func() time.Time
func (c Clock) Now() time.Time { if c != nil { return c() }; return time.Now() }
// Tests inject a deterministic clock: Deps{Clock: func() time.Time { return fixed }}
```

For multi-function dependencies, `cmd/devpilot/probes.go` groups typed function fields into `ProbeFuncs` (`Node`, `Npm`, `AndroidSDK`, etc.) inside `Deps`, and `fillProbeDefaults` populates any `nil` fields from `DefaultProbeFuncs()`. Tests override only the probes they want to fail or panic.

**Vs. Python / TypeScript / Java:** Java requires a `@FunctionalInterface` or wrapper class to attach a `now()` method, and Python/TS typically pass plain callbacks or monkeypatch modules. Go lets a bare function type carry nil-safe methods (`Clock.Now()`), while struct fields of function types give lightweight, compile-checked dependency injection without single-method interface boilerplate.
