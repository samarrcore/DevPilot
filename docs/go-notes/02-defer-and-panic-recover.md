# `defer`, `recover()`, and Named Return Values (`runSafely`)

Go separates expected failures (returned as `error` values) from unexpected crashes (`panic`). In `cmd/devpilot/probes.go`, `runSafely` wraps every probe call so a panicking probe degrades into a `Caution` finding instead of crashing the CLI:

```go
func runSafely[T any](probeName string, fn func() (T, error)) (res T, failed *model.Finding) {
	defer func() {
		if r := recover(); r != nil {
			f := buildProbeFailureFinding(probeName, "panic", fmt.Sprintf("probe panicked: %v", r))
			failed = &f
		}
	}()
	out, err := fn()
	// ... on err != nil, returns (res, &finding); otherwise returns (out, nil)
}
```

Three rules make this work: `defer` runs the closure when `runSafely` exits (even during a panic unwind), `recover()` only catches a panic when called directly inside a deferred function, and **named return values** `(res T, failed *model.Finding)` let the deferred closure assign `failed = &f` before control returns to `runPreflight` (leaving `res` at `T`'s zero value).

**Vs. Python / TypeScript / Java:** Those languages wrap throwing code in `try / catch / finally`. Go has no `try/catch`; `defer` plays the role of `finally`, and `recover()` converts a panic back into a normal return value only via named returns.
