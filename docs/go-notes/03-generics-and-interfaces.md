# Generics (`runSafely[T any]`) and Interfaces for Testing (`io.Writer`, `flag`)

`runSafely[T any]` in `cmd/devpilot/probes.go` uses a Go type parameter `[T any]` so one panic-safe wrapper handles distinct probe result structs (`probe.NodeResult`, `probe.ToolResult`, `probe.AndroidSDKResult`, `probe.WindowsEnvResult`):

```go
func runSafely[T any](probeName string, fn func() (T, error)) (res T, failed *model.Finding)
// Callers keep concrete result types without type assertions:
nodeActual, nodeFail := runSafely("node", func() (probe.NodeResult, error) {
	return deps.Probes.Node(ctx, deps.Execer)
})
```

For deterministic CLI testing, `cmd/devpilot/main.go` injects `io.Writer` fields (`Deps.Stdout`, `Deps.Stderr`) and configures `flag.NewFlagSet("preflight", flag.ContinueOnError)` with `fs.SetOutput(io.Discard)`. `ContinueOnError` makes `fs.Parse(args)` return an `error` (such as `flag.ErrHelp`) instead of calling `os.Exit(2)`, while `io.Writer` accepts `os.Stdout` in production and `*bytes.Buffer` in tests.

**Vs. Python / TypeScript / Java:** `[T any]` works like Java/TypeScript generics (`<T>`) to preserve concrete return types without runtime casts. Unlike Java's explicit `implements`, Go interfaces like `io.Writer` are structural (compile-time duck typing, like TypeScript interfaces): any type implementing `Write([]byte) (int, error)` fits automatically.
