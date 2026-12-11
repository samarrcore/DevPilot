package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"devpilot/internal/infer"
	"devpilot/internal/model"
	"devpilot/internal/probe"
	"devpilot/internal/report"
	"devpilot/internal/rules"
	"devpilot/internal/security"
	"devpilot/internal/tui"
)

const version = "0.1.0-alpha"

// Deps bundles external dependencies so CLI routing, mode selection, clock timing,
// and probe failure handling can be tested deterministically without a real TTY.
type Deps struct {
	Clock     model.Clock
	Stdout    io.Writer
	Stderr    io.Writer
	IsTTY     func() bool
	Getenv    func(string) string
	Execer    probe.Execer
	Probes    ProbeFuncs
	RenderTUI func(w io.Writer, r *model.Report, noColor bool) error
	RunLive   func(targetDir string, deps Deps, noColor bool) int
}

func (d Deps) withDefaults() Deps {
	if d.Clock == nil {
		d.Clock = time.Now
	}
	if d.Stdout == nil {
		d.Stdout = os.Stdout
	}
	if d.Stderr == nil {
		d.Stderr = os.Stderr
	}
	if d.IsTTY == nil {
		d.IsTTY = defaultIsTTY
	}
	if d.Getenv == nil {
		d.Getenv = os.Getenv
	}
	if d.Execer == nil {
		d.Execer = probe.NewOSExecer()
	}
	d.Probes = fillProbeDefaults(d.Probes)
	if d.RenderTUI == nil {
		clock := d.Clock
		d.RenderTUI = func(w io.Writer, r *model.Report, noColor bool) error {
			restore := enableVirtualTerminal(w)
			defer restore()
			return tui.RenderStatic(w, r, tui.RenderOptions{
				NoColor: noColor,
				Clock:   clock,
			})
		}
	}
	return d
}

func defaultDeps() Deps {
	return Deps{
		RenderTUI: func(w io.Writer, r *model.Report, noColor bool) error {
			restore := enableVirtualTerminal(w)
			defer restore()
			return tui.RenderStatic(w, r, tui.RenderOptions{NoColor: noColor})
		},
		RunLive: runLivePreflight,
	}.withDefaults()
}

func defaultIsTTY() bool {
	stdoutInfo, err := os.Stdout.Stat()
	if err != nil || (stdoutInfo.Mode()&os.ModeCharDevice) == 0 {
		return false
	}
	stdinInfo, err := os.Stdin.Stat()
	if err != nil || (stdinInfo.Mode()&os.ModeCharDevice) == 0 {
		return false
	}
	return true
}

func main() {
	os.Exit(runCLI(os.Args[1:], defaultDeps()))
}

func runCLI(args []string, deps Deps) int {
	deps = deps.withDefaults()

	if len(args) == 0 {
		printUsage(deps.Stdout)
		return 2
	}

	command := args[0]

	switch command {
	case "preflight", "doctor":
		return runPreflight(args[1:], deps)
	case "version", "--version", "-v":
		fmt.Fprintf(deps.Stdout, "DevPilot v%s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(deps.Stdout)
		return 0
	default:
		// If user passes flags directly like `devpilot --json` without explicit `preflight` subcommand, default to preflight
		if strings.HasPrefix(command, "-") {
			return runPreflight(args, deps)
		}
		safeCmd := security.RedactString(security.RedactPath(command))
		writeStderrLine(deps.Stderr, fmt.Sprintf("Unknown command %q. Run 'devpilot help' for available commands.", safeCmd))
		return 2
	}
}

func printUsage(w io.Writer) {
	if w == nil {
		return
	}
	fmt.Fprint(w, `DevPilot - Local-first development environment flight doctor

Usage:
  devpilot preflight [flags]    Run environment preflight checks (alias: doctor)
  devpilot version              Show DevPilot version
  devpilot help                 Show this help message

Flags:
  --dir string    Target project directory (default ".")
  --json          Output structured JSON report
  --plain         Output plain text (default in non-TTY or CI)
`)
}

func writeStderrLine(w io.Writer, msg string) {
	if w == nil {
		return
	}
	clean := security.RedactString(msg)
	clean = strings.ReplaceAll(clean, "\n", " ")
	clean = strings.TrimSpace(clean)
	if clean != "" {
		fmt.Fprintln(w, clean)
	}
}

func formatFlagParseError(err error) string {
	msg := err.Error()
	// flag.Parse formats invalid flag values with %q, which escapes raw control
	// bytes and doubles backslashes before RedactString can strip them.
	if strings.Contains(msg, "invalid boolean value") || strings.Contains(msg, "invalid value") {
		return "Error parsing flags: invalid flag value. Run 'devpilot help' for usage."
	}
	return "Error parsing flags: " + security.RedactString(security.RedactPath(msg))
}

func isCIEnv(getenv func(string) string) bool {
	if getenv == nil {
		return false
	}
	return getenv("CI") != "" || getenv("GITHUB_ACTIONS") != "" || getenv("TF_BUILD") != ""
}

// shouldRunLive returns true only when stdout is an interactive TTY and --json,
// --plain, CI environment variables, and TERM=dumb are all false.
func shouldRunLive(jsonMode, plainMode, isTTY bool, getenv func(string) string) bool {
	if !isTTY || jsonMode || plainMode {
		return false
	}
	if isCIEnv(getenv) {
		return false
	}
	if getenv != nil && getenv("TERM") == "dumb" {
		return false
	}
	return true
}

func runPreflight(args []string, deps Deps) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dirFlag := fs.String("dir", ".", "Target project directory")
	jsonFlag := fs.Bool("json", false, "Output report as JSON")
	plainFlag := fs.Bool("plain", false, "Output plain text format")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(deps.Stdout)
			return 0
		}
		writeStderrLine(deps.Stderr, formatFlagParseError(err))
		return 2
	}

	if fs.NArg() > 0 {
		safeArg := security.RedactString(security.RedactPath(fs.Arg(0)))
		writeStderrLine(deps.Stderr, fmt.Sprintf("Unexpected positional argument %q. Run 'devpilot help' for usage.", safeArg))
		return 2
	}

	targetDir, err := filepath.Abs(*dirFlag)
	if err != nil {
		writeStderrLine(deps.Stderr, fmt.Sprintf("Error resolving directory: %v", err))
		return 2
	}

	info, err := os.Stat(targetDir)
	if err != nil || !info.IsDir() {
		safeDir := security.RedactString(security.RedactPath(*dirFlag))
		writeStderrLine(deps.Stderr, fmt.Sprintf("Error: directory %q does not exist", safeDir))
		return 2
	}

	conflictJSONPlain := *jsonFlag && *plainFlag
	if conflictJSONPlain {
		writeStderrLine(deps.Stderr, "Notice: --json and --plain cannot be used together; emitting JSON and exiting with code 2.")
	}

	if shouldRunLive(*jsonFlag, *plainFlag, deps.IsTTY(), deps.Getenv) && deps.RunLive != nil {
		noColor := deps.Getenv("NO_COLOR") != ""
		return deps.RunLive(targetDir, deps, noColor)
	}

	// Run preflight scan (infer, probes, rules) and assemble sanitized report
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rep := runPreflightScan(ctx, targetDir, deps, nil)

	// 5. Render report according to terminal mode precedence
	var renderErr error
	switch {
	case *jsonFlag:
		renderErr = report.RenderJSON(deps.Stdout, rep)
	case *plainFlag || !deps.IsTTY() || isCIEnv(deps.Getenv) || deps.Getenv("TERM") == "dumb":
		renderErr = report.RenderPlain(deps.Stdout, rep)
	case deps.RenderTUI != nil:
		noColor := deps.Getenv("NO_COLOR") != ""
		renderErr = deps.RenderTUI(deps.Stdout, rep, noColor)
	default:
		renderErr = report.RenderPlain(deps.Stdout, rep)
	}

	if renderErr != nil {
		writeStderrLine(deps.Stderr, fmt.Sprintf("Error rendering report: %v", renderErr))
		return 2
	}

	if conflictJSONPlain {
		return 2
	}
	if rep.Summary.Grounded > 0 {
		return 1
	}
	return 0
}

const defaultCoordinatorBufSize = 32

// startPreflightCoordinator runs the preflight scan in a background goroutine,
// emitting progress events onto a bounded channel (capacity 32) with ctx.Done()
// send guards and panic recovery, ending with ProgressReportReady before closing ch.
func startPreflightCoordinator(ctx context.Context, targetDir string, deps Deps) (<-chan model.ProgressEvent, <-chan struct{}) {
	return startPreflightCoordinatorWithCapacity(ctx, targetDir, deps, defaultCoordinatorBufSize, nil)
}

func startPreflightCoordinatorWithCapacity(
	ctx context.Context,
	targetDir string,
	deps Deps,
	bufSize int,
	hook func(),
) (<-chan model.ProgressEvent, <-chan struct{}) {
	deps = deps.withDefaults()
	ch := make(chan model.ProgressEvent, bufSize)
	done := make(chan struct{})

	send := func(ev model.ProgressEvent) bool {
		select {
		case ch <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}

	go func() {
		defer close(done)
		defer close(ch)
		defer func() {
			if r := recover(); r != nil {
				f := buildProbeFailureFinding("preflight", "panic", fmt.Sprintf("coordinator panicked: %v", r))
				stepEv := model.NewProgressEvent(model.ProgressStepFinished, deps.Clock)
				stepEv.StepID = "coordinator:panic"
				stepEv.Label = "Preflight check interrupted"
				stepEv.Severity = model.SeverityCaution
				stepEv.Note = "degraded (panic)"
				_ = send(stepEv)

				rep := &model.Report{
					Timestamp: deps.Clock.Now(),
					TargetDir: security.RedactPath(targetDir),
					Findings:  []model.Finding{f},
				}
				rep.ComputeSummary()
				readyEv := model.NewProgressEvent(model.ProgressReportReady, deps.Clock)
				readyEv.Report = security.SanitizeReport(rep)
				_ = send(readyEv)
			}
		}()

		if hook != nil {
			hook()
		}

		aborted := false
		rep := runPreflightScan(ctx, targetDir, deps, func(ev model.ProgressEvent) {
			if aborted {
				return
			}
			if !send(ev) {
				aborted = true
			}
		})
		if aborted || ctx.Err() != nil {
			return
		}

		readyEv := model.NewProgressEvent(model.ProgressReportReady, deps.Clock)
		readyEv.Report = security.SanitizeReport(rep)
		_ = send(readyEv)
	}()

	return ch, done
}

// runProgramWithPanicRecovery runs p under tea.WithoutCatchPanics() semantics.
// When Update/Init/View panics, Run() bypasses p.shutdown(), so this wrapper
// cancels the coordinator context, calls p.Kill() to stop the renderer and
// restore the terminal, and emits a single redacted summary line to stderr.
func runProgramWithPanicRecovery(
	p *tea.Program,
	cancel context.CancelFunc,
	stderr io.Writer,
) (finalModel tea.Model, runErr error, recovered bool) {
	defer func() {
		if r := recover(); r != nil {
			if cancel != nil {
				cancel()
			}
			if p != nil {
				p.Kill()
			}
			writeStderrLine(stderr, fmt.Sprintf("Pilot encountered an internal UI error: %v", r))
			recovered = true
		}
	}()
	finalModel, runErr = p.Run()
	return finalModel, runErr, false
}

func runLivePreflight(targetDir string, deps Deps, noColor bool) int {
	return runLivePreflightWithOptions(targetDir, deps, noColor)
}

func runLivePreflightWithOptions(targetDir string, deps Deps, noColor bool, extraOpts ...tea.ProgramOption) int {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ch, done := startPreflightCoordinator(ctx, targetDir, deps)
	m := tui.NewLiveModel(ctx, ch, cancel, tui.RenderOptions{
		NoColor: noColor,
		Clock:   deps.Clock,
	})

	opts := []tea.ProgramOption{
		tea.WithContext(ctx),
		tea.WithOutput(deps.Stdout),
		tea.WithoutCatchPanics(),
	}
	opts = append(opts, extraOpts...)

	p := tea.NewProgram(m, opts...)
	finalModel, runErr, recovered := runProgramWithPanicRecovery(p, cancel, deps.Stderr)
	cancel()
	<-done

	if recovered {
		return 1
	}
	if runErr != nil && !errors.Is(runErr, tea.ErrProgramKilled) {
		writeStderrLine(deps.Stderr, fmt.Sprintf("Error running live preflight UI: %v", runErr))
		return 1
	}

	lm, ok := finalModel.(tui.Model)
	if !ok || lm.Quitting() {
		return 0
	}

	rep := lm.Report()
	if rep == nil {
		writeStderrLine(deps.Stderr, "Preflight ended before a report was produced.")
		return 1
	}

	restoreVT := enableVirtualTerminal(deps.Stdout)
	renderErr := tui.RenderStatic(deps.Stdout, rep, tui.RenderOptions{
		NoColor: noColor,
		Clock:   deps.Clock,
	})
	restoreVT()
	if renderErr != nil {
		writeStderrLine(deps.Stderr, fmt.Sprintf("Error rendering report: %v", renderErr))
		return 2
	}

	if rep.Summary.Grounded > 0 {
		return 1
	}
	return 0
}

func runPreflightScan(ctx context.Context, targetDir string, deps Deps, emit func(model.ProgressEvent)) *model.Report {
	emitStep := func(kind model.ProgressKind, stepID, label, note string, sev model.Severity) {
		if emit == nil {
			return
		}
		ev := model.NewProgressEvent(kind, deps.Clock)
		ev.StepID = security.RedactString(security.StripControlSequences(stepID))
		ev.Label = security.RedactString(label)
		ev.Note = security.RedactString(note)
		// Enforce ADR 0002 ("No Premature Per-Probe Severity"): probe:* never sets Severity.
		if !strings.HasPrefix(ev.StepID, "probe:") {
			ev.Severity = sev
		}
		emit(ev)
	}

	// 1. Infer requirements from target project repo
	emitStep(model.ProgressStepStarted, "infer", "Inferring project requirements", "", "")
	expected, err := infer.Infer(targetDir)
	if err != nil {
		writeStderrLine(deps.Stderr, fmt.Sprintf("Warning: failed to read project manifests: %v", err))
		emitStep(model.ProgressStepFinished, "infer", "Inferring project requirements", "warning reading manifests", "")
	} else {
		emitStep(model.ProgressStepFinished, "infer", "Inferring project requirements", "ok", "")
	}

	// 2. Safe allowlisted probes with panic recovery and failure normalization
	failedProbes := make(map[string]bool)
	var degradedFindings []model.Finding

	emitStep(model.ProgressStepStarted, "probe:node", "Checking Node.js", "", "")
	nodeActual, nodeFail := runSafely("node", func() (probe.NodeResult, error) {
		return deps.Probes.Node(ctx, deps.Execer)
	})
	if nodeFail != nil {
		failedProbes["node"] = true
		degradedFindings = append(degradedFindings, *nodeFail)
		emitStep(model.ProgressStepFinished, "probe:node", "Checking Node.js", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:node", "Checking Node.js", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:npm", "Checking npm", "", "")
	npmActual, npmFail := runSafely("npm", func() (probe.ToolResult, error) {
		return deps.Probes.Npm(ctx, deps.Execer)
	})
	if npmFail != nil {
		failedProbes["npm"] = true
		degradedFindings = append(degradedFindings, *npmFail)
		emitStep(model.ProgressStepFinished, "probe:npm", "Checking npm", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:npm", "Checking npm", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:git", "Checking Git", "", "")
	gitActual, gitFail := runSafely("git", func() (probe.ToolResult, error) {
		return deps.Probes.Git(ctx, deps.Execer)
	})
	if gitFail != nil {
		failedProbes["git"] = true
		degradedFindings = append(degradedFindings, *gitFail)
		emitStep(model.ProgressStepFinished, "probe:git", "Checking Git", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:git", "Checking Git", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:java", "Checking Java", "", "")
	javaActual, javaFail := runSafely("java", func() (probe.ToolResult, error) {
		return deps.Probes.Java(ctx, deps.Execer)
	})
	if javaFail != nil {
		failedProbes["java"] = true
		degradedFindings = append(degradedFindings, *javaFail)
		emitStep(model.ProgressStepFinished, "probe:java", "Checking Java", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:java", "Checking Java", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:adb", "Checking ADB", "", "")
	adbActual, adbFail := runSafely("adb", func() (probe.ToolResult, error) {
		return deps.Probes.Adb(ctx, deps.Execer)
	})
	if adbFail != nil {
		failedProbes["adb"] = true
		degradedFindings = append(degradedFindings, *adbFail)
		emitStep(model.ProgressStepFinished, "probe:adb", "Checking ADB", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:adb", "Checking ADB", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:gradle", "Checking Gradle", "", "")
	gradleActual, gradleFail := runSafely("gradle", func() (probe.ToolResult, error) {
		return deps.Probes.Gradle(ctx, deps.Execer)
	})
	if gradleFail != nil {
		failedProbes["gradle"] = true
		degradedFindings = append(degradedFindings, *gradleFail)
		emitStep(model.ProgressStepFinished, "probe:gradle", "Checking Gradle", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:gradle", "Checking Gradle", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:android_sdk", "Checking Android SDK", "", "")
	androidSdkActual, androidSdkFail := runSafely("android_sdk", func() (probe.AndroidSDKResult, error) {
		return deps.Probes.AndroidSDK()
	})
	if androidSdkFail != nil {
		failedProbes["android_sdk"] = true
		degradedFindings = append(degradedFindings, *androidSdkFail)
		emitStep(model.ProgressStepFinished, "probe:android_sdk", "Checking Android SDK", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:android_sdk", "Checking Android SDK", "ok", "")
	}

	emitStep(model.ProgressStepStarted, "probe:windows_env", "Checking Windows environment", "", "")
	winEnvActual, winEnvFail := runSafely("windows_env", func() (probe.WindowsEnvResult, error) {
		return deps.Probes.WindowsEnv()
	})
	if winEnvFail != nil {
		failedProbes["windows_env"] = true
		degradedFindings = append(degradedFindings, *winEnvFail)
		emitStep(model.ProgressStepFinished, "probe:windows_env", "Checking Windows environment", "degraded", "")
	} else {
		emitStep(model.ProgressStepFinished, "probe:windows_env", "Checking Windows environment", "ok", "")
	}

	// 3. Rule evaluation (skip evaluators for any failed probe)
	emitStep(model.ProgressStepStarted, "rules:evaluate", "Evaluating rules & compatibility", "", "")
	var findings []model.Finding
	findings = append(findings, degradedFindings...)

	if !failedProbes["node"] {
		findings = append(findings, rules.EvaluateNode(nodeActual, expected))
	}
	if !failedProbes["npm"] {
		findings = append(findings, rules.EvaluateNpm(npmActual))
	}
	if !failedProbes["git"] {
		findings = append(findings, rules.EvaluateGit(gitActual))
	}
	if !failedProbes["java"] && !failedProbes["windows_env"] {
		findings = append(findings, rules.EvaluateJava(javaActual, winEnvActual, expected))
	}
	if !failedProbes["android_sdk"] || !failedProbes["adb"] {
		androidFindings := rules.EvaluateAndroid(androidSdkActual, adbActual, expected)
		findings = append(findings, filterFindingsForFailedProbes(androidFindings, failedProbes)...)
	}
	if !failedProbes["windows_env"] {
		findings = append(findings, rules.EvaluateWindowsEnvironment(winEnvActual)...)
	}

	// Declarative YAML rule packs & compatibility matrices
	engine, err := rules.NewEngine()
	if err != nil {
		writeStderrLine(deps.Stderr, fmt.Sprintf("Warning: failed to initialize YAML rule engine: %v", err))
	} else {
		if err := engine.LoadProjectRules(targetDir); err != nil {
			writeStderrLine(deps.Stderr, fmt.Sprintf("Warning: failed to load project custom rules: %v", err))
		}
		evalCtx := rules.EvaluationContext{
			Expected:   expected,
			Node:       nodeActual,
			Npm:        npmActual,
			Git:        gitActual,
			Java:       javaActual,
			Adb:        adbActual,
			Gradle:     gradleActual,
			AndroidSDK: androidSdkActual,
			WinEnv:     winEnvActual,
		}
		engineFindings := filterFindingsForFailedProbes(engine.Evaluate(evalCtx), failedProbes)
		findings = rules.MergeFindings(findings, engineFindings)
	}

	// 4. Construct final report with redacted target path and injected clock timestamp
	rep := &model.Report{
		Timestamp: deps.Clock.Now(),
		TargetDir: security.RedactPath(targetDir),
		Findings:  findings,
	}
	rep.ComputeSummary()

	evalSev := model.SeverityClear
	if rep.Summary.Grounded > 0 {
		evalSev = model.SeverityGrounded
	} else if rep.Summary.Caution > 0 {
		evalSev = model.SeverityCaution
	}
	emitStep(model.ProgressStepFinished, "rules:evaluate", "Evaluating rules & compatibility", "", evalSev)

	return rep
}
