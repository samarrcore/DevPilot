package main

import (
	"context"
	"errors"
	"strings"

	"devpilot/internal/probe"
)

// Injectable probe function types allow CLI tests to substitute fake failing or panicking probes
// without modifying internal/probe/ or internal/rules/ during M5.
type (
	NodeProbeFunc       func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error)
	ToolProbeFunc       func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error)
	AndroidSDKProbeFunc func() (probe.AndroidSDKResult, error)
	WindowsEnvProbeFunc func() (probe.WindowsEnvResult, error)
)

// ProbeFuncs holds the probe functions invoked by the CLI preflight coordinator.
type ProbeFuncs struct {
	Node       NodeProbeFunc
	Npm        ToolProbeFunc
	Git        ToolProbeFunc
	Java       ToolProbeFunc
	Adb        ToolProbeFunc
	Gradle     ToolProbeFunc
	AndroidSDK AndroidSDKProbeFunc
	WindowsEnv WindowsEnvProbeFunc
}

// DefaultProbeFuncs returns the production probe wrappers around internal/probe.
func DefaultProbeFuncs() ProbeFuncs {
	return ProbeFuncs{
		Node: func(ctx context.Context, execer probe.Execer) (probe.NodeResult, error) {
			res := probe.ProbeNode(ctx, execer)
			if strings.Contains(strings.ToLower(res.Error), "security violation") {
				return res, errors.New("probe blocked by security policy")
			}
			return res, nil
		},
		Npm:        wrapToolProbe(probe.ProbeNpm),
		Git:        wrapToolProbe(probe.ProbeGit),
		Java:       wrapToolProbe(probe.ProbeJava),
		Adb:        wrapToolProbe(probe.ProbeAdb),
		Gradle:     wrapToolProbe(probe.ProbeGradle),
		AndroidSDK: func() (probe.AndroidSDKResult, error) { return probe.ProbeAndroidSDK(), nil },
		WindowsEnv: func() (probe.WindowsEnvResult, error) { return probe.ReadWindowsEnvironment(), nil },
	}
}

func wrapToolProbe(fn func(context.Context, probe.Execer) probe.ToolResult) ToolProbeFunc {
	return func(ctx context.Context, execer probe.Execer) (probe.ToolResult, error) {
		res := fn(ctx, execer)
		if strings.Contains(strings.ToLower(res.Error), "security violation") {
			return res, errors.New("probe blocked by security policy")
		}
		return res, nil
	}
}
