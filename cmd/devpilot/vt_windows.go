//go:build windows

package main

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// enableVirtualTerminal enables ENABLE_VIRTUAL_TERMINAL_PROCESSING when w is a
// Windows console handle (such as conhost.exe) and returns a restore callback.
// On non-console writers or when already enabled, it returns a no-op callback.
func enableVirtualTerminal(w io.Writer) func() {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return func() {}
	}
	handle := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return func() {}
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return func() {}
	}
	if err := windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return func() {}
	}
	return func() {
		_ = windows.SetConsoleMode(handle, mode)
	}
}
