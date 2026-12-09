//go:build windows

package tools

import (
	"os"
	"os/exec"
	"syscall"
)

func configureProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func lockFileExclusive(_ *os.File) func() { return func() {} }

// fileLinkCount inspects Windows ByHandleFileInformation when available (#98-6).
func fileLinkCount(fi os.FileInfo) uint64 {
	if fi == nil {
		return 1
	}
	if st, ok := fi.Sys().(*syscall.ByHandleFileInformation); ok && st != nil && st.NumberOfLinks > 0 {
		return uint64(st.NumberOfLinks)
	}
	return 1
}
