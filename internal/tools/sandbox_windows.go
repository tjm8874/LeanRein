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

func fileLinkCount(_ os.FileInfo) uint64 { return 1 }

// fileLinkCountFile queries Windows GetFileInformationByHandle for real NumberOfLinks (#113-2).
func fileLinkCountFile(f *os.File) uint64 {
	if f == nil {
		return 1
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err == nil && info.NumberOfLinks > 0 {
		return uint64(info.NumberOfLinks)
	}
	return 1
}
