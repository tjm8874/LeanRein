//go:build windows

package tools

import (
	"os"
	"os/exec"
)

func configureProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func lockFileExclusive(_ *os.File) func() { return func() {} }

func fileLinkCount(_ os.FileInfo) uint64 { return 1 }
