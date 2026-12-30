//go:build !linux

package procgroup

import (
	"errors"
	"os/exec"
)

func start(cmd *exec.Cmd) error {
	return cmd.Start()
}

// Without a wait that leaves the exited leader unreaped, the group id cannot be
// protected from reuse, so nothing is killed.
func waitExited(int) error {
	return errors.ErrUnsupported
}

func liveMember(int) bool {
	return false
}
