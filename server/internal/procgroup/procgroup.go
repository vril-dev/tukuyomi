// Package procgroup runs a supervised process as the leader of its own process
// group and removes what its children leave behind when it is gone.
package procgroup

import (
	"errors"
	"log"
	"os/exec"
	"syscall"
	"time"
)

const (
	// goneTimeout bounds the wait for killed processes to leave the group.
	goneTimeout  = 2 * time.Second
	gonePollStep = 5 * time.Millisecond
)

// Own makes cmd the leader of a new process group. Call it after the other
// SysProcAttr fields are set, before cmd.Start.
func Own(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// Start gives each supervised process its own group. Call Wait on success.
func Start(cmd *exec.Cmd) error {
	Own(cmd)
	return start(cmd)
}

// Wait is cmd.Wait for a command with its own process group. When the leader
// has exited it kills the processes still in its group, so that a worker that
// outlives its master cannot keep a listening socket, and returns once they
// are gone.
//
// The kill comes before the leader is reaped. As long as the exited leader is
// not reaped, its pid, which is the group id, cannot be given to another
// process, so the signal can only reach this group. A group without members
// answers ESRCH, which is ignored.
func Wait(cmd *exec.Cmd) error {
	pgid := cmd.Process.Pid
	swept := false
	if err := waitExited(pgid); err == nil {
		switch err := syscall.Kill(-pgid, syscall.SIGKILL); {
		case err == nil:
			swept = true
		case !errors.Is(err, syscall.ESRCH):
			log.Printf("[RUNTIME_APPS][WARN] kill the processes left in group %d: %v", pgid, err)
		}
	}
	err := cmd.Wait()
	if swept && !gone(pgid) {
		log.Printf("[RUNTIME_APPS][WARN] processes of group %d are still running %s after SIGKILL", pgid, goneTimeout)
	}
	return err
}

// gone reports whether no process is alive in the group. A process that was
// killed and waits for its parent to reap it, which a process that is not an
// init never does for strangers, counts as gone: it has closed its files and
// sockets. The leader is reaped here, so the group id may be in use again, which
// only makes the probe see members that are not ours. The processes are not
// children of ours, so there is nothing to wait on: poll, with a bound.
func gone(pgid int) bool {
	deadline := time.Now().Add(goneTimeout)
	for {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) || !liveMember(pgid) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(gonePollStep)
	}
}
