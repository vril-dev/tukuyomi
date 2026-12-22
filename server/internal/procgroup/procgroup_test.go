package procgroup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// startMaster starts a shell that is the leader of its own group and starts one
// worker, as a master of php-fpm or starman does. The worker holds the write
// end of a FIFO, so reading the FIFO to the end returns when every holder of it
// is gone. The returned pid is the worker's.
func startMaster(t *testing.T, masterTail string) (cmd *exec.Cmd, workerPID int, workerGone <-chan struct{}) {
	t.Helper()
	fifo := filepath.Join(t.TempDir(), "worker.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	cmd = exec.Command("/bin/sh", "-c", "sleep 60 > \"$1\" &\necho $!\n"+masterTail, "sh", fifo)
	Own(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	started := make(chan struct{})
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		f, err := os.Open(fifo) // returns when the worker has opened its end
		if err != nil {
			return
		}
		defer f.Close()
		close(started)
		_, _ = io.Copy(io.Discard, f)
	}()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		// Lets a reader that still waits for the worker end.
		if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})
	if _, err := fmt.Fscan(stdout, &workerPID); err != nil {
		t.Fatalf("read the pid of the worker: %v", err)
	}
	waitDone(t, started, "the worker did not start")
	return cmd, workerPID, gone
}

func waitDone(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal(what)
	}
}

func TestWaitKillsWorkersOfKilledMaster(t *testing.T) {
	cmd, worker, workerGone := startMaster(t, "exec sleep 60")
	waited := make(chan error, 1)
	go func() { waited <- Wait(cmd) }()

	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill master: %v", err)
	}
	var err error
	select {
	case err = <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("Wait did not return after the master was killed")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("Wait returned %v, want the kill of the master", err)
	}
	// Wait returns only when no process of the group is alive.
	if liveMember(cmd.Process.Pid) {
		t.Fatalf("the worker %d is still alive after Wait", worker)
	}
	waitDone(t, workerGone, "the worker still holds the FIFO")
}

// Killing the leftovers is not meant for the processes of other groups.
func TestWaitLeavesOtherGroupsAlone(t *testing.T) {
	cmd, _, _ := startMaster(t, "exec sleep 60")
	_, otherWorker, otherGone := startMaster(t, "exec sleep 60")
	waited := make(chan error, 1)
	go func() { waited <- Wait(cmd) }()
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill master: %v", err)
	}
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("Wait did not return")
	}
	if err := syscall.Kill(otherWorker, 0); err != nil {
		t.Fatalf("a worker of another group was killed: %v", err)
	}
	select {
	case <-otherGone:
		t.Fatal("the other group does not hold its FIFO any more")
	default:
	}
}

// A master that ends by itself, with its status, and leaves a worker behind.
func TestWaitReturnsStatusOfMasterThatExits(t *testing.T) {
	cmd, worker, workerGone := startMaster(t, "exit 3")
	err := Wait(cmd)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("Wait returned %v, want exit status 3", err)
	}
	if liveMember(cmd.Process.Pid) {
		t.Fatalf("the worker %d is still alive after Wait", worker)
	}
	waitDone(t, workerGone, "the worker still holds the FIFO")
}

// A master without leftovers must not be delayed.
func TestWaitReturnsAtOnceWhenNothingIsLeft(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	Own(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	begin := time.Now()
	if err := Wait(cmd); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if elapsed := time.Since(begin); elapsed > goneTimeout/2 {
		t.Fatalf("Wait took %s for a master without leftovers", elapsed)
	}
	if err := syscall.Kill(-cmd.Process.Pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("the group still exists: %v", err)
	}
}

func TestOwnKeepsCredentialsAndSetsGroup(t *testing.T) {
	cmd := exec.Command("/bin/true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1, Gid: 2}}
	Own(cmd)
	if !cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Credential == nil || cmd.SysProcAttr.Credential.Uid != 1 {
		t.Fatalf("SysProcAttr=%+v", cmd.SysProcAttr)
	}
	plain := exec.Command("/bin/true")
	Own(plain)
	if plain.SysProcAttr == nil || !plain.SysProcAttr.Setpgid {
		t.Fatalf("SysProcAttr=%+v", plain.SysProcAttr)
	}
}

// A process that is killed and not reaped has closed its files and sockets.
// Under a parent that does not reap strangers (PID 1 of a container without an
// init) the killed workers stay in this state for ever.
func TestLiveMemberIgnoresZombies(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	Own(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	pgid := cmd.Process.Pid
	if !liveMember(pgid) {
		t.Fatal("a running leader is not a live member")
	}
	if err := syscall.Kill(pgid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if err := waitExited(pgid); err != nil {
		t.Fatalf("waitExited: %v", err)
	}
	// The zombie still answers signal 0, which is why gone does not rely on it alone.
	if err := syscall.Kill(-pgid, 0); err != nil {
		t.Fatalf("probe of a group with a zombie: %v", err)
	}
	if liveMember(pgid) {
		t.Fatal("a zombie is not a live member")
	}
	_ = cmd.Wait()
}
