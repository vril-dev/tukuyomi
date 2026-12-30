package procgroup

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const pPID = 1 // idtype of waitid(2) that selects a process id

type startRequest struct {
	cmd  *exec.Cmd
	done chan error
}

var (
	startOnce     sync.Once
	startRequests = make(chan startRequest)
)

func start(cmd *exec.Cmd) error {
	// Linux sends Pdeathsig when the creating thread exits. Keep that
	// thread alive for the lifetime of the Gateway.
	startOnce.Do(func() {
		go func() {
			runtime.LockOSThread()
			for req := range startRequests {
				req.done <- req.cmd.Start()
			}
		}()
	})
	cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
	done := make(chan error)
	startRequests <- startRequest{cmd: cmd, done: done}
	return <-done
}

// waitExited returns when the process has exited, without reaping it.
func waitExited(pid int) error {
	var info [128]byte // siginfo_t
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, pPID, uintptr(pid), uintptr(unsafe.Pointer(&info[0])), syscall.WEXITED|syscall.WNOWAIT, 0, 0)
		if errno == 0 {
			return nil
		}
		if !errors.Is(errno, syscall.EINTR) {
			return errno
		}
	}
}

// liveMember reports whether a process of the group that is not a zombie exists.
// It reports true when it cannot tell.
func liveMember(pgid int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	group := strconv.Itoa(pgid)
	for _, entry := range entries {
		raw, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue // not a process, or gone meanwhile
		}
		// pid (comm) state ppid pgrp ...; comm may contain spaces and parentheses.
		stat := string(raw)
		fields := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
		if len(fields) > 2 && fields[2] == group && fields[0] != "Z" && fields[0] != "X" {
			return true
		}
	}
	return false
}
