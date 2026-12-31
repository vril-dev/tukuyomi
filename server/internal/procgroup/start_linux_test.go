package procgroup

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestStartSendsSIGTERMWhenParentIsKilled(t *testing.T) {
	const helper = "TUKUYOMI_TEST_PROCESS_PARENT"
	if os.Getenv(helper) == "1" {
		child := exec.Command("sh", "-c", "trap 'echo terminated; exit 0' TERM; echo ready; read line")
		child.Stdin, child.Stdout = os.Stdin, os.Stdout
		if err := Start(child); err != nil {
			t.Fatal(err)
		}
		if err := Wait(child); err != nil {
			t.Fatal(err)
		}
		return
	}
	in, send, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	// Closing the input also releases the child if it never gets a signal.
	defer send.Close()
	receive, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer receive.Close()
	defer out.Close()
	parent := exec.Command(os.Args[0], "-test.run=^TestStartSendsSIGTERMWhenParentIsKilled$")
	parent.Env = append(os.Environ(), helper+"=1")
	parent.Stdin, parent.Stdout = in, out
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = parent.Process.Kill()
		_ = parent.Wait()
	}()
	_ = in.Close()
	_ = out.Close()
	if err := receive.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(receive)
	if !lines.Scan() || lines.Text() != "ready" {
		t.Fatalf("child startup: %q (%v)", lines.Text(), lines.Err())
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if !lines.Scan() || lines.Text() != "terminated" {
		t.Fatalf("child did not receive SIGTERM: %q (%v)", lines.Text(), lines.Err())
	}
	// The signal can come more than once while the threads of the parent die, and the
	// trap runs again if the shell has not left it.
	for lines.Scan() {
		if lines.Text() != "terminated" {
			t.Fatalf("child output after SIGTERM: %q", lines.Text())
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatalf("child did not close its output: %v", err)
	}
}

func TestStartKeepsChildAliveAcrossThreadExits(t *testing.T) {
	child := exec.Command("cat")
	in, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() {
		// Exiting without an unlock retires the caller's OS thread.
		runtime.LockOSThread()
		if syscall.Gettid() == os.Getpid() {
			// Go parks the initial thread instead of terminating it.
			defer runtime.UnlockOSThread()
			other := make(chan error)
			go func() {
				runtime.LockOSThread()
				other <- Start(child)
			}()
			started <- <-other
			return
		}
		started <- Start(child)
	}()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = in.Close()
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	if !child.SysProcAttr.Setpgid || child.SysProcAttr.Pdeathsig != syscall.SIGTERM {
		t.Fatalf("SysProcAttr=%+v", child.SysProcAttr)
	}
	for i := range 64 {
		go func() {
			other := exec.Command("true")
			if err := Start(other); err != nil {
				started <- err
				return
			}
			started <- Wait(other)
		}()
		if err := <-started; err != nil {
			t.Fatal(err)
		}
		if i%8 == 0 {
			runtime.GC()
		}
		if _, err := fmt.Fprintln(in, i); err != nil {
			t.Fatal(err)
		}
		var got int
		if _, err := fmt.Fscanln(out, &got); err != nil || got != i {
			t.Fatalf("echo after %d launches: %d (%v)", i, got, err)
		}
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, out); err != nil {
		t.Fatal(err)
	}
	if err := Wait(child); err != nil {
		t.Fatal(err)
	}
}

func TestStartSeparatesConcurrentLaunchErrors(t *testing.T) {
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			name := "true"
			if i%2 == 0 {
				name = "./missing-process"
			}
			cmd := exec.Command(name)
			err := Start(cmd)
			if err == nil {
				if waitErr := Wait(cmd); waitErr != nil {
					t.Fatal(waitErr)
				}
			}
			if (err != nil) != (i%2 == 0) {
				t.Fatalf("start %q: %v", name, err)
			}
		})
	}
}
