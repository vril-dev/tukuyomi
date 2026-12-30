package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tukuyomi/internal/config"
)

func TestServerLifecycleSignalWaitsForAcceptedRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			<-release
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	lifecycle := newManagedServerLifecycle(2 * time.Second)
	ln = lifecycle.TrackListener("public", ln)
	lifecycle.Go("public", func() error { return srv.Serve(ln) }, srv.Shutdown, srv.Close)

	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String())
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()
	<-started

	sigCh := make(chan os.Signal, 1)
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- lifecycle.wait(sigCh)
	}()
	sigCh <- syscall.SIGTERM
	time.Sleep(50 * time.Millisecond)
	close(release)

	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("wait: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lifecycle wait timed out")
	}
	select {
	case err := <-errCh:
		t.Fatalf("client request failed: %v", err)
	case resp := <-respCh:
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status=%d want %d", resp.StatusCode, http.StatusNoContent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client response timed out")
	}
}

func TestServerLifecycleWaitsForHijackedConnectionDrain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	hijacked := make(chan struct{})
	release := make(chan struct{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer does not support hijack")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("Hijack: %v", err)
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
			_ = rw.Flush()
			close(hijacked)
			<-release
			_ = conn.Close()
		}),
	}
	lifecycle := newManagedServerLifecycle(2 * time.Second)
	ln = lifecycle.TrackListener("public", ln)
	lifecycle.Go("public", func() error { return srv.Serve(ln) }, srv.Shutdown, srv.Close)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	if !strings.Contains(line, "101") {
		t.Fatalf("status line=%q want 101", line)
	}
	<-hijacked

	sigCh := make(chan os.Signal, 1)
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- lifecycle.wait(sigCh)
	}()
	sigCh <- syscall.SIGHUP

	select {
	case err := <-waitCh:
		t.Fatalf("shutdown returned before hijacked connection drained: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("wait: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lifecycle wait timed out")
	}
}

func TestServerLifecycleReturnsServeErrorAndRunsShutdown(t *testing.T) {
	lifecycle := newManagedServerLifecycle(time.Second)
	shutdownCalled := make(chan struct{})
	lifecycle.Go(
		"broken",
		func() error { return io.ErrUnexpectedEOF },
		func(_ context.Context) error {
			close(shutdownCalled)
			return nil
		},
		nil,
	)
	err := lifecycle.wait(make(chan os.Signal))
	if err == nil {
		t.Fatal("expected serve error")
	}
	select {
	case <-shutdownCalled:
	case <-time.After(time.Second):
		t.Fatal("shutdown was not called")
	}
}

func TestServerLifecycleReturnsUnexpectedNilServeExit(t *testing.T) {
	lifecycle := newManagedServerLifecycle(time.Second)
	shutdownCalled := make(chan struct{})
	lifecycle.Go(
		"empty",
		func() error { return nil },
		func(_ context.Context) error {
			close(shutdownCalled)
			return nil
		},
		nil,
	)
	err := lifecycle.wait(make(chan os.Signal))
	if err == nil {
		t.Fatal("expected nil serve exit to be treated as unexpected")
	}
	if !strings.Contains(err.Error(), "stopped unexpectedly") {
		t.Fatalf("err=%v want unexpected stop", err)
	}
	select {
	case <-shutdownCalled:
	case <-time.After(time.Second):
		t.Fatal("shutdown was not called")
	}
}

// Before the Runtime Apps start, a signal ends the process at once: it may be
// waiting for the database.
func TestTerminationEndsStartupBeforeRuntimeApps(t *testing.T) {
	const roleEnv = "TUKUYOMI_TEST_STARTUP_ROLE"
	if role := os.Getenv(roleEnv); role != "" {
		config.DBDriver, config.DBPath = "sqlite", "store.db"
		config.ConfigFile = "/dev/stdin"
		if role == "supervisor" {
			if err := runSupervisorServer(); err != nil {
				log.Fatal(err)
			}
		} else {
			runServerWithConfig(nil, true)
		}
		t.Fatal("invalid configuration was accepted")
	}

	for _, role := range []string{"supervisor", "single"} {
		t.Run(role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTerminationEndsStartupBeforeRuntimeApps$")
			cmd.Dir = t.TempDir()
			cmd.Env = append(workerProcessEnv(os.Environ()), roleEnv+"="+role)
			// The bootstrap read waits on stdin for as long as it is open.
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			out, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			logLines := bufio.NewScanner(out)
			for logLines.Scan() {
				if strings.Contains(logLines.Text(), "db store enabled") {
					if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
						t.Error(err)
					}
				}
			}
			err = cmd.Wait()
			if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Fatalf("the startup ended with %v, want SIGTERM", err)
			}
		})
	}
}

// A signal that comes while the Runtime Apps start stops them too.
func TestTerminationWhileRuntimeAppsStart(t *testing.T) {
	work := t.TempDir()
	writeSecretGateway(t, work, freeLoopbackPort(t), "127.0.0.1:1")
	if err := os.WriteFile(filepath.Join(work, "apps/daemon/run.sh"), []byte("#!/bin/sh\necho $$ > started.tmp && mv started.tmp started\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	command := func(args string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRunMainInSubprocess$")
		cmd.Dir = work
		cmd.Env = append(os.Environ(), secretGatewayEnv(work, "test-owner-password-7731")...)
		cmd.Env = append(cmd.Env, runMainArgsEnv+"="+args)
		return cmd
	}
	for _, args := range []string{"db-migrate", "db-import-waf-rule-assets", "db-import"} {
		if out, err := command(args).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
	}
	gateway := command("")
	var log bytes.Buffer
	gateway.Stdout, gateway.Stderr = &log, &log
	if err := gateway.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gateway.Process.Kill() }()
	var daemon int
	for deadline := time.Now().Add(30 * time.Second); daemon == 0; time.Sleep(time.Millisecond) {
		raw, err := os.ReadFile(filepath.Join(work, "apps/daemon/started"))
		if err == nil {
			daemon, err = strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
		} else if time.Now().After(deadline) {
			t.Fatal("the daemon did not start")
		}
	}
	if err := gateway.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := gateway.Wait(); err != nil {
		t.Fatalf("the Gateway ended with %v\n%s", err, log.String())
	}
	if err := syscall.Kill(daemon, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("the daemon is still there: %v", err)
	}
}
