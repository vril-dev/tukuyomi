package daemonruntime

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestSupervisorManualStopSurvivesReconcile(t *testing.T) {
	withTempCWD(t)
	root := writeTestDaemonApp(t, "manual-stop")
	sup := New(Options{})
	t.Cleanup(func() {
		if err := sup.Shutdown(); err != nil {
			t.Fatalf("shutdown daemon supervisor: %v", err)
		}
	})

	spec := Spec{
		AppID:         "manual-stop",
		ProcessID:     "manual-stop",
		Enabled:       true,
		AppRoot:       root,
		Command:       "bin/daemon",
		RestartPolicy: "on-failure",
	}
	if err := sup.Reconcile([]Spec{spec}); err != nil {
		t.Fatalf("reconcile start: %v", err)
	}
	waitDaemonStatus(t, sup, "manual-stop", func(status ProcessStatus) bool {
		return status.Running && status.PID > 0
	})

	if err := sup.StopProcess("manual-stop", []Spec{spec}); err != nil {
		t.Fatalf("stop: %v", err)
	}
	waitDaemonStatus(t, sup, "manual-stop", func(status ProcessStatus) bool {
		return !status.Running && status.LastAction == "manual_stopped"
	})

	if err := sup.Reconcile([]Spec{spec}); err != nil {
		t.Fatalf("reconcile after manual stop: %v", err)
	}
	waitDaemonStatus(t, sup, "manual-stop", func(status ProcessStatus) bool {
		return !status.Running && status.LastAction == "manual_stopped"
	})

	if err := sup.StartProcess("manual-stop", []Spec{spec}); err != nil {
		t.Fatalf("start after manual stop: %v", err)
	}
	firstPID := waitDaemonStatus(t, sup, "manual-stop", func(status ProcessStatus) bool {
		return status.Running && status.PID > 0
	}).PID

	if err := sup.ReloadProcess("manual-stop", []Spec{spec}); err != nil {
		t.Fatalf("restart: %v", err)
	}
	waitDaemonStatus(t, sup, "manual-stop", func(status ProcessStatus) bool {
		return status.Running && status.PID > 0 && status.PID != firstPID
	})
}

// Switching users needs root, and the check only means something when root
// has supplementary groups (docker run --group-add 1234); otherwise skip.
func TestSupervisorStartDropsSupplementaryGroupsOfRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("switching to another user needs root")
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) == 0 {
		t.Skip("root has no supplementary groups; run with docker --group-add")
	}
	withTempCWD(t)
	root := writeTestDaemonApp(t, "groups")
	for _, dir := range []string{root, filepath.Dir(root)} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod: %v", err)
		}
	}
	sup := New(Options{})
	t.Cleanup(func() { _ = sup.Shutdown() })
	spec := Spec{AppID: "groups", ProcessID: "groups", Enabled: true, AppRoot: root, Command: "bin/daemon"}
	if err := sup.start(spec, "sig", Identity{UID: 65534, GID: 65534}); err != nil {
		t.Fatalf("start: %v", err)
	}
	sup.mu.Lock()
	pid := sup.processes[spec.AppID].cmd.Process.Pid
	sup.mu.Unlock()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatalf("read process status: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "Groups:"); ok {
			if got := strings.TrimSpace(value); got != "" {
				t.Fatalf("daemon kept supplementary groups %q of the parent", got)
			}
			return
		}
	}
	t.Fatal("process status has no Groups line")
}

func TestSupervisorCapturesDaemonLogTail(t *testing.T) {
	withTempCWD(t)
	root := writeTestDaemonApp(t, "log-tail")
	sup := New(Options{})
	t.Cleanup(func() {
		if err := sup.Shutdown(); err != nil {
			t.Fatalf("shutdown daemon supervisor: %v", err)
		}
	})

	spec := Spec{
		AppID:     "log-tail",
		ProcessID: "log-tail",
		Enabled:   true,
		AppRoot:   root,
		Command:   "bin/daemon",
	}
	if err := sup.Reconcile([]Spec{spec}); err != nil {
		t.Fatalf("reconcile start: %v", err)
	}
	waitDaemonStatus(t, sup, "log-tail", func(status ProcessStatus) bool {
		return status.Running
	})

	var log ProcessLog
	waitUntil(t, func() bool {
		var err error
		log, err = sup.LogTail("log-tail", 0)
		return err == nil &&
			strings.Contains(log.Tail, "log-tail stdout") &&
			strings.Contains(log.Tail, "log-tail stderr")
	})
	if log.LogFile != "data/daemon-apps/log-tail/daemon-supervisor.log" {
		t.Fatalf("log file=%q", log.LogFile)
	}

	shortLog, err := sup.LogTail("log-tail", 12)
	if err != nil {
		t.Fatalf("short log: %v", err)
	}
	if !shortLog.Truncated || len(shortLog.Tail) > 12 {
		t.Fatalf("short log truncated=%v len=%d", shortLog.Truncated, len(shortLog.Tail))
	}
}

func TestRotatingDaemonLogWriterCreatesBoundedArchives(t *testing.T) {
	withTempCWD(t)
	logPath := filepath.Join("data", "daemon-apps", "mqtt-broker", "daemon-supervisor.log")
	writer, err := newRotatingDaemonLogWriter(logPath, 64, 2)
	if err != nil {
		t.Fatalf("newRotatingDaemonLogWriter: %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := writer.Write([]byte("daemon log line with enough bytes\n")); err != nil {
			t.Fatalf("write rotated log: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close rotated log: %v", err)
	}

	archives, err := filepath.Glob(filepath.Join("data", "daemon-apps", "mqtt-broker", "*"+daemonRuntimeArchiveSuffix))
	if err != nil {
		t.Fatalf("glob archives: %v", err)
	}
	if len(archives) == 0 || len(archives) > 2 {
		t.Fatalf("archive count=%d want 1..2", len(archives))
	}
	active, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read active log: %v", err)
	}
	if !strings.Contains(string(active), "daemon log line") {
		t.Fatalf("active log does not contain latest line: %q", string(active))
	}

	archiveBody := readGzipFileForTest(t, archives[0])
	if !strings.Contains(archiveBody, "daemon log line") {
		t.Fatalf("archive body missing log line: %q", archiveBody)
	}
	pending, err := PendingLogArchives(16)
	if err != nil {
		t.Fatalf("PendingLogArchives: %v", err)
	}
	if len(pending) != len(archives) {
		t.Fatalf("pending archives=%d want %d", len(pending), len(archives))
	}
	for _, archive := range pending {
		if archive.AppID != "mqtt-broker" {
			t.Fatalf("archive identity mismatch: %+v", archive)
		}
		if archive.CompressedSize <= 0 || archive.UncompressedSize <= 0 || archive.SHA256 == "" {
			t.Fatalf("archive metadata incomplete: %+v", archive)
		}
	}
	if err := RemoveLogArchive(pending[0].Path); err != nil {
		t.Fatalf("RemoveLogArchive: %v", err)
	}
	if _, err := os.Stat(pending[0].Path); !os.IsNotExist(err) {
		t.Fatalf("removed archive stat err=%v want not exist", err)
	}
}

func writeTestDaemonApp(t *testing.T, label string) string {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir daemon bin: %v", err)
	}
	script := "#!/bin/sh\n" +
		"printf '" + label + " stdout\\n'\n" +
		"printf '" + label + " stderr\\n' >&2\n" +
		"trap 'exit 0' TERM INT\n" +
		"while :; do sleep 1; done\n"
	if err := os.WriteFile(filepath.Join(binDir, "daemon"), []byte(script), 0o755); err != nil {
		t.Fatalf("write daemon script: %v", err)
	}
	return root
}

func readGzipFileForTest(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open gzip file: %v", err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("new gzip reader: %v", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip body: %v", err)
	}
	return string(raw)
}

func withTempCWD(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatalf("get cwd: %v", err)
	}
	next := t.TempDir()
	if err := os.Chdir(next); err != nil {
		t.Fatalf("chdir temp: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(old); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	})
}

func waitDaemonStatus(t *testing.T, sup *Supervisor, appID string, accept func(ProcessStatus) bool) ProcessStatus {
	t.Helper()
	var got ProcessStatus
	waitUntil(t, func() bool {
		for _, status := range sup.Snapshot() {
			if status.AppID == appID {
				got = status
				return accept(status)
			}
		}
		return false
	})
	return got
}

func waitUntil(t *testing.T, accept func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if accept() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition was not met before timeout")
}

// writeSleepingDaemonApp writes a daemon that only waits.
func writeSleepingDaemonApp(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir daemon bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "daemon"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write daemon script: %v", err)
	}
	return root
}

// liveChildrenForTest returns the pids of the running child processes of the test binary.
func liveChildrenForTest(t *testing.T) map[int]bool {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Skipf("needs /proc: %v", err)
	}
	children := map[int]bool{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...
		stat := string(raw)
		fields := strings.Fields(stat[strings.LastIndex(stat, ")")+1:])
		if len(fields) > 1 && fields[0] != "Z" && fields[1] == strconv.Itoa(os.Getpid()) {
			children[pid] = true
		}
	}
	return children
}

// newChildrenForTest returns the children that are not in before.
func newChildrenForTest(t *testing.T, before map[int]bool) []int {
	t.Helper()
	var out []int
	for pid := range liveChildrenForTest(t) {
		if !before[pid] {
			out = append(out, pid)
		}
	}
	return out
}

// newSleepingSupervisorForTest returns a supervisor and a spec whose daemon just
// waits. Processes that the supervisor lost track of are killed at the end.
func newSleepingSupervisorForTest(t *testing.T) (*Supervisor, Spec) {
	t.Helper()
	withTempCWD(t)
	root := writeSleepingDaemonApp(t)
	sup := New(Options{})
	before := liveChildrenForTest(t)
	t.Cleanup(func() {
		_ = sup.Shutdown()
		for _, pid := range newChildrenForTest(t, before) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return sup, Spec{AppID: "sleeper", ProcessID: "sleeper", Enabled: true, AppRoot: root, Command: "bin/daemon", RestartPolicy: "on-failure"}
}

// Two requests to start the same app can arrive at the same moment, for
// example the delayed start after a crash and an operator pressing Start.
func TestSupervisorStartsOneProcessWhenAskedTwiceAtOnce(t *testing.T) {
	sup, spec := newSleepingSupervisorForTest(t)
	changed := spec
	changed.Args = []string{"changed"}
	for name, asks := range map[string][2]func() error{
		"reconcile and start": {
			func() error { return sup.Reconcile([]Spec{spec}) },
			func() error { return sup.StartProcess(spec.AppID, []Spec{spec}) },
		},
		"start and start": {
			func() error { return sup.StartProcess(spec.AppID, []Spec{spec}) },
			func() error { return sup.StartProcess(spec.AppID, []Spec{spec}) },
		},
		"reconcile with a changed configuration": {
			func() error { return sup.Reconcile([]Spec{spec}) },
			func() error { return sup.Reconcile([]Spec{changed}) },
		},
		"start and reload": {
			func() error { return sup.StartProcess(spec.AppID, []Spec{spec}) },
			func() error { return sup.ReloadProcess(spec.AppID, []Spec{spec}) },
		},
	} {
		for round := 1; round <= 10; round++ {
			before := liveChildrenForTest(t)
			begin := make(chan struct{})
			var wg sync.WaitGroup
			for _, ask := range asks {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-begin
					if err := ask(); err != nil {
						t.Errorf("%s, round %d: %v", name, round, err)
					}
				}()
			}
			close(begin)
			wg.Wait()
			alive := newChildrenForTest(t, before)
			sup.mu.Lock()
			managed := sup.processes[spec.AppID]
			sup.mu.Unlock()
			if len(alive) != 1 || managed == nil || managed.cmd.Process.Pid != alive[0] {
				t.Fatalf("%s, round %d: live processes %v, managed process %v, want exactly the managed one", name, round, alive, managed != nil)
			}
			if err := sup.stop(spec.AppID, false); err != nil {
				t.Fatalf("stop: %v", err)
			}
		}
	}
}

// A stop or a removal that arrives while the app is being started must wait for
// the start: otherwise it finds no process, returns, and the app runs after it.
func TestSupervisorStopAndRemovalWaitForStartInProgress(t *testing.T) {
	for name, act := range map[string]func(sup *Supervisor, spec Spec) error{
		"stop":    func(sup *Supervisor, spec Spec) error { return sup.StopProcess(spec.AppID, []Spec{spec}) },
		"removal": func(sup *Supervisor, _ Spec) error { return sup.Reconcile(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			withTempCWD(t)
			root := writeSleepingDaemonApp(t)
			// The fourth path resolution of the first start is made by start itself,
			// after the check that no process exists and before the process is registered.
			var calls int
			entered := make(chan struct{})
			release := make(chan struct{})
			sup := New(Options{ResolvePath: func(path string) string {
				calls++
				if calls == 4 {
					close(entered)
					<-release
				}
				return filepath.Clean(path)
			}})
			spec := Spec{AppID: "sleeper", ProcessID: "sleeper", Enabled: true, AppRoot: root, Command: "bin/daemon"}
			before := liveChildrenForTest(t)
			t.Cleanup(func() {
				_ = sup.Shutdown()
				for _, pid := range newChildrenForTest(t, before) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			})

			started := make(chan error, 1)
			go func() { started <- sup.StartProcess(spec.AppID, []Spec{spec}) }()
			<-entered
			acted := make(chan error, 1)
			go func() { acted <- act(sup, spec) }()
			select {
			case err := <-acted:
				t.Fatalf("the %s ended (%v) while the start was in progress", name, err)
			case <-time.After(100 * time.Millisecond): // it must still be waiting for the start
			}
			close(release)
			if err := <-started; err != nil {
				t.Fatalf("start: %v", err)
			}
			if err := <-acted; err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if alive := newChildrenForTest(t, before); len(alive) != 0 {
				t.Fatalf("%d processes are running after the %s that followed the start, want none", len(alive), name)
			}
		})
	}
}

// A child that outlives its daemon holds the daemon's output open. The exit must
// be noticed all the same, the child must be gone, and the restart must follow.
func TestSupervisorNoticesExitOfDaemonThatLeavesChild(t *testing.T) {
	withTempCWD(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir daemon bin: %v", err)
	}
	// The daemon reports the pid of its child on its output, which is the log.
	if err := os.WriteFile(filepath.Join(root, "bin", "daemon"), []byte("#!/bin/sh\nsleep 60 &\necho \"child $!\"\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatalf("write daemon script: %v", err)
	}
	spec := Spec{AppID: "forking", ProcessID: "forking", Enabled: true, AppRoot: root, Command: "bin/daemon", RestartPolicy: "on-failure"}
	sup := New(Options{CurrentSpecs: func() []Spec { return []Spec{spec} }})
	childPID := 0
	t.Cleanup(func() {
		if childPID > 0 {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
		_ = sup.Shutdown()
	})
	if err := sup.Reconcile([]Spec{spec}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	waitUntil(t, func() bool {
		log, err := sup.LogTail(spec.AppID, 0)
		if err != nil {
			t.Fatalf("log tail: %v", err)
		}
		line, _, complete := strings.Cut(strings.TrimPrefix(log.Tail, "child "), "\n")
		if !complete {
			return false
		}
		childPID, err = strconv.Atoi(line)
		if err != nil {
			t.Fatalf("pid of the child: %v (log %q)", err, log.Tail)
		}
		return true
	})
	pid := sup.Snapshot()[0].PID
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill daemon: %v", err)
	}

	waitDaemonStatus(t, sup, spec.AppID, func(status ProcessStatus) bool {
		return !status.Running && status.PID == 0 && status.LastAction == "exited"
	})
	if liveProcessForTest(childPID) {
		t.Fatalf("the child %d outlived its daemon", childPID)
	}
	childPID = 0
	waitDaemonStatus(t, sup, spec.AppID, func(status ProcessStatus) bool {
		return status.Running && status.PID > 1 && status.PID != pid
	})
}

// liveProcessForTest reports whether the process exists and is not a zombie.
func liveProcessForTest(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	// pid (comm) state ...
	stat := string(raw)
	fields := strings.Fields(stat[strings.LastIndex(stat, ")")+1:])
	return len(fields) > 0 && fields[0] != "Z"
}

// An app that is removed while it is down has a status but no process.
func TestSupervisorForgetsExitedAppThatIsRemoved(t *testing.T) {
	sup := New(Options{})
	kept := Spec{AppID: "kept", ProcessID: "kept"}
	for _, spec := range []Spec{{AppID: "gone", ProcessID: "gone"}, kept} {
		proc := &managedProcess{spec: spec, desired: true}
		sup.processes[spec.AppID] = proc
		sup.handleExit(proc, errors.New("signal: killed"))
		sup.setManualStop(spec.AppID)
	}
	// The app that is still configured is disabled, so nothing is started.
	if err := sup.Reconcile([]Spec{kept}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, ok := sup.statuses["gone"]; ok || len(sup.statuses) != 1 {
		t.Errorf("statuses=%v, want only that of the app that is still configured", sup.statuses)
	}
	if _, ok := sup.restarts["gone"]; ok || sup.manual["gone"] {
		t.Errorf("kept state of a removed app: restarts=%v manual=%v", sup.restarts, sup.manual)
	}
}

// An app that cannot be started is recorded as down and does not keep the
// apps after it from being tried. Reconcile returns its error, and so does
// asking for it by name.
func TestSupervisorReconcileStartsOtherAppsWhenOneCannotStart(t *testing.T) {
	withTempCWD(t)
	root := writeTestDaemonApp(t, "healthy")
	sup := New(Options{})
	t.Cleanup(func() {
		if err := sup.Shutdown(); err != nil {
			t.Fatalf("shutdown daemon supervisor: %v", err)
		}
	})

	broken := Spec{AppID: "broken", ProcessID: "broken", Enabled: true, AppRoot: root, Command: "bin/missing"}
	healthy := Spec{AppID: "healthy", ProcessID: "healthy", Enabled: true, AppRoot: root, Command: "bin/daemon"}
	desired := []Spec{broken, healthy}
	if err := sup.Reconcile(desired); err == nil || !strings.Contains(err.Error(), `"broken"`) {
		t.Fatalf("reconcile error=%v, want the app that is down", err)
	}
	status := waitDaemonStatus(t, sup, "broken", func(status ProcessStatus) bool {
		return status.LastAction == "preflight_failed"
	})
	if status.Running || status.PID != 0 || status.LastError == "" {
		t.Fatalf("broken app status=%+v, want down with its error", status)
	}
	waitDaemonStatus(t, sup, "healthy", func(status ProcessStatus) bool {
		return status.Running && status.PID > 0
	})
	if err := sup.StartProcess("broken", desired); err == nil {
		t.Fatal("starting the broken app by name should report its error")
	}
}

// An app whose stop fails keeps neither the other apps from being stopped nor
// the configured ones from being tried.
func TestSupervisorGoesOnWhenOneStopFails(t *testing.T) {
	withTempCWD(t)
	root := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		sup := New(Options{})
		// "a" and "c" never end, so stopping them times out. "b" has ended.
		addProcesses := func() {
			for _, appID := range []string{"a", "b", "c"} {
				done := make(chan error, 1)
				if appID == "b" {
					done <- nil
				}
				sup.processes[appID] = &managedProcess{spec: Spec{AppID: appID}, cmd: &exec.Cmd{}, done: done, desired: true}
			}
		}
		check := func(what string, err error, want ...string) {
			t.Helper()
			for _, part := range want {
				if err == nil || !strings.Contains(err.Error(), part) {
					t.Errorf("%s error=%v, want %q", what, err, part)
				}
			}
			if len(sup.processes) != 0 {
				t.Errorf("processes left after %s: %v", what, sup.processes)
			}
		}

		addProcesses()
		err := sup.Reconcile([]Spec{{AppID: "kept", ProcessID: "kept", Enabled: true, AppRoot: root, Command: "bin/missing"}})
		check("reconcile", err, `daemon app "a": timeout`, `daemon app "c": timeout`, `daemon app "kept": `)

		addProcesses()
		check("shutdown", sup.Shutdown(), `daemon app "a": timeout`, `daemon app "c": timeout`)
	})
}

// A daemon that was asked to stop counts as stopped whatever it ends with.
func TestSupervisorStopsDaemonThatAnswersSIGTERMWithItsOwnStatus(t *testing.T) {
	withTempCWD(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ntrap 'exit 143' TERM\n: > ready\nwhile :; do sleep 1; done\n"
	if err := os.WriteFile(filepath.Join(root, "bin", "daemon"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	sup := New(Options{})
	t.Cleanup(func() { _ = sup.Shutdown() })
	specs := []Spec{{AppID: "a", ProcessID: "a", Enabled: true, AppRoot: root, Command: "bin/daemon"}}
	running := func(what string, err error) int {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		ready := filepath.Join(root, "ready")
		waitUntil(t, func() bool {
			_, err := os.Stat(ready)
			return err == nil
		})
		if err := os.Remove(ready); err != nil {
			t.Fatal(err)
		}
		return waitDaemonStatus(t, sup, "a", func(status ProcessStatus) bool { return status.Running }).PID
	}

	running("start", sup.Reconcile(specs))
	if err := sup.StopProcess("a", specs); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := sup.Reconcile(specs); err != nil {
		t.Fatalf("reconcile after stop: %v", err)
	}
	status := waitDaemonStatus(t, sup, "a", func(ProcessStatus) bool { return true })
	if status.Running || status.PID != 0 || status.LastAction != "manual_stopped" {
		t.Fatalf("status after stop=%+v, want it to stay stopped", status)
	}

	first := running("start by name", sup.StartProcess("a", specs))
	if second := running("reload", sup.ReloadProcess("a", specs)); second == first {
		t.Errorf("reload kept the process %d", first)
	}
	specs[0].Args = []string{"changed"}
	running("reconcile with a changed app", sup.Reconcile(specs))
	if err := sup.Reconcile(nil); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if left := sup.Snapshot(); len(left) != 0 {
		t.Errorf("status after remove=%+v", left)
	}
	running("add again", sup.Reconcile(specs))
	if err := sup.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// A child that left the process group survives the daemon and keeps its output
// open. The exit of the daemon has to be noticed all the same.
func TestSupervisorNoticesExitOfDaemonWhoseChildLeftTheGroup(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid is not installed")
	}
	withTempCWD(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir daemon bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "daemon"), []byte("#!/bin/sh\nsetsid sleep 60 &\necho \"child $!\"\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatalf("write daemon script: %v", err)
	}
	sup := New(Options{})
	spec := Spec{AppID: "detaching", ProcessID: "detaching", Enabled: true, AppRoot: root, Command: "bin/daemon", RestartPolicy: "never"}
	childPID := 0
	t.Cleanup(func() {
		if childPID > 0 {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
		_ = sup.Shutdown()
	})
	if err := sup.Reconcile([]Spec{spec}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	waitUntil(t, func() bool {
		log, err := sup.LogTail(spec.AppID, 0)
		if err != nil {
			t.Fatalf("log tail: %v", err)
		}
		line, _, complete := strings.Cut(strings.TrimPrefix(log.Tail, "child "), "\n")
		if !complete {
			return false
		}
		childPID, err = strconv.Atoi(line)
		if err != nil {
			t.Fatalf("pid of the child: %v (log %q)", err, log.Tail)
		}
		return true
	})
	if err := syscall.Kill(sup.Snapshot()[0].PID, syscall.SIGKILL); err != nil {
		t.Fatalf("kill daemon: %v", err)
	}
	waitDaemonStatus(t, sup, spec.AppID, func(status ProcessStatus) bool {
		return !status.Running && status.PID == 0
	})
}

// A restart scheduled before the shutdown may get its turn after it. Nothing
// would stop what it starts.
func TestSupervisorStartsNothingAfterShutdown(t *testing.T) {
	withTempCWD(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir daemon bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "daemon"), []byte("#!/bin/sh\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatalf("write daemon script: %v", err)
	}
	sup := New(Options{})
	if err := sup.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	spec := Spec{AppID: "late", ProcessID: "late", Enabled: true, AppRoot: root, Command: "bin/daemon", RestartPolicy: "never"}
	err := sup.Reconcile([]Spec{spec})
	defer func() { _ = sup.Shutdown() }()
	for _, status := range sup.Snapshot() {
		if status.Running {
			t.Fatalf("the daemon was started after the shutdown (pid %d, err=%v)", status.PID, err)
		}
	}
}

func TestDaemonLogPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon-supervisor.log")
	for _, mode := range []os.FileMode{0, 0o644, 0o600} {
		if mode != 0 {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
		w, err := newRotatingDaemonLogWriter(path, 1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		got := info.Mode().Perm()
		if got&^0o640 != 0 || mode != 0 && got != mode&0o640 {
			t.Errorf("opened %o as %o", mode, got)
		}
	}
}

func TestSupervisorDoesNotRestartDuringDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		restarted := false
		s := New(Options{CurrentSpecs: func() []Spec { restarted = true; return nil }})
		spec := Spec{AppID: "app", Enabled: true, RestartPolicy: "always"}
		proc := &managedProcess{spec: spec, desired: true}
		s.processes[spec.AppID] = proc
		s.handleExit(proc, errors.New("signal: terminated"))
		s.BeginShutdown()
		time.Sleep(daemonRuntimeRestartDelay)
		synctest.Wait()
		if restarted {
			t.Fatal("restarted while draining")
		}
	})
}

func TestSupervisorRestartOnlyRetriesExitedApp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var specs []Spec
		s := New(Options{CurrentSpecs: func() []Spec { return specs }})
		s.opMu.Lock()
		for _, id := range []string{"retry", "once", "removed", "changed", "manual"} {
			spec := Spec{AppID: id, ProcessID: id, Enabled: true, Command: "missing", RestartPolicy: "always"}
			if id == "once" {
				spec.RestartPolicy = "none"
			}
			proc := &managedProcess{spec: spec, signature: daemonRuntimeSpecSignature(spec), desired: true}
			s.processes[id] = proc
			s.handleExit(proc, errors.New("exit"))
			switch id {
			case "removed":
				continue
			case "changed":
				spec.Command = "changed"
			case "manual":
				s.setManualStop(id)
			}
			specs = append(specs, spec)
		}
		s.opMu.Unlock()
		time.Sleep(daemonRuntimeRestartDelay)
		synctest.Wait()
		for id, want := range map[string]string{"retry": "preflight_failed", "once": "exited", "removed": "exited", "changed": "exited", "manual": "exited"} {
			if got := s.statuses[id].LastAction; got != want {
				t.Errorf("%s: got %q want %q", id, got, want)
			}
		}
	})
}

func TestSupervisorRetriesAfterRestartLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := make(chan struct{}, daemonRuntimeMaxRestart+3)
		spec := Spec{AppID: "app", Enabled: true, RestartPolicy: "always"}
		s := New(Options{CurrentSpecs: func() []Spec { attempts <- struct{}{}; return []Spec{spec} }})
		exit := func() {
			proc := &managedProcess{spec: spec, signature: daemonRuntimeSpecSignature(spec), desired: true}
			s.processes[spec.AppID] = proc
			s.handleExit(proc, errors.New("exit"))
			synctest.Wait()
		}
		start := time.Now()
		for i := 1; i <= daemonRuntimeMaxRestart; i++ {
			exit()
			time.Sleep(daemonRuntimeRestartDelay)
			synctest.Wait()
			if len(attempts) != i {
				t.Fatalf("exit %d: attempts=%d", i, len(attempts))
			}
		}
		exit()
		if got := s.Snapshot()[0].LastAction; got != "restart_limited" {
			t.Fatalf("action=%s", got)
		}
		time.Sleep(time.Until(start.Add(daemonRuntimeRestartWindow)) - time.Nanosecond)
		synctest.Wait()
		if len(attempts) != daemonRuntimeMaxRestart {
			t.Fatalf("retried early: %d", len(attempts))
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if len(attempts) != daemonRuntimeMaxRestart+1 {
			t.Fatalf("attempts at window boundary=%d", len(attempts))
		}
		exit()
		time.Sleep(daemonRuntimeRestartDelay)
		synctest.Wait()
		if len(attempts) != daemonRuntimeMaxRestart+2 {
			t.Fatalf("attempts after window=%d", len(attempts))
		}
	})
}

func TestDaemonLogDirectoriesKeepAppsSeparate(t *testing.T) {
	withTempCWD(t)
	s := New(Options{})
	names := []string{"my app", "my_app", "監視", "集計", ".", "..", strings.Repeat("a", 64), strings.Repeat("a", 65)}
	names = append(names, filepath.Base(filepath.Dir(s.logPath(names[0]))))
	seen := map[string]bool{}
	for _, id := range names {
		path := s.logPath(id)
		dir := filepath.Dir(path)
		if filepath.Dir(dir) != filepath.Join("data", "daemon-apps") || seen[dir] {
			t.Fatalf("%q uses %q", id, dir)
		}
		seen[dir] = true
		if id == "my_app" && filepath.Base(dir) != id {
			t.Fatal(dir)
		}
		s.updateStatus(Spec{AppID: id, ProcessID: id}, nil, false, 0, "stopped", "")
		w, err := newRotatingDaemonLogWriter(path, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := w.Write([]byte(id)); err != nil {
				_ = w.Close()
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range names {
		if tail, err := s.LogTail(id, 0); err != nil || tail.Tail != id {
			t.Fatalf("%s tail=%+v err=%v", id, tail, err)
		}
	}
	archives, err := s.PendingLogArchives(16)
	if err != nil || len(archives) != len(names) {
		t.Fatalf("archives=%v err=%v", archives, err)
	}
	centerID := regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	for _, a := range archives {
		name := readGzipFileForTest(t, a.Path)
		if a.LogFile != s.logPath(name) || a.AppID != filepath.Base(filepath.Dir(a.Path)) || !centerID.MatchString(a.AppID) || a.ProcessID != name {
			t.Errorf("archive of %q=%+v", name, a)
		}
	}
	pending, err := PendingLogArchives(16)
	if err != nil || len(pending) != len(names) {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	for i, a := range pending {
		if a.AppID != archives[i].AppID || a.LogFile != archives[i].LogFile {
			t.Errorf("without a supervisor: archive=%+v want %+v", a, archives[i])
		}
	}
}
