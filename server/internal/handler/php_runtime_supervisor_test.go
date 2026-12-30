package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestRuntimeAppHTTPProcessControllerUsesUnixSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	actionCh := make(chan runtimeAppProcessActionRequest, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/php/processes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method=%s want GET", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"processes": []PHPRuntimeProcessStatus{{RuntimeID: "php85", Running: true, PID: 123}},
		})
	})
	mux.HandleFunc("/v1/php/action", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method=%s want POST", r.Method)
		}
		var in runtimeAppProcessActionRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Fatalf("decode action: %v", err)
		}
		actionCh <- in
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/v1/daemon/log", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method=%s want POST", r.Method)
		}
		var in runtimeAppProcessActionRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Fatalf("decode daemon log request: %v", err)
		}
		if in.ProcessID != "mqtt-broker" || in.MaxBytes != 4096 {
			t.Fatalf("daemon log request=%+v", in)
		}
		_ = json.NewEncoder(w).Encode(DaemonRuntimeProcessLog{
			AppID:     "mqtt-broker",
			ProcessID: "mqtt-broker",
			LogFile:   "data/daemon-apps/mqtt-broker/daemon-supervisor.log",
			Tail:      "ready\n",
			MaxBytes:  4096,
		})
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(socketPath)
	})

	controller, err := NewRuntimeAppProcessHTTPController(socketPath)
	if err != nil {
		t.Fatalf("NewRuntimeAppProcessHTTPController: %v", err)
	}
	processes := controller.PHPRuntimeProcessSnapshot()
	if len(processes) != 1 || processes[0].RuntimeID != "php85" || !processes[0].Running || processes[0].PID != 123 {
		t.Fatalf("processes=%+v", processes)
	}
	if err := controller.ReloadPHPRuntimeProcess("php85"); err != nil {
		t.Fatalf("ReloadPHPRuntimeProcess: %v", err)
	}
	got := <-actionCh
	if got.Action != "reload" || got.RuntimeID != "php85" {
		t.Fatalf("action=%+v", got)
	}
	logTail, err := controller.DaemonRuntimeProcessLog("mqtt-broker", 4096)
	if err != nil {
		t.Fatalf("DaemonRuntimeProcessLog: %v", err)
	}
	if logTail.AppID != "mqtt-broker" || logTail.Tail != "ready\n" {
		t.Fatalf("daemon log=%+v", logTail)
	}
}

func TestRuntimeAppHTTPProcessControllerReturnsServerError(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/psgi/action", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "process is not materialized"})
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(socketPath)
	})

	controller, err := NewRuntimeAppProcessHTTPController(socketPath)
	if err != nil {
		t.Fatalf("NewRuntimeAppProcessHTTPController: %v", err)
	}
	if err := controller.StartPSGIProcess("app-1"); err == nil || err.Error() != "runtime app process control failed: process is not materialized" {
		t.Fatalf("StartPSGIProcess error=%v", err)
	}
}

func TestPHPRuntimeSupervisorStartsRestartsAndStopsRuntime(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	docroot := filepath.Join(tmp, "apps", "app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	runUser := strconv.Itoa(os.Geteuid())
	runGroup := strconv.Itoa(os.Getegid())

	initialInventory := defaultPHPRuntimeInventoryRaw
	initialVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": 9211,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "linked_upstream_name": "app"
    }
  ]
}`
	proxyRaw := mustJSON(normalizeProxyRulesConfig(ProxyRulesConfig{
		Upstreams: []ProxyUpstream{
			{Name: "app", URL: "http://127.0.0.1:8081", Weight: 1, Enabled: true},
			{Name: "primary", URL: "http://127.0.0.1:8080", Weight: 1, Enabled: true},
		},
	}))
	if err := os.WriteFile(inventoryPath, []byte(initialInventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	if err := os.WriteFile(vhostPath, []byte(initialVhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
		RunUser:     runUser,
		RunGroup:    runGroup,
		BinaryBody:  fakePHPRuntimeSupervisorBinaryBody(),
	})
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, initialInventory, inventoryPath)
	importVhostRuntimeDBForTest(t, initialVhosts, inventoryCfg)
	importProxyRuntimeDBForTest(t, proxyRaw)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	if err := InitPHPRuntimeSupervisor(); err != nil {
		t.Fatalf("InitPHPRuntimeSupervisor: %v", err)
	}

	socket := phpFPMSocketPath(filepath.Join(tmp, "runtime", "php82"), "app-php")
	if socket == "" {
		t.Skipf("the path of the temporary directory is too long for a socket: %s", tmp)
	}
	waitForListenState(t, "unix", socket, true)
	waitForTCPState(t, "127.0.0.1:9211", false)
	statuses := PHPRuntimeProcessSnapshot()
	if len(statuses) != 1 {
		t.Fatalf("process count=%d want=1", len(statuses))
	}
	if !statuses[0].Running || statuses[0].PID <= 0 {
		t.Fatalf("unexpected runtime status: %+v", statuses[0])
	}
	if statuses[0].ConfiguredUser != runUser || statuses[0].ConfiguredGroup != runGroup {
		t.Fatalf("configured identity mismatch: %+v", statuses[0])
	}
	if statuses[0].EffectiveUID != os.Geteuid() || statuses[0].EffectiveGID != os.Getegid() {
		t.Fatalf("effective identity mismatch: %+v", statuses[0])
	}

	_, etag, _, _ := VhostConfigSnapshot()
	updatedVhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": 9212,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "runtime_id": "php82",
      "generated_target": "app-php",
      "php_value": {"memory_limit": "64M"},
      "linked_upstream_name": "app"
    }
  ]
}`
	if _, _, err := ApplyVhostConfigRaw(etag, updatedVhosts); err != nil {
		t.Fatalf("ApplyVhostConfigRaw: %v", err)
	}

	waitForListenState(t, "unix", socket, true)
	if updated := PHPRuntimeProcessSnapshot(); len(updated) != 1 || !updated[0].Running || updated[0].PID == statuses[0].PID {
		t.Fatalf("the runtime was not restarted: before %+v after %+v", statuses, updated)
	}

	_, etag, _, _ = VhostConfigSnapshot()
	if _, _, err := ApplyVhostConfigRaw(etag, defaultVhostConfigRaw); err != nil {
		t.Fatalf("ApplyVhostConfigRaw(delete): %v", err)
	}

	waitForListenState(t, "unix", socket, false)
	if len(PHPRuntimeProcessSnapshot()) != 0 {
		t.Fatalf("process snapshot should be empty after deleting the last vhost: %+v", PHPRuntimeProcessSnapshot())
	}
}

func TestPHPRuntimeSupervisorDelaysAndLimitsRestartsOfExitedRuntime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer resetPHPFoundationRuntimesForTest(t)()

		sup := &phpRuntimeSupervisor{
			processes:       map[string]*phpRuntimeManagedProcess{},
			statuses:        map[string]PHPRuntimeProcessStatus{},
			restarts:        map[string]phpRuntimeRestartState{},
			manuallyStopped: map[string]bool{},
		}
		mat := PHPRuntimeMaterializedStatus{RuntimeID: "php82"}
		// A missing file makes a retry observable without starting a child.
		phpRuntimeMaterializationMu.Lock()
		phpRuntimeMaterialized = map[string]PHPRuntimeMaterializedStatus{mat.RuntimeID: mat}
		phpRuntimeMaterializationMu.Unlock()
		exit := func() {
			proc := &phpRuntimeManagedProcess{runtimeID: mat.RuntimeID, desired: true}
			sup.mu.Lock()
			sup.processes[mat.RuntimeID] = proc
			sup.mu.Unlock()
			sup.handleExit(mat, proc, errors.New("exit status 78"))
		}
		lastAction := func() string {
			sup.mu.Lock()
			defer sup.mu.Unlock()
			return sup.statuses[mat.RuntimeID].LastAction
		}

		for i := 1; i <= phpRuntimeMaxRestart; i++ {
			exit()
			synctest.Wait()
			if got := lastAction(); got != "exited" {
				t.Fatalf("exit %d: last_action=%q before the delay, want exited", i, got)
			}
			time.Sleep(phpRuntimeRestartDelay)
			synctest.Wait()
			if got := lastAction(); got != "reconcile_error" {
				t.Fatalf("exit %d: last_action=%q after the delay, want reconcile_error", i, got)
			}
		}

		exit()
		time.Sleep(phpRuntimeRestartDelay)
		synctest.Wait()
		if got := lastAction(); got != "restart_limited" {
			t.Fatalf("last_action=%q want restart_limited", got)
		}

		// It tries again by itself once the window has passed.
		time.Sleep(phpRuntimeRestartWindow)
		synctest.Wait()
		if got := lastAction(); got != "reconcile_error" {
			t.Fatalf("last_action=%q after the window, want reconcile_error", got)
		}
		exit()
		time.Sleep(phpRuntimeRestartDelay)
		synctest.Wait()
		if got := lastAction(); got != "reconcile_error" {
			t.Fatalf("last_action=%q after the window, want reconcile_error", got)
		}

		for i := 0; i < phpRuntimeMaxRestart; i++ {
			exit()
		}
		if got := lastAction(); got != "restart_limited" {
			t.Fatalf("last_action=%q want restart_limited", got)
		}
		if err := sup.stop(mat.RuntimeID, true); err != nil {
			t.Fatalf("stop: %v", err)
		}
		exit()
		synctest.Wait()
		if got := lastAction(); got == "restart_limited" {
			t.Fatalf("removing the runtime should clear the restart count, last_action=%q", got)
		}
		time.Sleep(phpRuntimeRestartWindow) // let the pending attempts end
	})
}

func TestPSGIRuntimeSupervisorDelaysAndLimitsRestartsOfExitedProcess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer resetPHPFoundationRuntimesForTest(t)()

		sup := &psgiRuntimeSupervisor{
			processes:       map[string]*psgiRuntimeManagedProcess{},
			statuses:        map[string]PSGIRuntimeProcessStatus{},
			restarts:        map[string]phpRuntimeRestartState{},
			manuallyStopped: map[string]bool{},
		}
		mat := PSGIRuntimeMaterializedStatus{ProcessID: "app"}
		// A missing file makes a retry observable without starting a child.
		psgiRuntimeMaterializationMu.Lock()
		psgiRuntimeMaterialized = map[string]PSGIRuntimeMaterializedStatus{mat.ProcessID: mat}
		psgiRuntimeMaterializationMu.Unlock()
		// The process had accepted connections before it exited.
		exit := func() {
			proc := &psgiRuntimeManagedProcess{processID: mat.ProcessID, desired: true, ready: true}
			sup.mu.Lock()
			sup.processes[mat.ProcessID] = proc
			sup.mu.Unlock()
			sup.handleExit(mat, proc, errors.New("exit status 2"))
		}
		lastAction := func() string {
			sup.mu.Lock()
			defer sup.mu.Unlock()
			return sup.statuses[mat.ProcessID].LastAction
		}

		for i := 1; i <= phpRuntimeMaxRestart; i++ {
			exit()
			synctest.Wait()
			if got := lastAction(); got != "exited" {
				t.Fatalf("exit %d: last_action=%q before the delay, want exited", i, got)
			}
			time.Sleep(phpRuntimeRestartDelay)
			synctest.Wait()
			if got := lastAction(); got != "reconcile_error" {
				t.Fatalf("exit %d: last_action=%q after the delay, want reconcile_error", i, got)
			}
		}

		exit()
		time.Sleep(phpRuntimeRestartDelay)
		synctest.Wait()
		if got := lastAction(); got != "restart_limited" {
			t.Fatalf("last_action=%q want restart_limited", got)
		}

		// It tries again by itself once the window has passed.
		time.Sleep(phpRuntimeRestartWindow)
		synctest.Wait()
		if got := lastAction(); got != "reconcile_error" {
			t.Fatalf("last_action=%q after the window, want reconcile_error", got)
		}

		for i := 0; i <= phpRuntimeMaxRestart; i++ {
			exit()
		}
		if got := lastAction(); got != "restart_limited" {
			t.Fatalf("last_action=%q want restart_limited", got)
		}
		if err := sup.stop(mat.ProcessID, true); err != nil {
			t.Fatalf("stop: %v", err)
		}
		exit()
		synctest.Wait()
		if got := lastAction(); got == "restart_limited" {
			t.Fatalf("removing the process should clear the restart count, last_action=%q", got)
		}
		time.Sleep(phpRuntimeRestartWindow) // let the pending attempts end
	})
}

// A runtime that is removed from the configuration while it is down must not
// leave its status behind.
func TestRuntimeSupervisorsForgetExitedRuntimeThatIsRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		phpSup := &phpRuntimeSupervisor{
			processes:       map[string]*phpRuntimeManagedProcess{},
			statuses:        map[string]PHPRuntimeProcessStatus{},
			restarts:        map[string]phpRuntimeRestartState{},
			manuallyStopped: map[string]bool{},
		}
		phpMat := PHPRuntimeMaterializedStatus{RuntimeID: "php82"}
		phpProc := &phpRuntimeManagedProcess{runtimeID: phpMat.RuntimeID, desired: true}
		phpSup.processes[phpMat.RuntimeID] = phpProc
		phpSup.handleExit(phpMat, phpProc, errors.New("signal: killed"))
		if err := phpSup.reconcile(nil); err != nil {
			t.Fatalf("php reconcile: %v", err)
		}
		if len(phpSup.statuses) != 0 || len(phpSup.restarts) != 0 || len(phpSup.manuallyStopped) != 0 {
			t.Errorf("php-fpm kept state of a removed runtime: statuses=%v restarts=%v", phpSup.statuses, phpSup.restarts)
		}

		psgiSup := &psgiRuntimeSupervisor{
			processes:       map[string]*psgiRuntimeManagedProcess{},
			statuses:        map[string]PSGIRuntimeProcessStatus{},
			restarts:        map[string]phpRuntimeRestartState{},
			manuallyStopped: map[string]bool{},
		}
		psgiMat := PSGIRuntimeMaterializedStatus{ProcessID: "app"}
		psgiProc := &psgiRuntimeManagedProcess{processID: psgiMat.ProcessID, desired: true}
		psgiSup.processes[psgiMat.ProcessID] = psgiProc
		psgiSup.handleExit(psgiMat, psgiProc, errors.New("exit status 2"))
		if status := psgiSup.statuses[psgiMat.ProcessID]; status.LastAction != "start_failed" {
			t.Fatalf("psgi status=%+v, want start_failed", status)
		}
		if err := psgiSup.reconcile(nil); err != nil {
			t.Fatalf("psgi reconcile: %v", err)
		}
		if len(psgiSup.statuses) != 0 || len(psgiSup.manuallyStopped) != 0 {
			t.Errorf("psgi kept state of a removed process: statuses=%v", psgiSup.statuses)
		}
		time.Sleep(phpRuntimeRestartDelay) // let the pending start end
	})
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

// installSleepingPHPRuntimeForTest registers a supervisor and a runtime whose
// php-fpm just waits. Processes the supervisor lost track of are killed at the end.
func installSleepingPHPRuntimeForTest(t *testing.T) (*phpRuntimeSupervisor, PHPRuntimeMaterializedStatus) {
	t.Helper()
	restore := resetPHPFoundationRuntimesForTest(t)
	t.Cleanup(restore)
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(cwd, "php-fpm")
	if err := os.WriteFile(binaryPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join("data", "php-fpm", "runtime", "php82")
	poolFile := filepath.Join(runtimeDir, "pools", "app.conf")
	for path, body := range map[string]string{filepath.Join(runtimeDir, "php-fpm.conf"): "[global]\n", poolFile: "[app]\n"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mat := PHPRuntimeMaterializedStatus{
		RuntimeID:  "php82",
		BinaryPath: binaryPath,
		RuntimeDir: runtimeDir,
		ConfigFile: filepath.Join(runtimeDir, "php-fpm.conf"),
		PoolFiles:  []string{poolFile},
	}
	sup := &phpRuntimeSupervisor{
		processes:       map[string]*phpRuntimeManagedProcess{},
		statuses:        map[string]PHPRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	phpRuntimeSupervisorMu.Lock()
	phpRuntimeSupervisorRt = sup
	phpRuntimeSupervisorMu.Unlock()
	phpRuntimeMaterializationMu.Lock()
	phpRuntimeMaterialized = map[string]PHPRuntimeMaterializedStatus{mat.RuntimeID: mat}
	phpRuntimeMaterializationMu.Unlock()
	before := liveChildrenForTest(t)
	t.Cleanup(func() {
		_ = sup.shutdown()
		for _, pid := range newChildrenForTest(t, before) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return sup, mat
}

// Two requests to start the same runtime can arrive at the same moment, for
// example the delayed start after a crash and an operator pressing Start.
func TestPHPRuntimeSupervisorStartsOneProcessWhenAskedTwiceAtOnce(t *testing.T) {
	sup, mat := installSleepingPHPRuntimeForTest(t)
	for round := 1; round <= 10; round++ {
		before := liveChildrenForTest(t)
		begin := make(chan struct{})
		var wg sync.WaitGroup
		for _, ask := range []func() error{
			func() error { return sup.reconcile([]PHPRuntimeMaterializedStatus{mat}) },
			func() error { return sup.startRuntime(mat.RuntimeID) },
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-begin
				if err := ask(); err != nil {
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		close(begin)
		wg.Wait()
		if started := newChildrenForTest(t, before); len(started) != 1 {
			t.Fatalf("round %d: %d php-fpm masters were started, want 1", round, len(started))
		}
		if err := sup.stop(mat.RuntimeID, false); err != nil {
			t.Fatalf("stop: %v", err)
		}
	}
}

// installSleepingPSGIRuntimeForTest is the PSGI counterpart of installSleepingPHPRuntimeForTest.
// The process counts as ready because the test itself listens on its port.
func installSleepingPSGIRuntimeForTest(t *testing.T) (*psgiRuntimeSupervisor, PSGIRuntimeMaterializedStatus) {
	t.Helper()
	restore := resetPHPFoundationRuntimesForTest(t)
	t.Cleanup(restore)
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	runtimeDir := filepath.Join("data", "psgi", "runtime", "app")
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(cwd, "perl"):                     "#!/bin/sh\n",
		filepath.Join(cwd, "starman"):                  "#!/bin/sh\nexec sleep 30\n",
		filepath.Join(cwd, "app", "app.psgi"):          "sub { }\n",
		filepath.Join(runtimeDir, "process.json"):      "{}\n",
		filepath.Join(cwd, "public", ".keep-for-test"): "",
	}
	for path, body := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(path, "/perl") || strings.HasSuffix(path, "/starman") {
			mode = 0o755
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	mat := PSGIRuntimeMaterializedStatus{
		ProcessID:    "app",
		VhostName:    "app",
		PerlPath:     filepath.Join(cwd, "perl"),
		StarmanPath:  filepath.Join(cwd, "starman"),
		RuntimeDir:   runtimeDir,
		ManifestFile: filepath.Join(runtimeDir, "process.json"),
		AppRoot:      filepath.Join(cwd, "app"),
		DocumentRoot: filepath.Join(cwd, "public"),
		PSGIFile:     "app.psgi",
		PSGIPath:     filepath.Join(cwd, "app", "app.psgi"),
		ListenHost:   "127.0.0.1",
		ListenPort:   listener.Addr().(*net.TCPAddr).Port,
		Workers:      1,
		MaxRequests:  10,
	}
	sup := &psgiRuntimeSupervisor{
		processes:       map[string]*psgiRuntimeManagedProcess{},
		statuses:        map[string]PSGIRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	psgiRuntimeSupervisorMu.Lock()
	psgiRuntimeSupervisorRt = sup
	psgiRuntimeSupervisorMu.Unlock()
	psgiRuntimeMaterializationMu.Lock()
	psgiRuntimeMaterialized = map[string]PSGIRuntimeMaterializedStatus{mat.ProcessID: mat}
	psgiRuntimeMaterializationMu.Unlock()
	before := liveChildrenForTest(t)
	t.Cleanup(func() {
		_ = sup.shutdown()
		for _, pid := range newChildrenForTest(t, before) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return sup, mat
}

func TestPSGIRuntimeSupervisorStartsOneProcessWhenAskedTwiceAtOnce(t *testing.T) {
	sup, mat := installSleepingPSGIRuntimeForTest(t)
	for round := 1; round <= 10; round++ {
		before := liveChildrenForTest(t)
		begin := make(chan struct{})
		var wg sync.WaitGroup
		for _, ask := range []func() error{
			func() error { return sup.reconcile([]PSGIRuntimeMaterializedStatus{mat}) },
			func() error { return sup.startProcess(mat.ProcessID) },
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-begin
				if err := ask(); err != nil {
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		close(begin)
		wg.Wait()
		if started := newChildrenForTest(t, before); len(started) != 1 {
			t.Fatalf("round %d: %d starman masters were started, want 1", round, len(started))
		}
		if err := sup.stop(mat.ProcessID, false); err != nil {
			t.Fatalf("stop: %v", err)
		}
	}
}

// A delayed start after a crash may have looked up the supervisor just before
// the shutdown and get its turn after it. Nothing would stop what it starts.
func TestRuntimeSupervisorsStartNothingAfterShutdown(t *testing.T) {
	t.Run("php-fpm", func(t *testing.T) {
		sup, mat := installSleepingPHPRuntimeForTest(t)
		if err := sup.shutdown(); err != nil {
			t.Fatalf("shutdown: %v", err)
		}
		before := liveChildrenForTest(t)
		err := sup.reconcile([]PHPRuntimeMaterializedStatus{mat})
		if started := newChildrenForTest(t, before); len(started) != 0 {
			t.Fatalf("%d php-fpm masters were started after the shutdown (err=%v)", len(started), err)
		}
	})
	t.Run("psgi", func(t *testing.T) {
		sup, mat := installSleepingPSGIRuntimeForTest(t)
		if err := sup.shutdown(); err != nil {
			t.Fatalf("shutdown: %v", err)
		}
		before := liveChildrenForTest(t)
		err := sup.reconcile([]PSGIRuntimeMaterializedStatus{mat})
		if started := newChildrenForTest(t, before); len(started) != 0 {
			t.Fatalf("%d starman masters were started after the shutdown (err=%v)", len(started), err)
		}
	})
}

// The runtime user can replace a generated file with a pipe. The signature is
// computed under the lock of all starts and stops, so reading it must not wait
// for a writer.
func TestRuntimeMaterializationSignaturesDoNotWaitForPipe(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, sign := range map[string]func() (string, error){
		"php-fpm config": func() (string, error) {
			return phpRuntimeMaterializationSignature(PHPRuntimeMaterializedStatus{RuntimeDir: dir, ConfigFile: pipe})
		},
		"php-fpm pool": func() (string, error) {
			return phpRuntimeMaterializationSignature(PHPRuntimeMaterializedStatus{RuntimeDir: dir, ConfigFile: regular, PoolFiles: []string{pipe}})
		},
		"psgi manifest": func() (string, error) {
			return psgiRuntimeMaterializationSignature(PSGIRuntimeMaterializedStatus{RuntimeDir: dir, ManifestFile: pipe})
		},
	} {
		done := make(chan error, 1)
		go func() {
			_, err := sign()
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: a pipe was accepted", name)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: reading a pipe waits for a writer", name)
			// Let the blocked reader go.
			if writer, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				_ = writer.Close()
			}
			<-done
		}
	}
}

// The runtime user can also leave a huge file, which may be sparse, where a
// signature reads. It is refused without reading it into memory.
func TestRuntimeMaterializationSignaturesRefuseHugeFiles(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(dir, "huge")
	if err := os.WriteFile(huge, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(huge, 256<<20); err != nil {
		t.Fatal(err)
	}
	for name, sign := range map[string]func() (string, error){
		"php-fpm config": func() (string, error) {
			return phpRuntimeMaterializationSignature(PHPRuntimeMaterializedStatus{RuntimeDir: dir, ConfigFile: huge})
		},
		"php-fpm pool": func() (string, error) {
			return phpRuntimeMaterializationSignature(PHPRuntimeMaterializedStatus{RuntimeDir: dir, ConfigFile: regular, PoolFiles: []string{huge}})
		},
		"psgi manifest": func() (string, error) {
			return psgiRuntimeMaterializationSignature(PSGIRuntimeMaterializedStatus{RuntimeDir: dir, ManifestFile: huge})
		},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := sign()
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Errorf("%s: a huge file was accepted", name)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 8<<20 {
			t.Errorf("%s: allocated %d bytes", name, allocated)
		}
	}
}

// Reload on a runtime that is down because it crashed (and waits for its next
// start) starts it now. Reload on a runtime that an operator stopped does not
// undo that stop.
func TestPHPRuntimeSupervisorReloadStartsRuntimeThatIsDown(t *testing.T) {
	sup, mat := installSleepingPHPRuntimeForTest(t)

	before := liveChildrenForTest(t)
	if err := sup.reloadRuntime(mat.RuntimeID); err != nil {
		t.Fatalf("reload of a runtime that is down: %v", err)
	}
	if started := newChildrenForTest(t, before); len(started) != 1 {
		t.Fatalf("%d php-fpm masters are running after reload, want 1", len(started))
	}

	if err := sup.stopRuntime(mat.RuntimeID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := sup.reloadRuntime(mat.RuntimeID); err == nil {
		t.Fatal("reload should refuse a runtime that an operator stopped")
	}
	if err := sup.reconcile([]PHPRuntimeMaterializedStatus{mat}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if running := newChildrenForTest(t, before); len(running) != 0 {
		t.Fatalf("the refused reload cancelled the manual stop: %d masters are running", len(running))
	}
}

func TestPSGIRuntimeSupervisorReloadKeepsOperatorStop(t *testing.T) {
	sup, mat := installSleepingPSGIRuntimeForTest(t)

	before := liveChildrenForTest(t)
	if err := sup.startProcess(mat.ProcessID); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := sup.stopProcess(mat.ProcessID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := sup.reloadProcess(mat.ProcessID); err == nil {
		t.Fatal("reload should refuse a process that an operator stopped")
	}
	if err := sup.reconcile([]PSGIRuntimeMaterializedStatus{mat}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if running := newChildrenForTest(t, before); len(running) != 0 {
		t.Fatalf("the refused reload cancelled the manual stop: %d masters are running", len(running))
	}
}

// A runtime directory belongs to the runtime's user, who can put a link where
// the supervisor opens its log. That runtime stays down with its error in the
// status and the secret behind the link stays untouched. The runtimes after it
// still start, and so does the Gateway (reconcile returns no error). Asking for
// the runtime by name still reports why it is down.
func TestPHPRuntimeSupervisorReconcileStartsOtherRuntimesWhenLogIsLinkedOutside(t *testing.T) {
	sup, healthy := installSleepingPHPRuntimeForTest(t)
	broken := healthy
	broken.RuntimeID = "php80" // sorts before php82, so that the loop meets it first
	broken.RuntimeDir = filepath.Join("data", "php-fpm", "runtime", broken.RuntimeID)
	broken.ConfigFile = filepath.Join(broken.RuntimeDir, "php-fpm.conf")
	broken.PoolFiles = []string{filepath.Join(broken.RuntimeDir, "pools", "app.conf")}
	for _, path := range append([]string{broken.ConfigFile}, broken.PoolFiles...) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("[global]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(broken.RuntimeDir, "php-fpm-supervisor.log")); err != nil {
		t.Fatal(err)
	}
	phpRuntimeMaterializationMu.Lock()
	phpRuntimeMaterialized[broken.RuntimeID] = broken
	phpRuntimeMaterializationMu.Unlock()

	before := liveChildrenForTest(t)
	if err := sup.reconcile([]PHPRuntimeMaterializedStatus{broken, healthy}); err == nil || !strings.Contains(err.Error(), broken.RuntimeID) {
		t.Fatalf("reconcile error=%v, want the runtime that is down", err)
	}
	sup.mu.Lock()
	brokenStatus, healthyStatus := sup.statuses[broken.RuntimeID], sup.statuses[healthy.RuntimeID]
	_, brokenRunning := sup.processes[broken.RuntimeID]
	sup.mu.Unlock()
	if brokenRunning || brokenStatus.Running || brokenStatus.LastAction != "start_failed" || brokenStatus.LastError == "" {
		t.Fatalf("broken runtime status=%+v running=%v, want down with start_failed and its error", brokenStatus, brokenRunning)
	}
	if !healthyStatus.Running || healthyStatus.PID == 0 {
		t.Fatalf("healthy runtime status=%+v, want running", healthyStatus)
	}
	if started := newChildrenForTest(t, before); len(started) != 1 {
		t.Fatalf("%d php-fpm masters are running, want 1", len(started))
	}
	if body, err := os.ReadFile(secret); err != nil || string(body) != "SECRET\n" {
		t.Fatalf("the file behind the link was changed: %q, %v", body, err)
	}
	if err := sup.startRuntime(broken.RuntimeID); err == nil {
		t.Fatal("starting the broken runtime by name should report its error")
	}
}

// The same for PSGI: process "aaa-broken" sorts before "app".
func TestPSGIRuntimeSupervisorReconcileStartsOtherProcessesWhenLogIsLinkedOutside(t *testing.T) {
	sup, healthy := installSleepingPSGIRuntimeForTest(t)
	broken := healthy
	broken.ProcessID, broken.VhostName = "aaa-broken", "aaa-broken"
	broken.RuntimeDir = filepath.Join("data", "psgi", "runtime", broken.ProcessID)
	broken.ManifestFile = filepath.Join(broken.RuntimeDir, "process.json")
	if err := os.MkdirAll(broken.RuntimeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(broken.ManifestFile, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(broken.RuntimeDir, "starman-supervisor.log")); err != nil {
		t.Fatal(err)
	}
	psgiRuntimeMaterializationMu.Lock()
	psgiRuntimeMaterialized[broken.ProcessID] = broken
	psgiRuntimeMaterializationMu.Unlock()

	before := liveChildrenForTest(t)
	if err := sup.reconcile([]PSGIRuntimeMaterializedStatus{broken, healthy}); err == nil || !strings.Contains(err.Error(), broken.ProcessID) {
		t.Fatalf("reconcile error=%v, want the process that is down", err)
	}
	sup.mu.Lock()
	brokenStatus, healthyStatus := sup.statuses[broken.ProcessID], sup.statuses[healthy.ProcessID]
	_, brokenRunning := sup.processes[broken.ProcessID]
	sup.mu.Unlock()
	if brokenRunning || brokenStatus.Running || brokenStatus.LastAction != "start_failed" || brokenStatus.LastError == "" {
		t.Fatalf("broken process status=%+v running=%v, want down with start_failed and its error", brokenStatus, brokenRunning)
	}
	if healthyStatus.PID == 0 {
		t.Fatalf("healthy process status=%+v, want started", healthyStatus)
	}
	if started := newChildrenForTest(t, before); len(started) != 1 {
		t.Fatalf("%d starman masters are running, want 1", len(started))
	}
	if body, err := os.ReadFile(secret); err != nil || string(body) != "SECRET\n" {
		t.Fatalf("the file behind the link was changed: %q, %v", body, err)
	}
	if err := sup.startProcess(broken.ProcessID); err == nil {
		t.Fatal("starting the broken process by name should report its error")
	}
}

// The startup goes on when a daemon app cannot be started: the supervisor tells
// that some runtimes are down, the startup logs it and starts the others. A
// failure that is not of that kind stays an error.
func TestStartupGoesOnWhenDaemonAppCannotStart(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())
	script := filepath.Join("data", "runtime-sites", "b-healthy", "app", "bin", "server")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	vhostPath := filepath.Join(t.TempDir(), "vhosts.json")
	raw := `{"vhosts":[
{"name":"a-broken","mode":"daemon","enabled":true,"app_root":"data/runtime-sites/a-broken/app","command":"bin/server"},
{"name":"b-healthy","mode":"daemon","enabled":true,"app_root":"data/runtime-sites/b-healthy/app","command":"bin/server"}]}`
	if err := os.WriteFile(vhostPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	err := InitDaemonRuntimeSupervisor()
	defer func() { _ = ShutdownDaemonRuntimeSupervisor() }()
	if !IsRuntimeStartFailure(err) || !strings.Contains(err.Error(), "a-broken") {
		t.Fatalf("InitDaemonRuntimeSupervisor error=%v, want the runtimes that are down", err)
	}
	if err := WarnRuntimeStartFailure("daemon runtime supervisor", err); err != nil {
		t.Fatalf("the startup should go on: %v", err)
	}
	if other := errors.New("db is gone"); WarnRuntimeStartFailure("daemon runtime supervisor", other) != other {
		t.Fatal("an error that is not about runtimes that are down must stay")
	}
	for _, status := range DaemonRuntimeProcessSnapshot() {
		switch status.AppID {
		case "a-broken":
			if status.Running || status.LastAction != "preflight_failed" || status.LastError == "" {
				t.Fatalf("broken daemon app status=%+v", status)
			}
		case "b-healthy":
			if !status.Running {
				t.Fatalf("healthy daemon app status=%+v, want running", status)
			}
		}
	}
	// Reading the configuration again, as a process owner does for each request, does not fail either.
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime with the supervisor running: %v", err)
	}
}

// Over the control socket, the answer 422 of a reconcile says that some runtimes
// are down. Any other failure is not that: it must stop the startup.
func TestRuntimeAppProcessHTTPControllerReconcileTellsStartFailureFromOthers(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	status := http.StatusOK
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"php runtime \"php80\": down"}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	controller, err := NewRuntimeAppProcessHTTPController(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, reconcile := range map[string]func() error{
		"php": controller.ReconcilePHPRuntimeSupervisor, "psgi": controller.ReconcilePSGIRuntimeSupervisor, "daemon": controller.ReconcileDaemonRuntimeSupervisor,
	} {
		status = http.StatusOK
		if err := reconcile(); err != nil {
			t.Fatalf("200: %v", err)
		}
		status = http.StatusUnprocessableEntity
		if err := reconcile(); !IsRuntimeStartFailure(err) || !strings.Contains(err.Error(), "php80") {
			t.Fatalf("422: error=%v, want a start failure that says which runtime", err)
		}
		status = http.StatusInternalServerError
		if err := reconcile(); err == nil || IsRuntimeStartFailure(err) {
			t.Fatalf("500: error=%v, want an error that is not a start failure", err)
		}
	}
	_ = srv.Close()
	if err := controller.ReconcilePHPRuntimeSupervisor(); err == nil || IsRuntimeStartFailure(err) {
		t.Fatalf("no connection: error=%v, want an error that is not a start failure", err)
	}
}

// Switching users needs root, and the check only means something when root
// has supplementary groups (docker run --group-add 1234); otherwise skip.
func requireRootWithSupplementaryGroups(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("switching to another user needs root")
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) == 0 {
		t.Skip("root has no supplementary groups; run with docker --group-add")
	}
}

func supplementaryGroupsOfProcess(t *testing.T, pid int) string {
	t.Helper()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatalf("read process status: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "Groups:"); ok {
			return strings.TrimSpace(value)
		}
	}
	t.Fatal("process status has no Groups line")
	return ""
}

func TestPHPRuntimeSupervisorStartDropsSupplementaryGroupsOfRoot(t *testing.T) {
	requireRootWithSupplementaryGroups(t)
	tmp := t.TempDir()
	for _, dir := range []string{tmp, filepath.Dir(tmp)} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod: %v", err)
		}
	}
	binaryPath := filepath.Join(tmp, "php-fpm")
	if err := os.WriteFile(binaryPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write php-fpm: %v", err)
	}
	configPath := filepath.Join(tmp, "php-fpm.conf")
	if err := os.WriteFile(configPath, []byte("[global]\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	sup := &phpRuntimeSupervisor{
		processes:       map[string]*phpRuntimeManagedProcess{},
		statuses:        map[string]PHPRuntimeProcessStatus{},
		manuallyStopped: map[string]bool{},
	}
	mat := PHPRuntimeMaterializedStatus{RuntimeID: "php82", BinaryPath: binaryPath, ConfigFile: configPath, RuntimeDir: tmp}
	if err := sup.start(mat, "sig", phpRuntimeResolvedIdentity{UID: 65534, GID: 65534}); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = sup.stop(mat.RuntimeID, true) })
	sup.mu.Lock()
	pid := sup.processes[mat.RuntimeID].cmd.Process.Pid
	sup.mu.Unlock()
	if got := supplementaryGroupsOfProcess(t, pid); got != "" {
		t.Fatalf("php-fpm kept supplementary groups %q of the parent", got)
	}
}

func TestPSGIRuntimeSupervisorStartDropsSupplementaryGroupsOfRoot(t *testing.T) {
	requireRootWithSupplementaryGroups(t)
	tmp := t.TempDir()
	for _, dir := range []string{tmp, filepath.Dir(tmp)} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod: %v", err)
		}
	}
	starmanPath := filepath.Join(tmp, "starman")
	if err := os.WriteFile(starmanPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write starman: %v", err)
	}
	sup := &psgiRuntimeSupervisor{
		processes:       map[string]*psgiRuntimeManagedProcess{},
		statuses:        map[string]PSGIRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	mat := PSGIRuntimeMaterializedStatus{ProcessID: "app", StarmanPath: starmanPath, RuntimeDir: tmp, AppRoot: tmp, ListenHost: "127.0.0.1"}
	if err := sup.start(mat, "sig", phpRuntimeResolvedIdentity{UID: 65534, GID: 65534}); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = sup.stop(mat.ProcessID, true) })
	sup.mu.Lock()
	pid := sup.processes[mat.ProcessID].cmd.Process.Pid
	sup.mu.Unlock()
	if got := supplementaryGroupsOfProcess(t, pid); got != "" {
		t.Fatalf("starman kept supplementary groups %q of the parent", got)
	}
}

// The supervisor log sits in a directory the runtime user controls. The
// Gateway opens it before it hands the file to the process, so a link there
// must not lead to a file elsewhere.
func TestRuntimeSupervisorLogDoesNotFollowLinkOutOfRuntimeDirectory(t *testing.T) {
	tmp := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho from-the-process\n"
	phpBinary, starman := filepath.Join(tmp, "php-fpm"), filepath.Join(tmp, "starman")
	for _, path := range []string{phpBinary, starman} {
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	phpDir, psgiDir := filepath.Join(tmp, "php"), filepath.Join(tmp, "psgi")
	for _, dir := range []string{phpDir, psgiDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(phpDir, "php-fpm.conf"), []byte("[global]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{filepath.Join(phpDir, "php-fpm-supervisor.log"), filepath.Join(psgiDir, "starman-supervisor.log")} {
		if err := os.Symlink(victim, link); err != nil {
			t.Fatal(err)
		}
	}
	identity := phpRuntimeResolvedIdentity{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}

	phpSup := &phpRuntimeSupervisor{
		processes:       map[string]*phpRuntimeManagedProcess{},
		statuses:        map[string]PHPRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	phpMat := PHPRuntimeMaterializedStatus{RuntimeID: "php82", BinaryPath: phpBinary, ConfigFile: filepath.Join(phpDir, "php-fpm.conf"), RuntimeDir: phpDir}
	if err := phpSup.start(phpMat, "sig", identity); err == nil {
		<-phpSup.processes["php82"].done
		t.Error("php-fpm start should fail when its log is a link out of the runtime directory")
	}

	psgiSup := &psgiRuntimeSupervisor{
		processes:       map[string]*psgiRuntimeManagedProcess{},
		statuses:        map[string]PSGIRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	psgiMat := PSGIRuntimeMaterializedStatus{ProcessID: "app", StarmanPath: starman, RuntimeDir: psgiDir, AppRoot: tmp, ListenHost: "127.0.0.1"}
	if err := psgiSup.start(psgiMat, "sig", identity); err == nil {
		<-psgiSup.processes["app"].done
		t.Error("psgi start should fail when its log is a link out of the runtime directory")
	}

	if raw, err := os.ReadFile(victim); err != nil || string(raw) != "keep" {
		t.Fatalf("victim=%q err=%v, want it untouched", raw, err)
	}
}

func TestPreparePSGIRuntimeStarmanPIDFileRemovesStaleFile(t *testing.T) {
	tmp := t.TempDir()
	port := closedLocalTCPPort(t)
	mat := PSGIRuntimeMaterializedStatus{
		ProcessID:  "app",
		RuntimeDir: tmp,
		ListenHost: "127.0.0.1",
		ListenPort: port,
	}
	pidPath := psgiRuntimePidPath(mat)
	if err := os.WriteFile(pidPath, []byte("18\n"), 0o644); err != nil {
		t.Fatalf("write pid file: %v", err)
	}
	if err := preparePSGIRuntimeStarmanPIDFile(mat); err != nil {
		t.Fatalf("prepare pid file: %v", err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("pid file should be removed, err=%v", err)
	}
}

func TestPreparePSGIRuntimeStarmanPIDFileRejectsUnmanagedListener(t *testing.T) {
	tmp := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	mat := PSGIRuntimeMaterializedStatus{
		ProcessID:  "app",
		RuntimeDir: tmp,
		ListenHost: "127.0.0.1",
		ListenPort: port,
	}
	pidPath := psgiRuntimePidPath(mat)
	if err := os.WriteFile(pidPath, []byte("18\n"), 0o644); err != nil {
		t.Fatalf("write pid file: %v", err)
	}
	err = preparePSGIRuntimeStarmanPIDFile(mat)
	if err == nil || !strings.Contains(err.Error(), "unmanaged listener") {
		t.Fatalf("err=%v want unmanaged listener", err)
	}
	if _, err := os.Stat(pidPath); err != nil {
		t.Fatalf("pid file should remain when listener is active: %v", err)
	}
}

func fakePHPRuntimeSupervisorBinaryBody() string {
	return `#!/bin/sh
CONFIG=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -y|--fpm-config)
      CONFIG="$2"
      shift 2
      ;;
    -F|--nodaemonize)
      shift
      ;;
    *)
      shift
      ;;
  esac
done
exec python3 - "$CONFIG" <<'PY'
import glob
import os
import signal
import socket
import sys
import time

config = sys.argv[1]
base = os.path.dirname(config)
sockets = []
running = True

def stop(signum, frame):
    global running
    running = False

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

for pool in sorted(glob.glob(os.path.join(base, "pools", "*.conf"))):
    listen = None
    with open(pool, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("listen ="):
                listen = line.split("=", 1)[1].strip()
                break
    if not listen:
        continue
    if listen.startswith("/"):
        if os.path.exists(listen):
            os.unlink(listen)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(listen)
    else:
        host, port = listen.rsplit(":", 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
    sock.listen(16)
    sockets.append(sock)

while running:
    time.sleep(0.05)

for sock in sockets:
    sock.close()
PY
`
}

func closedLocalTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return port
}

func waitForTCPState(t *testing.T, address string, wantOpen bool) {
	t.Helper()
	waitForListenState(t, "tcp", address, wantOpen)
}

func waitForListenState(t *testing.T, network string, address string, wantOpen bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout(network, address, 100*time.Millisecond)
		if wantOpen {
			if err == nil {
				_ = conn.Close()
				return
			}
		} else if err != nil {
			return
		} else {
			_ = conn.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if wantOpen {
		t.Fatalf("timed out waiting for %s to open", address)
	}
	t.Fatalf("timed out waiting for %s to close", address)
}

// installPreforkingStandInForTest makes the binary a master that starts one
// worker and then waits, as php-fpm and starman do. The worker holds the write
// end of a FIFO, so the second channel closes when no process holds it any more.
func installPreforkingStandInForTest(t *testing.T, binaryPath string) (workerStarted, workerGone <-chan struct{}) {
	t.Helper()
	dir := t.TempDir()
	fifo := filepath.Join(dir, "worker.fifo")
	pidPath := filepath.Join(dir, "worker.pid")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	script := "#!/bin/sh\nsleep 60 > " + shellQuoteCommandPart(fifo) + " &\necho $! > " + shellQuoteCommandPart(pidPath) + "\nexec sleep 30\n"
	// The next master needs a fresh FIFO while the current one is still running.
	if err := os.WriteFile(binaryPath+".tmp", []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(binaryPath+".tmp", binaryPath); err != nil {
		t.Fatal(err)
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
	t.Cleanup(func() {
		// A worker that the supervisor did not kill must not outlive the test.
		if raw, err := os.ReadFile(pidPath); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		// Lets the reader go if the worker never started.
		if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})
	return started, gone
}

func waitForSignalForTest(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal(what)
	}
}

// The workers of a master that was killed keep the listening socket, and the
// runtime cannot be started again until they are gone.
func TestPHPRuntimeSupervisorKillsWorkersOfKilledMaster(t *testing.T) {
	sup, mat := installSleepingPHPRuntimeForTest(t)

	for _, how := range []string{"the master is killed", "the runtime is stopped"} {
		workerStarted, workerGone := installPreforkingStandInForTest(t, mat.BinaryPath)
		if err := sup.startRuntime(mat.RuntimeID); err != nil {
			t.Fatalf("%s: start: %v", how, err)
		}
		waitForSignalForTest(t, workerStarted, how+": the worker did not start")
		sup.mu.Lock()
		master := sup.statuses[mat.RuntimeID].PID
		sup.mu.Unlock()
		if how == "the master is killed" {
			if master <= 1 { // kill(0, ...) would signal the test process group
				t.Fatalf("%s: no pid for the master: %d", how, master)
			}
			restarted, _ := installPreforkingStandInForTest(t, mat.BinaryPath)
			if err := syscall.Kill(master, syscall.SIGKILL); err != nil {
				t.Fatalf("kill master: %v", err)
			}
			waitForSignalForTest(t, restarted, how+": the runtime is not started again")
		} else if err := sup.stopRuntime(mat.RuntimeID); err != nil {
			t.Fatalf("%s: stop: %v", how, err)
		}
		waitForSignalForTest(t, workerGone, how+": the worker still runs")
		if err := sup.stopRuntime(mat.RuntimeID); err != nil {
			t.Fatalf("%s: stop: %v", how, err)
		}
	}
}

func TestPSGIRuntimeSupervisorKillsWorkersOfKilledMaster(t *testing.T) {
	sup, mat := installSleepingPSGIRuntimeForTest(t)

	for _, how := range []string{"the master is killed", "the process is stopped"} {
		workerStarted, workerGone := installPreforkingStandInForTest(t, mat.StarmanPath)
		if err := sup.startProcess(mat.ProcessID); err != nil {
			t.Fatalf("%s: start: %v", how, err)
		}
		waitForSignalForTest(t, workerStarted, how+": the worker did not start")
		sup.mu.Lock()
		master := sup.statuses[mat.ProcessID].PID
		sup.mu.Unlock()
		if how == "the master is killed" {
			if master <= 1 { // kill(0, ...) would signal the test process group
				t.Fatalf("%s: no pid for the master: %d", how, master)
			}
			restarted, _ := installPreforkingStandInForTest(t, mat.StarmanPath)
			if err := syscall.Kill(master, syscall.SIGKILL); err != nil {
				t.Fatalf("kill master: %v", err)
			}
			waitForSignalForTest(t, restarted, how+": the process is not started again")
		} else if err := sup.stopProcess(mat.ProcessID); err != nil {
			t.Fatalf("%s: stop: %v", how, err)
		}
		waitForSignalForTest(t, workerGone, how+": the worker still runs")
		if err := sup.stopProcess(mat.ProcessID); err != nil {
			t.Fatalf("%s: stop: %v", how, err)
		}
		// Starts again for the next round: an operator stop is cleared by Start.
	}
}

// A runtime whose stop fails keeps neither the other runtimes from being
// stopped nor the configured ones from being tried.
func TestRuntimeSupervisorsGoOnWhenOneStopFails(t *testing.T) {
	t.Chdir(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		// "a" and "c" never end, so stopping them times out. "b" has ended.
		newDone := func(id string) chan error {
			done := make(chan error, 1)
			if id == "b" {
				done <- nil
			}
			return done
		}
		check := func(what string, err error, left int, want ...string) {
			t.Helper()
			for _, part := range want {
				if err == nil || !strings.Contains(err.Error(), part) {
					t.Errorf("%s error=%v, want %q", what, err, part)
				}
			}
			if left != 0 {
				t.Errorf("%d processes left after %s", left, what)
			}
		}

		phpSup := &phpRuntimeSupervisor{
			processes:       map[string]*phpRuntimeManagedProcess{},
			statuses:        map[string]PHPRuntimeProcessStatus{},
			restarts:        map[string]phpRuntimeRestartState{},
			manuallyStopped: map[string]bool{},
		}
		addPHP := func() {
			for _, id := range []string{"a", "b", "c"} {
				phpSup.processes[id] = &phpRuntimeManagedProcess{cmd: &exec.Cmd{}, done: newDone(id), desired: true}
			}
		}
		addPHP()
		err := phpSup.reconcile([]PHPRuntimeMaterializedStatus{{RuntimeID: "kept"}})
		check("php reconcile", err, len(phpSup.processes), `php runtime "a": timeout`, `php runtime "c": timeout`, `php runtime "kept": `)
		addPHP()
		err = phpSup.shutdown()
		check("php shutdown", err, len(phpSup.processes), `php runtime "a": timeout`, `php runtime "c": timeout`)

		psgiSup := &psgiRuntimeSupervisor{
			processes:       map[string]*psgiRuntimeManagedProcess{},
			statuses:        map[string]PSGIRuntimeProcessStatus{},
			restarts:        map[string]phpRuntimeRestartState{},
			manuallyStopped: map[string]bool{},
		}
		addPSGI := func() {
			for _, id := range []string{"a", "b", "c"} {
				psgiSup.processes[id] = &psgiRuntimeManagedProcess{cmd: &exec.Cmd{}, done: newDone(id), desired: true}
			}
		}
		addPSGI()
		err = psgiSup.reconcile([]PSGIRuntimeMaterializedStatus{{ProcessID: "kept"}})
		check("psgi reconcile", err, len(psgiSup.processes), `psgi process "a": timeout`, `psgi process "c": timeout`, `psgi process "kept": `)
		addPSGI()
		err = psgiSup.shutdown()
		check("psgi shutdown", err, len(psgiSup.processes), `psgi process "a": timeout`, `psgi process "c": timeout`)
	})
}

// A runtime that was asked to stop counts as stopped whatever it ends with.
func TestRuntimeSupervisorsCountAnExitAfterStopAsStopped(t *testing.T) {
	ended := func() chan error {
		done := make(chan error, 1)
		done <- errors.New("exit status 1")
		return done
	}

	phpSup := &phpRuntimeSupervisor{
		processes: map[string]*phpRuntimeManagedProcess{"a": {cmd: &exec.Cmd{}, done: ended(), desired: true}},
		statuses:  map[string]PHPRuntimeProcessStatus{},
	}
	if err := phpSup.stop("a", false); err != nil {
		t.Errorf("php stop: %v", err)
	}
	if status := phpSup.statuses["a"]; status.Running || status.LastAction != "stopped" {
		t.Errorf("php status=%+v, want stopped", status)
	}

	psgiSup := &psgiRuntimeSupervisor{
		processes: map[string]*psgiRuntimeManagedProcess{"a": {cmd: &exec.Cmd{}, done: ended(), desired: true}},
		statuses:  map[string]PSGIRuntimeProcessStatus{},
	}
	if err := psgiSup.stop("a", false); err != nil {
		t.Errorf("psgi stop: %v", err)
	}
	if status := psgiSup.statuses["a"]; status.Running || status.LastAction != "stopped" {
		t.Errorf("psgi status=%+v, want stopped", status)
	}
}

func TestRuntimeSupervisorLogPermissions(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	identity := phpRuntimeResolvedIdentity{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	php := PHPRuntimeMaterializedStatus{RuntimeDir: dir, BinaryPath: missing, ConfigFile: filepath.Join(dir, "php-fpm.conf")}
	psgi := PSGIRuntimeMaterializedStatus{RuntimeDir: dir, StarmanPath: missing, AppRoot: dir}
	for name, start := range map[string]func() error{
		"php-fpm-supervisor.log": func() error { return new(phpRuntimeSupervisor).start(php, "sig", identity) },
		"starman-supervisor.log": func() error { return new(psgiRuntimeSupervisor).start(psgi, "sig", identity) },
	} {
		path := filepath.Join(dir, name)
		for i := range 2 {
			if i == 1 {
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := start(); err == nil {
				t.Fatal("started missing program")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got&^0o640 != 0 || i == 1 && got != 0o640 {
				t.Errorf("%s mode=%o", name, got)
			}
		}
	}
}

func TestRuntimeSupervisorsDoNotRestartDuringDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer resetPHPFoundationRuntimesForTest(t)()
		BeginRuntimeAppShutdown()
		php := &phpRuntimeSupervisor{processes: map[string]*phpRuntimeManagedProcess{}, statuses: map[string]PHPRuntimeProcessStatus{}, restarts: map[string]phpRuntimeRestartState{}}
		psgi := &psgiRuntimeSupervisor{processes: map[string]*psgiRuntimeManagedProcess{}, statuses: map[string]PSGIRuntimeProcessStatus{}, restarts: map[string]phpRuntimeRestartState{}}
		phpRuntimeSupervisorMu.Lock()
		phpRuntimeSupervisorRt = php
		phpRuntimeSupervisorMu.Unlock()
		psgiRuntimeSupervisorMu.Lock()
		psgiRuntimeSupervisorRt = psgi
		psgiRuntimeSupervisorMu.Unlock()
		BeginRuntimeAppShutdown()
		phpProc := &phpRuntimeManagedProcess{runtimeID: "php", desired: true}
		psgiProc := &psgiRuntimeManagedProcess{processID: "app", desired: true, ready: true}
		php.processes["php"] = phpProc
		psgi.processes["app"] = psgiProc
		php.handleExit(PHPRuntimeMaterializedStatus{RuntimeID: "php"}, phpProc, errors.New("signal: terminated"))
		psgi.handleExit(PSGIRuntimeMaterializedStatus{ProcessID: "app"}, psgiProc, errors.New("signal: terminated"))
		time.Sleep(phpRuntimeRestartDelay)
		synctest.Wait()
		if len(php.restarts) != 0 || len(psgi.restarts) != 0 {
			t.Fatal("scheduled a restart while draining")
		}
	})
}

func TestRuntimeRestartOnlyRetriesExitedApp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer resetPHPFoundationRuntimesForTest(t)()
		if err := InitPHPRuntimeSupervisor(); err != nil {
			t.Fatal(err)
		}
		if err := InitPSGIRuntimeSupervisor(); err != nil {
			t.Fatal(err)
		}
		php := phpRuntimeSupervisorInstance()
		psgi := psgiRuntimeSupervisorInstance()
		dir := t.TempDir()
		path := filepath.Join(dir, "config")
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		php.opMu.Lock()
		psgi.opMu.Lock()
		for _, id := range []string{"retry", "limited", "removed", "changed", "manual"} {
			pm := PHPRuntimeMaterializedStatus{RuntimeID: id, RuntimeDir: dir, ConfigFile: path}
			sm := PSGIRuntimeMaterializedStatus{ProcessID: id, VhostName: id, RuntimeDir: dir, ManifestFile: path}
			psig, err := phpRuntimeMaterializationSignature(pm)
			if err != nil {
				t.Fatal(err)
			}
			ssig, err := psgiRuntimeMaterializationSignature(sm)
			if err != nil {
				t.Fatal(err)
			}
			if id == "limited" {
				php.statuses[id] = PHPRuntimeProcessStatus{LastAction: "restart_limited"}
				psgi.statuses[id] = PSGIRuntimeProcessStatus{LastAction: "restart_limited"}
			} else {
				pp := &phpRuntimeManagedProcess{runtimeID: id, desired: true, signature: psig}
				sp := &psgiRuntimeManagedProcess{processID: id, desired: true, ready: true, signature: ssig}
				php.processes[id], psgi.processes[id] = pp, sp
				php.handleExit(pm, pp, errors.New("exit"))
				psgi.handleExit(sm, sp, errors.New("exit"))
			}
			switch id {
			case "removed":
				continue
			case "changed":
				pm.BinaryPath, sm.StarmanPath = "changed", "changed"
			case "manual":
				php.manuallyStopped[id], psgi.manuallyStopped[id] = true, true
			}
			phpRuntimeMaterializationMu.Lock()
			if phpRuntimeMaterialized == nil {
				phpRuntimeMaterialized = map[string]PHPRuntimeMaterializedStatus{}
			}
			phpRuntimeMaterialized[id] = pm
			phpRuntimeMaterializationMu.Unlock()
			psgiRuntimeMaterializationMu.Lock()
			if psgiRuntimeMaterialized == nil {
				psgiRuntimeMaterialized = map[string]PSGIRuntimeMaterializedStatus{}
			}
			psgiRuntimeMaterialized[id] = sm
			psgiRuntimeMaterializationMu.Unlock()
		}
		psgi.opMu.Unlock()
		php.opMu.Unlock()
		time.Sleep(phpRuntimeRestartDelay)
		synctest.Wait()
		for id, want := range map[string]string{"retry": "preflight_failed", "limited": "restart_limited", "removed": "exited", "changed": "exited", "manual": "exited"} {
			if p, s := php.statuses[id].LastAction, psgi.statuses[id].LastAction; p != want || s != want {
				t.Errorf("%s: php=%q psgi=%q want %q", id, p, s, want)
			}
		}
	})
}

func TestRuntimeStatusErrorReplacesOnlyPathPrefixes(t *testing.T) {
	for _, sep := range []string{"", " ", "\t", "\n", "'", `"`, "(", "=", ":"} {
		input := sep + "/app/data/runtime/app/main.psgi: /srv/sites/app/boomapp.psgi"
		want := sep + "data/runtime/app/main.psgi: /srv/sites/app/boomapp.psgi"
		if got := sanitizeRuntimeStatusError(input); got != want {
			t.Errorf("%q got %q want %q", input, got, want)
		}
	}
	for _, input := range []string{"/srv/sites/app/boomapp.psgi", "/srv/app/conf/x", "https://example.test/app/data/file", "/application/main.psgi"} {
		if got := sanitizeRuntimeStatusError(input); got != input {
			t.Errorf("%q changed to %q", input, got)
		}
	}
}
