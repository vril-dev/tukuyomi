package handler

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tukuyomi/internal/config"
)

func TestValidateScheduledTaskConfigFileRequiresCommand(t *testing.T) {
	_, err := prepareScheduledTaskConfigRaw(`{
  "tasks": [
    {
      "name": "app-cron",
      "enabled": true,
      "schedule": "* * * * *"
    }
  ]
}`, PHPRuntimeInventoryFile{})
	if err == nil {
		t.Fatal("expected command validation error")
	}
	if !strings.Contains(err.Error(), "tasks[0].command is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateScheduledTaskConfigFileAllowsIanaTimezone(t *testing.T) {
	_, err := prepareScheduledTaskConfigRaw(`{
  "tasks": [
    {
      "name": "app-cron",
      "enabled": true,
      "schedule": "*/5 * * * *",
      "timezone": "Asia/Tokyo",
      "command": "/usr/bin/env true"
    }
  ]
}`, PHPRuntimeInventoryFile{})
	if err != nil {
		t.Fatalf("prepareScheduledTaskConfigRaw: %v", err)
	}
}

func TestScheduledTaskRuntimeDirUsesDataSiblingForConfPath(t *testing.T) {
	testCases := []struct {
		name     string
		config   string
		wantPath string
	}{
		{name: "default relative", config: "conf/scheduled-tasks.json", wantPath: filepath.Join("data", "scheduled-tasks")},
		{name: "repo relative", config: filepath.Join("data", "conf", "scheduled-tasks.json"), wantPath: filepath.Join("data", "scheduled-tasks")},
		{name: "absolute deploy", config: "/opt/tukuyomi/conf/scheduled-tasks.json", wantPath: "/opt/tukuyomi/data/scheduled-tasks"},
		{name: "custom path keeps sibling runtime", config: "/tmp/custom/tasks.json", wantPath: "/tmp/custom/scheduled-task-runtime"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scheduledTaskRuntimeDir(tc.config); got != tc.wantPath {
				t.Fatalf("scheduledTaskRuntimeDir(%q)=%q want=%q", tc.config, got, tc.wantPath)
			}
		})
	}
}

func TestPrepareScheduledTaskConfigRawMigratesLegacyExecutorFields(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "data", "php-fpm", "inventory.json")
	if err := os.MkdirAll(filepath.Dir(inventoryPath), 0o755); err != nil {
		t.Fatalf("mkdir inventory dir: %v", err)
	}
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php85", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.5",
		Version:     "PHP 8.5.0 (fpm-fcgi)",
	})
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}

	raw := `{
  "tasks": [
    {
      "name": "legacy-cron",
      "enabled": true,
      "schedule": "* * * * *",
      "runtime_id": "php85",
      "working_dir": "apps/app",
      "command": "artisan",
      "args": ["schedule:run"]
    }
  ]
}`
	prepared, err := prepareScheduledTaskConfigRaw(raw, currentPHPRuntimeInventoryConfig())
	if err != nil {
		t.Fatalf("prepareScheduledTaskConfigRaw: %v", err)
	}
	if len(prepared.cfg.Tasks) != 1 {
		t.Fatalf("task count=%d want=1", len(prepared.cfg.Tasks))
	}
	task := prepared.cfg.Tasks[0]
	if task.RuntimeID != "" || task.PHPBinaryPath != "" || task.WorkingDir != "" || len(task.Args) != 0 {
		t.Fatalf("legacy fields should be cleared after normalization: %+v", task)
	}
	if !strings.Contains(task.Command, "apps/app/artisan") {
		t.Fatalf("normalized command missing script path: %q", task.Command)
	}
	if !strings.Contains(task.Command, "schedule:run") {
		t.Fatalf("normalized command missing args: %q", task.Command)
	}
}

func TestInitScheduledTaskRuntimeLoadsDBBlobWithoutRestoringFile(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	raw := `{
  "tasks": [
    {
      "name": "db-task",
      "enabled": true,
      "schedule": "*/5 * * * *",
      "timezone": "UTC",
      "command": "/usr/bin/env true"
    }
  ]
}`
	store := getLogsStatsStore()
	if err := store.UpsertConfigBlob(scheduledTaskConfigBlobKey, []byte(raw), "", time.Now().UTC()); err != nil {
		t.Fatalf("UpsertConfigBlob: %v", err)
	}

	configPath := filepath.Join(tmp, "conf", "scheduled-tasks.json")
	if err := InitScheduledTaskRuntime(configPath, 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}
	_, _, cfg, _, _ := ScheduledTaskConfigSnapshot()
	if len(cfg.Tasks) != 1 || cfg.Tasks[0].Name != "db-task" {
		t.Fatalf("tasks=%+v", cfg.Tasks)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("scheduled task file should not be restored, stat err=%v", err)
	}
	paths := CurrentScheduledTaskRuntimePaths()
	if got, want := paths.ConfigStorage, "db:scheduled_tasks"; got != want {
		t.Fatalf("config_storage=%q want=%q", got, want)
	}
	if paths.StateFile != "" {
		t.Fatalf("state_file=%q want empty in db mode", paths.StateFile)
	}
	if got, want := paths.StateStorage, scheduledTaskStateStorageLabel; got != want {
		t.Fatalf("state_storage=%q want=%q", got, want)
	}
}

func TestRunDueScheduledTasksExecutesCommandOncePerMinute(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	configPath := filepath.Join(tmp, "data", "php", "scheduled-tasks.json")
	outputPath := filepath.Join(tmp, "scheduled-task-output.log")
	phpBinaryPath := filepath.Join(tmp, "bin", "php")
	artisanPath := filepath.Join(tmp, "app", "artisan")

	if err := os.MkdirAll(filepath.Dir(phpBinaryPath), 0o755); err != nil {
		t.Fatalf("mkdir php dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(artisanPath), 0o755); err != nil {
		t.Fatalf("mkdir app dir: %v", err)
	}
	if err := os.WriteFile(artisanPath, []byte("<?php echo \"ok\";\n"), 0o644); err != nil {
		t.Fatalf("write artisan stub: %v", err)
	}
	if err := os.WriteFile(phpBinaryPath, []byte("#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> \"$TASK_OUTPUT\"\n"), 0o755); err != nil {
		t.Fatalf("write php stub: %v", err)
	}

	command := strings.Join([]string{
		shellQuoteCommandPart(phpBinaryPath),
		shellQuoteCommandPart(artisanPath),
		shellQuoteCommandPart("schedule:run"),
	}, " ")
	raw := mustJSON(ScheduledTaskConfigFile{
		Tasks: []ScheduledTaskRecord{
			{
				Name:       "app-cron",
				Enabled:    true,
				Schedule:   "* * * * *",
				Command:    command,
				Env:        map[string]string{"TASK_OUTPUT": outputPath},
				TimeoutSec: 30,
			},
		},
	})
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write scheduled task config: %v", err)
	}
	if err := InitScheduledTaskRuntime(configPath, 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}

	now := time.Date(2026, 4, 15, 9, 30, 0, 0, time.UTC)
	if err := RunDueScheduledTasks(context.Background(), now); err != nil {
		t.Fatalf("RunDueScheduledTasks(first): %v", err)
	}
	if err := RunDueScheduledTasks(context.Background(), now.Add(30*time.Second)); err != nil {
		t.Fatalf("RunDueScheduledTasks(same minute): %v", err)
	}
	if err := RunDueScheduledTasks(context.Background(), now.Add(1*time.Minute)); err != nil {
		t.Fatalf("RunDueScheduledTasks(next minute): %v", err)
	}

	outputRaw, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(outputRaw)), "\n")
	if got, want := len(lines), 2; got != want {
		t.Fatalf("output line count=%d want=%d raw=%q", got, want, string(outputRaw))
	}
	if !strings.Contains(string(outputRaw), artisanPath+" schedule:run") {
		t.Fatalf("unexpected task output: %q", string(outputRaw))
	}

	statuses, err := ScheduledTaskStatusSnapshot(configPath, currentScheduledTaskConfig())
	if err != nil {
		t.Fatalf("ScheduledTaskStatusSnapshot: %v", err)
	}
	if len(statuses) != 1 {
		t.Fatalf("status count=%d want=1", len(statuses))
	}
	if statuses[0].LastResult != "success" {
		t.Fatalf("last_result=%q want=success", statuses[0].LastResult)
	}
	if statuses[0].ResolvedCommand != command {
		t.Fatalf("resolved_command=%q want=%q", statuses[0].ResolvedCommand, command)
	}
}

func TestRunDueScheduledTasksTimeoutStopsChildrenOfShell(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	configPath := filepath.Join(tmp, "data", "php", "scheduled-tasks.json")
	fifoPath := filepath.Join(tmp, "child-holds-this.fifo")
	pidPath := filepath.Join(tmp, "child.pid")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	// The sleep keeps the write end of the FIFO open for as long as it lives,
	// so reading the FIFO to the end returns only after the child is gone.
	command := "sleep 60 > " + shellQuoteCommandPart(fifoPath) + " & echo $! > " + shellQuoteCommandPart(pidPath) + "; wait"
	raw := mustJSON(ScheduledTaskConfigFile{
		Tasks: []ScheduledTaskRecord{
			{Name: "app-cron", Enabled: true, Schedule: "* * * * *", Command: command, TimeoutSec: 1},
		},
	})
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write scheduled task config: %v", err)
	}
	if err := InitScheduledTaskRuntime(configPath, 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidPath); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	runDone := make(chan error, 1)
	go func() {
		runDone <- RunDueScheduledTasks(context.Background(), time.Date(2026, 4, 15, 9, 30, 0, 0, time.UTC))
	}()
	childGone := make(chan struct{})
	go func() {
		defer close(childGone)
		fifo, err := os.Open(fifoPath)
		if err != nil {
			return
		}
		defer fifo.Close()
		_, _ = io.Copy(io.Discard, fifo)
	}()

	select {
	case err := <-runDone:
		if err == nil {
			t.Fatal("RunDueScheduledTasks should report the timed out task")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the task did not finish after its timeout")
	}
	select {
	case <-childGone:
	case <-time.After(10 * time.Second):
		t.Fatal("the child of the task shell is still running after the task timed out")
	}
	statuses, err := ScheduledTaskStatusSnapshot(configPath, currentScheduledTaskConfig())
	if err != nil {
		t.Fatalf("ScheduledTaskStatusSnapshot: %v", err)
	}
	if len(statuses) != 1 || statuses[0].LastResult != "timeout" || statuses[0].Running {
		t.Fatalf("statuses=%+v want one finished task with last_result=timeout", statuses)
	}
}

// run-scheduled-tasks gets SIGINT or SIGTERM: the running task (its own process
// group) must end with it, its result must be recorded, and nothing else starts.
func TestRunDueScheduledTasksInterruptStopsRunningTaskAndStartsNoOther(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	configPath := filepath.Join(tmp, "data", "php", "scheduled-tasks.json")
	fifoPath := filepath.Join(tmp, "child-holds-this.fifo")
	pidPath := filepath.Join(tmp, "child.pid")
	secondMarker := filepath.Join(tmp, "second-ran")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	raw := mustJSON(ScheduledTaskConfigFile{
		Tasks: []ScheduledTaskRecord{
			{
				Name: "a-first", Enabled: true, Schedule: "* * * * *", TimeoutSec: 600,
				Command: "sleep 60 > " + shellQuoteCommandPart(fifoPath) + " & echo $! > " + shellQuoteCommandPart(pidPath) + "; wait",
			},
			{Name: "b-second", Enabled: true, Schedule: "* * * * *", TimeoutSec: 600, Command: "touch " + shellQuoteCommandPart(secondMarker)},
		},
	})
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write scheduled task config: %v", err)
	}
	if err := InitScheduledTaskRuntime(configPath, 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidPath); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	ctx, interrupt := context.WithCancel(context.Background())
	defer interrupt()
	runDone := make(chan error, 1)
	go func() {
		runDone <- RunDueScheduledTasks(ctx, time.Date(2026, 4, 15, 9, 30, 0, 0, time.UTC))
	}()
	childRunning, childGone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(childGone)
		fifo, err := os.Open(fifoPath) // opens once the child holds the other end
		if err != nil {
			return
		}
		defer fifo.Close()
		close(childRunning)
		_, _ = io.Copy(io.Discard, fifo)
	}()

	select {
	case <-childRunning:
	case <-time.After(10 * time.Second):
		t.Fatal("the task did not start")
	}
	interrupt()
	select {
	case err := <-runDone:
		if err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("RunDueScheduledTasks error=%v, want it to report the interruption", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunDueScheduledTasks did not return after the interrupt")
	}
	select {
	case <-childGone:
	case <-time.After(10 * time.Second):
		t.Fatal("the child of the task shell is still running after the interrupt")
	}
	if _, err := os.Stat(secondMarker); !os.IsNotExist(err) {
		t.Fatalf("a second task was started after the interrupt: %v", err)
	}
	statuses, err := ScheduledTaskStatusSnapshot(configPath, currentScheduledTaskConfig())
	if err != nil {
		t.Fatalf("ScheduledTaskStatusSnapshot: %v", err)
	}
	byName := map[string]ScheduledTaskStatus{}
	for _, status := range statuses {
		byName[status.Name] = status
	}
	if first := byName["a-first"]; first.Running || first.LastResult != "failed" || first.LastError != "execution interrupted" || first.LastFinishedAt == "" {
		t.Fatalf("status of the interrupted task=%+v, want it finished as failed: execution interrupted", first)
	}
	if second := byName["b-second"]; second.LastResult != "" || second.Running {
		t.Fatalf("status of the task that never started=%+v", second)
	}
}

func TestRunDueScheduledTasksPersistsStatusInDBWhenStoreEnabled(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	outputPath := filepath.Join(tmp, "scheduled-task-output.log")
	command := "printf success >> " + shellQuoteCommandPart(outputPath)
	cfg := ScheduledTaskConfigFile{
		Tasks: []ScheduledTaskRecord{
			{
				Name:       "db-task",
				Enabled:    true,
				Schedule:   "* * * * *",
				Timezone:   "UTC",
				Command:    command,
				TimeoutSec: 30,
			},
		},
	}
	store := getLogsStatsStore()
	if _, err := store.writeScheduledTaskConfigVersion("", cfg, configVersionSourceImport, "", "scheduled task db test", 0); err != nil {
		t.Fatalf("writeScheduledTaskConfigVersion: %v", err)
	}

	configPath := filepath.Join(tmp, "conf", "scheduled-tasks.json")
	if err := InitScheduledTaskRuntime(configPath, 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}

	now := time.Date(2026, 4, 23, 11, 0, 0, 0, time.UTC)
	if err := RunDueScheduledTasks(context.Background(), now); err != nil {
		t.Fatalf("RunDueScheduledTasks: %v", err)
	}

	statuses, err := ScheduledTaskStatusSnapshot(configPath, currentScheduledTaskConfig())
	if err != nil {
		t.Fatalf("ScheduledTaskStatusSnapshot: %v", err)
	}
	if len(statuses) != 1 {
		t.Fatalf("status count=%d want=1", len(statuses))
	}
	if got, want := statuses[0].LastResult, "success"; got != want {
		t.Fatalf("last_result=%q want=%q", got, want)
	}

	state, err := store.loadScheduledTaskRuntimeStatuses()
	if err != nil {
		t.Fatalf("loadScheduledTaskRuntimeStatuses: %v", err)
	}
	if got, want := state["db-task"].LastResult, "success"; got != want {
		t.Fatalf("db last_result=%q want=%q", got, want)
	}
	if _, err := os.Stat(scheduledTaskStatePath(configPath)); !os.IsNotExist(err) {
		t.Fatalf("state file should not exist in db mode, stat err=%v", err)
	}
}

func TestBootstrapDefaultScheduledTasksAddsArchiveTaskOnce(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	result, err := BootstrapDefaultScheduledTasks(filepath.Join(tmp, "conf", "scheduled-tasks.json"))
	if err != nil {
		t.Fatalf("BootstrapDefaultScheduledTasks first: %v", err)
	}
	if !result.Added {
		t.Fatalf("first bootstrap result=%+v want Added", result)
	}
	store := getLogsStatsStore()
	cfg, _, found, err := store.loadActiveScheduledTaskConfig()
	if err != nil || !found {
		t.Fatalf("load scheduled tasks found=%v err=%v", found, err)
	}
	if len(cfg.Tasks) != 1 {
		t.Fatalf("task count=%d want 1", len(cfg.Tasks))
	}
	task := cfg.Tasks[0]
	if task.Name != defaultWAFLogArchiveTaskName || task.Schedule != "17 3 * * *" || task.Timezone != "UTC" || !task.Enabled {
		t.Fatalf("default archive task=%+v", task)
	}

	cfg.Tasks = nil
	if _, err := store.writeScheduledTaskConfigVersion("", cfg, configVersionSourceApply, "", "simulate operator delete", 0); err != nil {
		t.Fatalf("simulate operator delete: %v", err)
	}
	result, err = BootstrapDefaultScheduledTasks(filepath.Join(tmp, "conf", "scheduled-tasks.json"))
	if err != nil {
		t.Fatalf("BootstrapDefaultScheduledTasks second: %v", err)
	}
	if !result.MarkerFound || result.Added {
		t.Fatalf("second bootstrap result=%+v want marker skip", result)
	}
	cfg, _, found, err = store.loadActiveScheduledTaskConfig()
	if err != nil || !found {
		t.Fatalf("reload scheduled tasks found=%v err=%v", found, err)
	}
	if len(cfg.Tasks) != 0 {
		t.Fatalf("operator-deleted task should not be recreated: %+v", cfg.Tasks)
	}
}

func TestPruneScheduledTaskStateRemovesDBRowsWhenDBBacked(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	store := getLogsStatsStore()
	for _, name := range []string{"task-a", "task-b"} {
		taskName := name
		if err := store.updateScheduledTaskRuntimeStatus(taskName, func(status *ScheduledTaskStatus) {
			status.Name = taskName
			status.LastResult = "success"
		}); err != nil {
			t.Fatalf("updateScheduledTaskRuntimeStatus(%s): %v", taskName, err)
		}
	}

	configPath := filepath.Join(tmp, "conf", "scheduled-tasks.json")
	if err := pruneScheduledTaskState(configPath, ScheduledTaskConfigFile{
		Tasks: []ScheduledTaskRecord{{Name: "task-a"}},
	}); err != nil {
		t.Fatalf("pruneScheduledTaskState: %v", err)
	}

	state, err := store.loadScheduledTaskRuntimeStatuses()
	if err != nil {
		t.Fatalf("loadScheduledTaskRuntimeStatuses: %v", err)
	}
	if _, ok := state["task-a"]; !ok {
		t.Fatalf("task-a state missing after prune")
	}
	if _, ok := state["task-b"]; ok {
		t.Fatalf("task-b state should be pruned")
	}
}

func TestDefaultWAFLogArchiveTaskRunsTheBinaryNamedByPROXYBIN(t *testing.T) {
	restore := resetPHPFoundationRuntimesForTest(t)
	defer restore()

	tmp := t.TempDir()
	outputPath := filepath.Join(tmp, "output.log")
	stub := filepath.Join(tmp, "image-binary")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> \"$TASK_OUTPUT\"\n"), 0o755); err != nil {
		t.Fatalf("write binary stub: %v", err)
	}
	t.Setenv("PROXY_BIN", stub)

	task := defaultWAFLogArchiveScheduledTask()
	task.Schedule = "* * * * *"
	task.Env = map[string]string{"TASK_OUTPUT": outputPath}
	configPath := filepath.Join(tmp, "data", "php", "scheduled-tasks.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(configPath, []byte(mustJSON(ScheduledTaskConfigFile{Tasks: []ScheduledTaskRecord{task}})), 0o600); err != nil {
		t.Fatalf("write scheduled task config: %v", err)
	}
	if err := InitScheduledTaskRuntime(configPath, 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}
	if err := RunDueScheduledTasks(context.Background(), time.Date(2026, 4, 15, 3, 17, 0, 0, time.UTC)); err != nil {
		t.Fatalf("RunDueScheduledTasks: %v", err)
	}
	out, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "archive-waf-logs" {
		t.Fatalf("binary called with %q want archive-waf-logs", got)
	}
}

func TestImportScheduledTaskConfigStorageResetsDefaultTaskMarker(t *testing.T) {
	tmp := t.TempDir()
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", filepath.Join(tmp, "store.db"), "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() { _ = InitLogsStatsStore(false, "", 0) }()
	seedPath := filepath.Join(tmp, "scheduled-tasks.json")
	if err := os.WriteFile(seedPath, []byte(`{"tasks":[]}`), 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	prev := config.ScheduledTaskConfigFile
	config.ScheduledTaskConfigFile = seedPath
	defer func() { config.ScheduledTaskConfigFile = prev }()

	if err := importScheduledTaskConfigStorage(); err != nil {
		t.Fatalf("first import: %v", err)
	}
	if result, err := BootstrapDefaultScheduledTasks(seedPath); err != nil || !result.Added {
		t.Fatalf("first bootstrap result=%+v err=%v", result, err)
	}
	// db-import run again on the same DB replaces the tasks with the seed.
	if err := importScheduledTaskConfigStorage(); err != nil {
		t.Fatalf("second import: %v", err)
	}
	result, err := BootstrapDefaultScheduledTasks(seedPath)
	if err != nil || !result.Added {
		t.Fatalf("bootstrap after the second import result=%+v err=%v, want the default task added again", result, err)
	}
}

func TestScheduledTaskLogPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.json")
	task := ScheduledTaskRecord{Name: "check", Command: "echo done", TimeoutSec: 10}
	logPath := scheduledTaskLogPath(path, task.Name)
	for i := range 2 {
		if i == 1 {
			if err := os.Chmod(logPath, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := executeScheduledTask(t.Context(), task, path, time.Now(), ""); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got&^0o640 != 0 || i == 1 && got != 0o640 {
			t.Errorf("mode=%o", got)
		}
	}
}
