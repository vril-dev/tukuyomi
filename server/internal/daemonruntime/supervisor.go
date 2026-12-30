package daemonruntime

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tukuyomi/internal/childenv"
	"tukuyomi/internal/procgroup"
	"tukuyomi/internal/runtimefiles"
)

const (
	daemonRuntimeDefaultStopSec = 5
	// daemonRuntimeOutputWaitDelay is how long the output of a daemon that has
	// exited is read, when a child that left its process group keeps it open. It
	// is shorter than the wait after the kill in stop.
	daemonRuntimeOutputWaitDelay = 2 * time.Second
	daemonRuntimeMaxRestart      = 5
	daemonRuntimeRestartWindow   = time.Minute
	daemonRuntimeRestartDelay    = 2 * time.Second
	daemonRuntimeDefaultLogTail  = 16 * 1024
	daemonRuntimeMaxLogTail      = 64 * 1024
	daemonRuntimeMaxLogBytes     = 10 * 1024 * 1024
	daemonRuntimeLocalArchives   = 3
	daemonRuntimeArchiveSuffix   = ".log.gz"
)

type ProcessStatus struct {
	AppID           string   `json:"app_id"`
	ProcessID       string   `json:"process_id"`
	Enabled         bool     `json:"enabled"`
	Running         bool     `json:"running"`
	PID             int      `json:"pid,omitempty"`
	Command         string   `json:"command,omitempty"`
	Args            []string `json:"args,omitempty"`
	AppRoot         string   `json:"app_root,omitempty"`
	WorkingDir      string   `json:"working_dir,omitempty"`
	ConfiguredUser  string   `json:"configured_user,omitempty"`
	ConfiguredGroup string   `json:"configured_group,omitempty"`
	EffectiveUser   string   `json:"effective_user,omitempty"`
	EffectiveGroup  string   `json:"effective_group,omitempty"`
	EffectiveUID    int      `json:"effective_uid,omitempty"`
	EffectiveGID    int      `json:"effective_gid,omitempty"`
	RestartPolicy   string   `json:"restart_policy,omitempty"`
	StartedAt       string   `json:"started_at,omitempty"`
	StoppedAt       string   `json:"stopped_at,omitempty"`
	LastAction      string   `json:"last_action,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	LogFile         string   `json:"log_file,omitempty"`
}

type ProcessLog struct {
	AppID     string `json:"app_id"`
	ProcessID string `json:"process_id"`
	LogFile   string `json:"log_file"`
	Tail      string `json:"tail"`
	Truncated bool   `json:"truncated"`
	MaxBytes  int64  `json:"max_bytes"`
}

type LogArchive struct {
	AppID            string
	ProcessID        string
	LogFile          string
	ArchiveName      string
	Path             string
	SHA256           string
	CompressedSize   int64
	UncompressedSize int64
	RotatedAtUnix    int64
}

type Spec struct {
	AppID           string
	ProcessID       string
	Enabled         bool
	Command         string
	Args            []string
	AppRoot         string
	WorkingDir      string
	Env             map[string]string
	RunUser         string
	RunGroup        string
	RestartPolicy   string
	GracefulStopSec int
}

type managedProcess struct {
	spec      Spec
	signature string
	cmd       *exec.Cmd
	logFile   io.Closer
	done      chan error
	desired   bool
	stopping  bool
	startedAt time.Time
}

type restartState struct {
	windowStart time.Time
	count       int
}

type Identity struct {
	ConfiguredUser  string
	ConfiguredGroup string
	EffectiveUser   string
	EffectiveGroup  string
	UID             uint32
	GID             uint32
}

type Options struct {
	ResolvePath      func(string) string
	ResolveIdentity  func(Spec) (Identity, error)
	ValidateIdentity func(Identity) error
	TrimError        func(string) string
	CurrentSpecs     func() []Spec
}

type Supervisor struct {
	// opMu lets one start, stop or reconcile run at a time; mu guards the maps
	// and is never held while waiting for a process.
	opMu      sync.Mutex
	mu        sync.Mutex
	options   Options
	processes map[string]*managedProcess
	statuses  map[string]ProcessStatus
	restarts  map[string]restartState
	manual    map[string]bool
	// Stop starting children while existing requests drain.
	closed atomic.Bool
}

func New(options Options) *Supervisor {
	return &Supervisor{
		options:   options,
		processes: map[string]*managedProcess{},
		statuses:  map[string]ProcessStatus{},
		restarts:  map[string]restartState{},
		manual:    map[string]bool{},
	}
}

func ValidateLaunch(spec Spec, identity Identity, options Options) error {
	return New(options).validateLaunch(spec, identity)
}

func (s *Supervisor) Snapshot() []ProcessStatus {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ProcessStatus, 0, len(s.statuses))
	for _, status := range s.statuses {
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AppID < out[j].AppID
	})
	return out
}

func (s *Supervisor) Reconcile(desired []Spec) error {
	if s == nil {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	desiredMap := make(map[string]Spec, len(desired))
	for _, spec := range desired {
		desiredMap[spec.AppID] = spec
	}

	// An app that exited has a status but no process until it is started again.
	s.mu.Lock()
	known := make(map[string]struct{}, len(s.processes)+len(s.statuses))
	for appID := range s.processes {
		known[appID] = struct{}{}
	}
	for appID := range s.statuses {
		known[appID] = struct{}{}
	}
	existingIDs := make([]string, 0, len(known))
	for appID := range known {
		existingIDs = append(existingIDs, appID)
	}
	s.mu.Unlock()
	sort.Strings(existingIDs)
	// One that fails to stop does not keep the others from being stopped.
	var failed []error
	for _, appID := range existingIDs {
		if _, ok := desiredMap[appID]; ok {
			continue
		}
		if err := s.stop(appID, true); err != nil {
			failed = append(failed, fmt.Errorf("daemon app %q: %w", appID, err))
		}
	}

	// An app that cannot be started does not keep the apps after it from being
	// tried. ensureProcess has recorded in the status why it is down.
	for _, spec := range desired {
		if err := s.ensureProcess(spec, false); err != nil {
			failed = append(failed, fmt.Errorf("daemon app %q: %w", spec.AppID, err))
		}
	}
	return errors.Join(failed...)
}

func (s *Supervisor) BeginShutdown() {
	if s != nil {
		s.closed.Store(true)
	}
}

func (s *Supervisor) Shutdown() error {
	if s == nil {
		return nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.closed.Store(true)
	s.mu.Lock()
	appIDs := make([]string, 0, len(s.processes))
	for appID := range s.processes {
		appIDs = append(appIDs, appID)
	}
	s.mu.Unlock()
	sort.Strings(appIDs)
	var failed []error
	for _, appID := range appIDs {
		if err := s.stop(appID, true); err != nil {
			failed = append(failed, fmt.Errorf("daemon app %q: %w", appID, err))
		}
	}
	return errors.Join(failed...)
}

func (s *Supervisor) ensureProcess(spec Spec, explicit bool) error {
	signature := daemonRuntimeSpecSignature(spec)
	identity, err := s.resolveIdentity(spec)
	if err != nil {
		s.updateStatus(spec, nil, false, 0, "identity_error", err.Error())
		return err
	}
	if !spec.Enabled && !explicit {
		if err := s.stop(spec.AppID, false); err != nil {
			return err
		}
		s.clearManualStop(spec.AppID)
		s.updateStatus(spec, &identity, false, 0, "disabled", "")
		return nil
	}
	if err := s.validateLaunch(spec, identity); err != nil {
		s.updateStatus(spec, &identity, false, 0, "preflight_failed", err.Error())
		return err
	}

	s.mu.Lock()
	if explicit {
		delete(s.manual, spec.AppID)
	} else if spec.Enabled && s.manual[spec.AppID] {
		s.mu.Unlock()
		s.updateStatus(spec, &identity, false, 0, "manual_stopped", "")
		return nil
	}
	current := s.processes[spec.AppID]
	if current != nil {
		current.desired = true
		if current.signature == signature {
			// Under the same lock, so that an exit is not reported as running.
			s.updateStatusLocked(spec, &identity, true, current.cmd.Process.Pid, "running", "")
			s.mu.Unlock()
			return nil
		}
	}
	s.mu.Unlock()

	if current != nil {
		if err := s.stop(spec.AppID, false); err != nil {
			s.updateStatus(spec, &identity, false, 0, "restart_failed", err.Error())
			return err
		}
	}
	if err := s.start(spec, signature, identity); err != nil {
		s.updateStatus(spec, &identity, false, 0, "start_failed", err.Error())
		return err
	}
	return nil
}

func (s *Supervisor) StartProcess(appID string, desired []Spec) error {
	spec, ok := daemonRuntimeSpecByAppID(appID, desired)
	if !ok {
		return fmt.Errorf("daemon app %q is not configured", appID)
	}
	spec.Enabled = true
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.clearManualStop(spec.AppID)
	return s.ensureProcess(spec, true)
}

func (s *Supervisor) StopProcess(appID string, desired []Spec) error {
	spec, ok := daemonRuntimeSpecByAppID(appID, desired)
	if !ok {
		return fmt.Errorf("daemon app %q is not configured", appID)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.stop(spec.AppID, false); err != nil {
		return err
	}
	s.setManualStop(spec.AppID)
	identity, _ := s.resolveIdentity(spec)
	s.updateStatus(spec, &identity, false, 0, "manual_stopped", "")
	return nil
}

func (s *Supervisor) ReloadProcess(appID string, desired []Spec) error {
	spec, ok := daemonRuntimeSpecByAppID(appID, desired)
	if !ok {
		return fmt.Errorf("daemon app %q is not configured", appID)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.clearManualStop(spec.AppID)
	if err := s.stop(spec.AppID, false); err != nil {
		return err
	}
	spec.Enabled = true
	return s.ensureProcess(spec, true)
}

func daemonRuntimeSpecByAppID(appID string, desired []Spec) (Spec, bool) {
	for _, spec := range desired {
		if spec.AppID == appID || spec.ProcessID == appID {
			return spec, true
		}
	}
	return Spec{}, false
}

func (s *Supervisor) start(spec Spec, signature string, identity Identity) error {
	if s.closed.Load() {
		return fmt.Errorf("daemon runtime supervisor is closed")
	}
	cmdPath, workingDir, err := s.launchPaths(spec)
	if err != nil {
		return err
	}
	logPath := s.logPath(spec.AppID)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return err
	}
	logFile, err := newRotatingDaemonLogWriter(logPath, daemonRuntimeMaxLogBytes, daemonRuntimeLocalArchives)
	if err != nil {
		return err
	}
	cmd := exec.Command(cmdPath, spec.Args...)
	cmd.Dir = workingDir
	cmd.Env = s.launchEnv(spec)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.WaitDelay = daemonRuntimeOutputWaitDelay
	if uint32(os.Geteuid()) != identity.UID || uint32(os.Getegid()) != identity.GID {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: identity.UID,
				Gid: identity.GID,
			},
		}
	}
	// Its own process group, so that children cannot outlive a daemon that was
	// killed. They hold its output open, and the exit would never be noticed.
	if err := procgroup.Start(cmd); err != nil {
		_ = logFile.Close()
		return err
	}
	proc := &managedProcess{
		spec:      spec,
		signature: signature,
		cmd:       cmd,
		logFile:   logFile,
		done:      make(chan error, 1),
		desired:   true,
		startedAt: time.Now(),
	}
	s.mu.Lock()
	s.processes[spec.AppID] = proc
	s.updateStatusLocked(spec, &identity, true, cmd.Process.Pid, "running", "")
	s.mu.Unlock()

	go func() {
		err := procgroup.Wait(cmd)
		if errors.Is(err, exec.ErrWaitDelay) {
			err = nil // it exited successfully; only its output was still open
		}
		proc.done <- err
		close(proc.done)
		s.handleExit(proc, err)
	}()
	return nil
}

func (s *Supervisor) stop(appID string, deleteStatus bool) error {
	s.mu.Lock()
	proc := s.processes[appID]
	if proc == nil {
		if deleteStatus {
			delete(s.statuses, appID)
			delete(s.restarts, appID)
			delete(s.manual, appID)
		}
		s.mu.Unlock()
		return nil
	}
	proc.desired = false
	proc.stopping = true
	delete(s.processes, appID)
	status := s.statuses[appID]
	status.LastAction = "stopping"
	s.statuses[appID] = status
	cmd := proc.cmd
	done := proc.done
	timeout := time.Duration(proc.spec.GracefulStopSec) * time.Second
	if timeout <= 0 {
		timeout = daemonRuntimeDefaultStopSec * time.Second
	}
	s.mu.Unlock()

	if cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !strings.Contains(strings.ToLower(err.Error()), "finished") {
			return err
		}
	}
	// The process was asked to end, so it counts as stopped whatever it ends
	// with. A daemon may answer SIGTERM with a status of its own, such as 143.
	select {
	case <-done:
	case <-time.After(timeout):
		if cmd.Process != nil {
			if err := cmd.Process.Kill(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "finished") {
				return err
			}
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timeout waiting for daemon app %q to stop", appID)
		}
	}

	if deleteStatus {
		s.mu.Lock()
		delete(s.statuses, appID)
		delete(s.restarts, appID)
		delete(s.manual, appID)
		s.mu.Unlock()
		return nil
	}
	s.mu.Lock()
	status = s.statuses[appID]
	status.Running = false
	status.PID = 0
	status.StoppedAt = time.Now().UTC().Format(time.RFC3339Nano)
	status.LastAction = "stopped"
	s.statuses[appID] = status
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) handleExit(proc *managedProcess, err error) {
	if proc.logFile != nil {
		_ = proc.logFile.Close()
	}
	spec := proc.spec
	restart := false
	s.mu.Lock()
	current := s.processes[spec.AppID]
	if current != proc {
		s.mu.Unlock()
		return
	}
	delete(s.processes, spec.AppID)
	s.updateStatusLocked(spec, nil, false, 0, "stopped", "")
	status := s.statuses[spec.AppID]
	if err != nil && !proc.stopping {
		status.LastAction = "exited"
		status.LastError = s.trimError(err.Error())
		s.statuses[spec.AppID] = status
	}
	if proc.desired && !proc.stopping && !s.closed.Load() {
		switch strings.TrimSpace(spec.RestartPolicy) {
		case "always":
			restart = true
		case "", "on-failure":
			restart = err != nil
		}
	}
	var delay time.Duration
	if restart {
		var limited bool
		if delay, limited = s.restartDelayLocked(spec.AppID); limited {
			status = s.statuses[spec.AppID]
			status.LastAction = "restart_limited"
			status.LastError = fmt.Sprintf("daemon app restart limit reached, next start in %s", delay.Round(time.Second))
			s.statuses[spec.AppID] = status
		}
	}
	state := s.restarts[spec.AppID]
	s.mu.Unlock()

	if restart && s.options.CurrentSpecs != nil {
		go func() {
			time.Sleep(delay)
			s.opMu.Lock()
			defer s.opMu.Unlock()
			s.mu.Lock()
			pending := s.restarts[spec.AppID] == state && s.processes[spec.AppID] == nil && !s.manual[spec.AppID]
			s.mu.Unlock()
			if !pending || s.closed.Load() {
				return
			}
			for _, current := range s.options.CurrentSpecs() {
				if current.AppID == spec.AppID && current.ProcessID == spec.ProcessID && current.Enabled && daemonRuntimeSpecSignature(current) == proc.signature {
					_ = s.ensureProcess(current, false)
					return
				}
			}
		}()
	}
}

func (s *Supervisor) restartDelayLocked(appID string) (time.Duration, bool) {
	now := time.Now()
	state := s.restarts[appID]
	if now.Sub(state.windowStart) >= daemonRuntimeRestartWindow {
		state = restartState{windowStart: now}
	}
	state.count++
	s.restarts[appID] = state
	if state.count <= daemonRuntimeMaxRestart {
		return daemonRuntimeRestartDelay, false
	}
	return max(daemonRuntimeRestartWindow-now.Sub(state.windowStart), daemonRuntimeRestartDelay), true
}

func (s *Supervisor) updateStatus(spec Spec, identity *Identity, running bool, pid int, action string, lastError string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateStatusLocked(spec, identity, running, pid, action, lastError)
}

func (s *Supervisor) updateStatusLocked(spec Spec, identity *Identity, running bool, pid int, action string, lastError string) {
	status := ProcessStatus{
		AppID:         spec.AppID,
		ProcessID:     spec.ProcessID,
		Enabled:       spec.Enabled,
		Running:       running,
		PID:           pid,
		Command:       spec.Command,
		Args:          append([]string(nil), spec.Args...),
		AppRoot:       spec.AppRoot,
		WorkingDir:    spec.WorkingDir,
		RestartPolicy: spec.RestartPolicy,
		LastAction:    action,
		LastError:     s.trimError(lastError),
		LogFile:       s.logPath(spec.AppID),
	}
	if running {
		if current := s.processes[spec.AppID]; current != nil && !current.startedAt.IsZero() {
			status.StartedAt = current.startedAt.UTC().Format(time.RFC3339Nano)
		}
	} else if prev := s.statuses[spec.AppID]; prev.StoppedAt != "" {
		status.StoppedAt = prev.StoppedAt
	}
	if identity != nil {
		status.ConfiguredUser = identity.ConfiguredUser
		status.ConfiguredGroup = identity.ConfiguredGroup
		status.EffectiveUser = identity.EffectiveUser
		status.EffectiveGroup = identity.EffectiveGroup
		status.EffectiveUID = int(identity.UID)
		status.EffectiveGID = int(identity.GID)
	}
	s.statuses[spec.AppID] = status
}

func (s *Supervisor) setManualStop(appID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manual[appID] = true
}

func (s *Supervisor) clearManualStop(appID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.manual, appID)
}

func (s *Supervisor) LogTail(appID string, maxBytes int64) (ProcessLog, error) {
	if s == nil {
		return ProcessLog{}, fmt.Errorf("daemon runtime supervisor is not initialized")
	}
	maxBytes = normalizeDaemonRuntimeLogTailBytes(maxBytes)
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return ProcessLog{}, fmt.Errorf("daemon app id is required")
	}

	s.mu.Lock()
	status, ok := s.statuses[appID]
	if !ok {
		for _, candidate := range s.statuses {
			if candidate.ProcessID == appID {
				status = candidate
				ok = true
				break
			}
		}
	}
	if !ok {
		s.mu.Unlock()
		return ProcessLog{}, fmt.Errorf("daemon app %q is not configured", appID)
	}
	logPath := s.logPath(status.AppID)
	out := ProcessLog{
		AppID:     status.AppID,
		ProcessID: status.ProcessID,
		LogFile:   logPath,
		MaxBytes:  maxBytes,
	}
	s.mu.Unlock()

	tail, truncated, err := daemonRuntimeReadFileTail(logPath, maxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return ProcessLog{}, err
	}
	out.Tail = tail
	out.Truncated = truncated
	return out, nil
}

func (s *Supervisor) PendingLogArchives(limit int) ([]LogArchive, error) {
	if s == nil {
		return nil, fmt.Errorf("daemon runtime supervisor is not initialized")
	}
	if limit <= 0 || limit > 16 {
		limit = 16
	}
	s.mu.Lock()
	statuses := make(map[string]ProcessStatus, len(s.statuses))
	for appID, status := range s.statuses {
		statuses[daemonRuntimeLogDirectory(appID)] = status
	}
	s.mu.Unlock()
	return pendingDaemonLogArchives(statuses, limit)
}

func PendingLogArchives(limit int) ([]LogArchive, error) {
	if limit <= 0 || limit > 16 {
		limit = 16
	}
	return pendingDaemonLogArchives(nil, limit)
}

func RemoveLogArchive(path string) error {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "." || path == "" {
		return fmt.Errorf("daemon log archive path is required")
	}
	if !strings.HasSuffix(path, daemonRuntimeArchiveSuffix) {
		return fmt.Errorf("daemon log archive path is invalid")
	}
	cleanRoot := filepath.Clean(filepath.Join("data", "daemon-apps"))
	if !daemonRuntimePathUnder(cleanRoot, path) {
		return fmt.Errorf("daemon log archive path escapes daemon app root")
	}
	return os.Remove(path)
}

func daemonRuntimeSpecSignature(spec Spec) string {
	raw, _ := json.Marshal(struct {
		Command         string            `json:"command"`
		Args            []string          `json:"args"`
		AppRoot         string            `json:"app_root"`
		WorkingDir      string            `json:"working_dir"`
		Env             map[string]string `json:"env"`
		RunUser         string            `json:"run_user"`
		RunGroup        string            `json:"run_group"`
		RestartPolicy   string            `json:"restart_policy"`
		GracefulStopSec int               `json:"graceful_stop_sec"`
	}{
		Command:         spec.Command,
		Args:            spec.Args,
		AppRoot:         spec.AppRoot,
		WorkingDir:      spec.WorkingDir,
		Env:             spec.Env,
		RunUser:         spec.RunUser,
		RunGroup:        spec.RunGroup,
		RestartPolicy:   spec.RestartPolicy,
		GracefulStopSec: spec.GracefulStopSec,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Supervisor) resolveIdentity(spec Spec) (Identity, error) {
	if s.options.ResolveIdentity != nil {
		return s.options.ResolveIdentity(spec)
	}
	currentUID := uint32(os.Geteuid())
	currentGID := uint32(os.Getegid())
	return Identity{
		ConfiguredUser:  strings.TrimSpace(spec.RunUser),
		ConfiguredGroup: strings.TrimSpace(spec.RunGroup),
		EffectiveUser:   fmt.Sprintf("%d", currentUID),
		EffectiveGroup:  fmt.Sprintf("%d", currentGID),
		UID:             currentUID,
		GID:             currentGID,
	}, nil
}

func (s *Supervisor) validateLaunch(spec Spec, identity Identity) error {
	if s.options.ValidateIdentity != nil {
		if err := s.options.ValidateIdentity(identity); err != nil {
			return err
		}
	}
	_, _, err := s.launchPaths(spec)
	return err
}

func (s *Supervisor) launchPaths(spec Spec) (string, string, error) {
	root := s.resolvePath(spec.AppRoot)
	if info, err := os.Stat(root); err != nil {
		return "", "", fmt.Errorf("app_root %q: %w", spec.AppRoot, err)
	} else if !info.IsDir() {
		return "", "", fmt.Errorf("app_root %q is not a directory", spec.AppRoot)
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", fmt.Errorf("app_root %q: %w", spec.AppRoot, err)
	}
	cmdPath := s.commandPath(spec)
	cmdReal, err := filepath.EvalSymlinks(cmdPath)
	if err != nil {
		return "", "", fmt.Errorf("command %q: %w", spec.Command, err)
	}
	if !daemonRuntimePathUnder(rootReal, cmdReal) {
		return "", "", fmt.Errorf("command escapes app_root")
	}
	info, err := os.Stat(cmdPath)
	if err != nil {
		return "", "", fmt.Errorf("command %q: %w", spec.Command, err)
	}
	if info.IsDir() {
		return "", "", fmt.Errorf("command %q points to a directory", spec.Command)
	}
	if info.Mode()&0o111 == 0 {
		return "", "", fmt.Errorf("command %q is not executable", spec.Command)
	}
	workingDir := s.workingDir(spec)
	workingDirReal, err := filepath.EvalSymlinks(workingDir)
	if err != nil {
		return "", "", fmt.Errorf("working_dir %q: %w", spec.WorkingDir, err)
	}
	if !daemonRuntimePathUnder(rootReal, workingDirReal) {
		return "", "", fmt.Errorf("working_dir escapes app_root")
	}
	if info, err := os.Stat(workingDir); err != nil {
		return "", "", fmt.Errorf("working_dir %q: %w", spec.WorkingDir, err)
	} else if !info.IsDir() {
		return "", "", fmt.Errorf("working_dir %q is not a directory", spec.WorkingDir)
	}
	return cmdReal, workingDirReal, nil
}

func (s *Supervisor) resolvePath(value string) string {
	if s.options.ResolvePath != nil {
		return s.options.ResolvePath(value)
	}
	if filepath.IsAbs(value) {
		return filepath.Clean(value)
	}
	return filepath.Clean(value)
}

func (s *Supervisor) commandPath(spec Spec) string {
	return filepath.Join(s.resolvePath(spec.AppRoot), filepath.FromSlash(spec.Command))
}

func (s *Supervisor) workingDir(spec Spec) string {
	root := s.resolvePath(spec.AppRoot)
	if strings.TrimSpace(spec.WorkingDir) == "" {
		return root
	}
	return filepath.Join(root, filepath.FromSlash(spec.WorkingDir))
}

func (s *Supervisor) launchEnv(spec Spec) []string {
	env := childenv.ForApp()
	keys := make([]string, 0, len(spec.Env))
	for key := range spec.Env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		env = append(env, key+"="+spec.Env[key])
	}
	env = append(env,
		"TUKUYOMI_RUNTIME_APP_ID="+spec.AppID,
		"TUKUYOMI_RUNTIME_APP_MODE=daemon",
		"TUKUYOMI_RUNTIME_APP_ROOT="+s.resolvePath(spec.AppRoot),
	)
	return env
}

func (s *Supervisor) logPath(appID string) string {
	appID = daemonRuntimeLogDirectory(appID)
	if appID == "" {
		appID = "unknown"
	}
	return filepath.ToSlash(filepath.Join("data", "daemon-apps", appID, "daemon-supervisor.log"))
}

func (s *Supervisor) trimError(value string) string {
	if s.options.TrimError != nil {
		return s.options.TrimError(value)
	}
	value = strings.TrimSpace(value)
	if len(value) > 512 {
		return value[:512]
	}
	return value
}

func daemonRuntimePathUnder(root string, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func daemonRuntimeLogDirectory(appID string) string {
	token := daemonRuntimeSafePathToken(appID)
	// Reserve the separator so a literal app name cannot match a hashed one.
	// Center accepts archive IDs of at most 64 characters.
	if token != appID || token == "." || token == ".." || strings.Contains(token, ":") || len(token) > 64 {
		sum := sha256.Sum256([]byte(appID))
		return fmt.Sprintf("%.47s:%x", token, sum[:8])
	}
	return token
}

func daemonRuntimeSafePathToken(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.', r == '-', r == '_', r == ':':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func normalizeDaemonRuntimeLogTailBytes(value int64) int64 {
	if value <= 0 {
		return daemonRuntimeDefaultLogTail
	}
	if value > daemonRuntimeMaxLogTail {
		return daemonRuntimeMaxLogTail
	}
	return value
}

func daemonRuntimeReadFileTail(path string, maxBytes int64) (string, bool, error) {
	maxBytes = normalizeDaemonRuntimeLogTailBytes(maxBytes)
	info, err := os.Stat(path)
	if err != nil {
		return "", false, err
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("daemon log path is a directory")
	}
	size := info.Size()
	offset := int64(0)
	truncated := false
	if size > maxBytes {
		offset = size - maxBytes
		truncated = true
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return "", false, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", false, err
	}
	return string(raw), truncated, nil
}

type rotatingDaemonLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	keep     int
	file     *os.File
	size     int64
}

func newRotatingDaemonLogWriter(path string, maxBytes int64, keep int) (*rotatingDaemonLogWriter, error) {
	if maxBytes <= 0 {
		maxBytes = daemonRuntimeMaxLogBytes
	}
	if keep < 0 {
		keep = 0
	}
	writer := &rotatingDaemonLogWriter{
		path:     filepath.Clean(path),
		maxBytes: maxBytes,
		keep:     keep,
	}
	if err := os.MkdirAll(filepath.Dir(writer.path), 0o755); err != nil {
		return nil, err
	}
	if err := writer.openLocked(); err != nil {
		return nil, err
	}
	return writer, nil
}

func (w *rotatingDaemonLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingDaemonLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *rotatingDaemonLogWriter) openLocked() error {
	file, err := runtimefiles.OpenAppend(filepath.Dir(w.path), w.path, 0o640)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	w.file = file
	w.size = info.Size()
	if w.maxBytes > 0 && w.size > w.maxBytes {
		return w.rotateLocked()
	}
	return nil
}

func (w *rotatingDaemonLogWriter) rotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			w.file = nil
			return err
		}
		w.file = nil
	}
	info, err := os.Stat(w.path)
	if err != nil {
		if os.IsNotExist(err) {
			return w.openLocked()
		}
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("daemon log path is a directory")
	}
	if info.Size() <= 0 {
		_ = os.Remove(w.path)
		return w.openLocked()
	}
	archivePath := filepath.Join(filepath.Dir(w.path), fmt.Sprintf("daemon-supervisor.%d%s", time.Now().UTC().UnixNano(), daemonRuntimeArchiveSuffix))
	if err := gzipDaemonLogFile(w.path, archivePath); err != nil {
		return err
	}
	if err := os.Remove(w.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := pruneDaemonLogArchives(filepath.Dir(w.path), w.keep); err != nil {
		return err
	}
	return w.openLocked()
}

func gzipDaemonLogFile(sourcePath, archivePath string) error {
	in, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer in.Close()
	tmpPath := archivePath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := func() error {
		gz := gzip.NewWriter(out)
		gz.Name = filepath.Base(sourcePath)
		gz.ModTime = time.Now().UTC()
		if _, err := io.Copy(gz, in); err != nil {
			_ = gz.Close()
			return err
		}
		if err := gz.Close(); err != nil {
			return err
		}
		return out.Close()
	}()
	if writeErr != nil {
		_ = out.Close()
		_ = os.Remove(tmpPath)
		return writeErr
	}
	if err := os.Rename(tmpPath, archivePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func pruneDaemonLogArchives(dir string, keep int) error {
	if keep <= 0 {
		keep = 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type archive struct {
		path    string
		modTime time.Time
	}
	archives := make([]archive, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), daemonRuntimeArchiveSuffix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		archives = append(archives, archive{
			path:    filepath.Join(dir, entry.Name()),
			modTime: info.ModTime(),
		})
	}
	sort.Slice(archives, func(i, j int) bool {
		return archives[i].modTime.After(archives[j].modTime)
	})
	for i := keep; i < len(archives); i++ {
		if err := os.Remove(archives[i].path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func pendingDaemonLogArchives(statuses map[string]ProcessStatus, limit int) ([]LogArchive, error) {
	root := filepath.Clean(filepath.Join("data", "daemon-apps"))
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]LogArchive, 0)
	for _, appEntry := range entries {
		if !appEntry.IsDir() {
			continue
		}
		appID := daemonRuntimeSafePathToken(appEntry.Name())
		if appID == "" || appID != appEntry.Name() {
			continue
		}
		dir := filepath.Join(root, appID)
		files, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		// Center takes the name of the directory as the id: a name that needs a
		// hash is none that it accepts.
		status := statuses[appID]
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), daemonRuntimeArchiveSuffix) {
				continue
			}
			path := filepath.Join(dir, file.Name())
			rec, err := describeDaemonLogArchive(appID, status.ProcessID, path)
			if err != nil {
				return nil, err
			}
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RotatedAtUnix == out[j].RotatedAtUnix {
			return out[i].Path < out[j].Path
		}
		return out[i].RotatedAtUnix < out[j].RotatedAtUnix
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func describeDaemonLogArchive(appID, processID, path string) (LogArchive, error) {
	info, err := os.Stat(path)
	if err != nil {
		return LogArchive{}, err
	}
	if info.IsDir() {
		return LogArchive{}, fmt.Errorf("daemon log archive path is a directory")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return LogArchive{}, err
	}
	sum := sha256.Sum256(raw)
	uncompressed, err := gzipUncompressedSize(path)
	if err != nil {
		return LogArchive{}, err
	}
	return LogArchive{
		AppID:            appID,
		ProcessID:        processID,
		LogFile:          filepath.ToSlash(filepath.Join("data", "daemon-apps", appID, "daemon-supervisor.log")),
		ArchiveName:      filepath.Base(path),
		Path:             filepath.ToSlash(path),
		SHA256:           hex.EncodeToString(sum[:]),
		CompressedSize:   info.Size(),
		UncompressedSize: uncompressed,
		RotatedAtUnix:    info.ModTime().UTC().Unix(),
	}, nil
}

func gzipUncompressedSize(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	n, err := io.Copy(io.Discard, reader)
	if err != nil {
		return 0, err
	}
	return n, nil
}
