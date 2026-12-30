package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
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
	"tukuyomi/internal/daemonruntime"
	"tukuyomi/internal/procgroup"
	"tukuyomi/internal/runtimefiles"
)

const (
	runtimeAppProcessControlSnapshotTimeout = 5 * time.Second
	runtimeAppProcessControlMutationTimeout = 60 * time.Second
	phpRuntimeMaxRestart                    = 5
	phpRuntimeRestartWindow                 = time.Minute
	phpRuntimeRestartDelay                  = 2 * time.Second
)

type DaemonRuntimeProcessStatus = daemonruntime.ProcessStatus
type DaemonRuntimeProcessLog = daemonruntime.ProcessLog
type daemonRuntimeAppSpec = daemonruntime.Spec

type RuntimeAppProcessController interface {
	PHPRuntimeProcessSnapshot() []PHPRuntimeProcessStatus
	ReconcilePHPRuntimeSupervisor() error
	StartPHPRuntimeProcess(runtimeID string) error
	StopPHPRuntimeProcess(runtimeID string) error
	ReloadPHPRuntimeProcess(runtimeID string) error
	PSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus
	ReconcilePSGIRuntimeSupervisor() error
	StartPSGIProcess(processID string) error
	StopPSGIProcess(processID string) error
	ReloadPSGIProcess(processID string) error
	DaemonRuntimeProcessSnapshot() []DaemonRuntimeProcessStatus
	DaemonRuntimeProcessLog(processID string, maxBytes int64) (DaemonRuntimeProcessLog, error)
	ReconcileDaemonRuntimeSupervisor() error
	StartDaemonProcess(processID string) error
	StopDaemonProcess(processID string) error
	ReloadDaemonProcess(processID string) error
}

type localRuntimeAppProcessController struct{}

var (
	runtimeAppProcessControllerMu sync.RWMutex
	runtimeAppProcessControllerRt RuntimeAppProcessController = localRuntimeAppProcessController{}
)

func SetRuntimeAppProcessController(controller RuntimeAppProcessController) {
	if controller == nil {
		controller = localRuntimeAppProcessController{}
	}
	runtimeAppProcessControllerMu.Lock()
	runtimeAppProcessControllerRt = controller
	runtimeAppProcessControllerMu.Unlock()
}

func ResetRuntimeAppProcessController() {
	SetRuntimeAppProcessController(localRuntimeAppProcessController{})
}

func runtimeAppProcessController() RuntimeAppProcessController {
	runtimeAppProcessControllerMu.RLock()
	defer runtimeAppProcessControllerMu.RUnlock()
	if runtimeAppProcessControllerRt == nil {
		return localRuntimeAppProcessController{}
	}
	return runtimeAppProcessControllerRt
}

func (localRuntimeAppProcessController) PHPRuntimeProcessSnapshot() []PHPRuntimeProcessStatus {
	return localPHPRuntimeProcessSnapshot()
}

func (localRuntimeAppProcessController) ReconcilePHPRuntimeSupervisor() error {
	return localReconcilePHPRuntimeSupervisor()
}

func (localRuntimeAppProcessController) StartPHPRuntimeProcess(runtimeID string) error {
	return localStartPHPRuntimeProcess(runtimeID)
}

func (localRuntimeAppProcessController) StopPHPRuntimeProcess(runtimeID string) error {
	return localStopPHPRuntimeProcess(runtimeID)
}

func (localRuntimeAppProcessController) ReloadPHPRuntimeProcess(runtimeID string) error {
	return localReloadPHPRuntimeProcess(runtimeID)
}

func (localRuntimeAppProcessController) PSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus {
	return localPSGIRuntimeProcessSnapshot()
}

func (localRuntimeAppProcessController) ReconcilePSGIRuntimeSupervisor() error {
	return localReconcilePSGIRuntimeSupervisor()
}

func (localRuntimeAppProcessController) StartPSGIProcess(processID string) error {
	return localStartPSGIProcess(processID)
}

func (localRuntimeAppProcessController) StopPSGIProcess(processID string) error {
	return localStopPSGIProcess(processID)
}

func (localRuntimeAppProcessController) ReloadPSGIProcess(processID string) error {
	return localReloadPSGIProcess(processID)
}

func (localRuntimeAppProcessController) DaemonRuntimeProcessSnapshot() []DaemonRuntimeProcessStatus {
	return localDaemonRuntimeProcessSnapshot()
}

func (localRuntimeAppProcessController) DaemonRuntimeProcessLog(processID string, maxBytes int64) (DaemonRuntimeProcessLog, error) {
	return localDaemonRuntimeProcessLog(processID, maxBytes)
}

func (localRuntimeAppProcessController) ReconcileDaemonRuntimeSupervisor() error {
	return localReconcileDaemonRuntimeSupervisor()
}

func (localRuntimeAppProcessController) StartDaemonProcess(processID string) error {
	return localStartDaemonProcess(processID)
}

func (localRuntimeAppProcessController) StopDaemonProcess(processID string) error {
	return localStopDaemonProcess(processID)
}

func (localRuntimeAppProcessController) ReloadDaemonProcess(processID string) error {
	return localReloadDaemonProcess(processID)
}

var (
	daemonRuntimeSupervisorMu sync.RWMutex
	daemonRuntimeSupervisorRt *daemonruntime.Supervisor
)

func InitDaemonRuntimeSupervisor() error {
	sup := daemonruntime.New(daemonRuntimeSupervisorOptions())
	daemonRuntimeSupervisorMu.Lock()
	daemonRuntimeSupervisorRt = sup
	daemonRuntimeSupervisorMu.Unlock()
	return reconcileDaemonRuntimeSupervisorWithConfig(currentVhostConfig())
}

// BeginRuntimeAppShutdown keeps running apps available for requests still draining.
func BeginRuntimeAppShutdown() {
	daemonRuntimeSupervisorInstance().BeginShutdown()
	if s := phpRuntimeSupervisorInstance(); s != nil {
		s.closed.Store(true)
	}
	if s := psgiRuntimeSupervisorInstance(); s != nil {
		s.closed.Store(true)
	}
}

func ShutdownDaemonRuntimeSupervisor() error {
	daemonRuntimeSupervisorMu.Lock()
	sup := daemonRuntimeSupervisorRt
	daemonRuntimeSupervisorRt = nil
	daemonRuntimeSupervisorMu.Unlock()
	if sup == nil {
		return nil
	}
	return sup.Shutdown()
}

func daemonRuntimeSupervisorInstance() *daemonruntime.Supervisor {
	daemonRuntimeSupervisorMu.RLock()
	defer daemonRuntimeSupervisorMu.RUnlock()
	return daemonRuntimeSupervisorRt
}

func DaemonRuntimeProcessSnapshot() []DaemonRuntimeProcessStatus {
	return runtimeAppProcessController().DaemonRuntimeProcessSnapshot()
}

func DaemonRuntimeProcessLogTail(appID string, maxBytes int64) (DaemonRuntimeProcessLog, error) {
	return runtimeAppProcessController().DaemonRuntimeProcessLog(appID, maxBytes)
}

func ReconcileDaemonRuntimeSupervisor() error {
	return runtimeAppProcessController().ReconcileDaemonRuntimeSupervisor()
}

func StartDaemonProcess(appID string) error {
	return runtimeAppProcessController().StartDaemonProcess(appID)
}

func StopDaemonProcess(appID string) error {
	return runtimeAppProcessController().StopDaemonProcess(appID)
}

func ReloadDaemonProcess(appID string) error {
	return runtimeAppProcessController().ReloadDaemonProcess(appID)
}

func localDaemonRuntimeProcessSnapshot() []DaemonRuntimeProcessStatus {
	sup := daemonRuntimeSupervisorInstance()
	if sup == nil {
		return nil
	}
	return sup.Snapshot()
}

func localDaemonRuntimeProcessLog(appID string, maxBytes int64) (DaemonRuntimeProcessLog, error) {
	sup := daemonRuntimeSupervisorInstance()
	if sup == nil {
		return DaemonRuntimeProcessLog{}, fmt.Errorf("daemon runtime supervisor is not initialized")
	}
	return sup.LogTail(normalizeConfigToken(appID), maxBytes)
}

func localReconcileDaemonRuntimeSupervisor() error {
	sup := daemonRuntimeSupervisorInstance()
	if sup == nil {
		return nil
	}
	return asRuntimeStartFailure(sup.Reconcile(daemonRuntimeAppSpecsSnapshot()))
}

// runtimeStartFailure is the error of a reconcile after which some runtimes are
// down. It lists them, their status says why, and the other runtimes were tried.
type runtimeStartFailure struct{ err error }

func (e runtimeStartFailure) Error() string { return e.err.Error() }

func (e runtimeStartFailure) Unwrap() error { return e.err }

func asRuntimeStartFailure(err error) error {
	if err == nil {
		return nil
	}
	return runtimeStartFailure{err: err}
}

// IsRuntimeStartFailure reports whether err only says that some runtimes are down.
func IsRuntimeStartFailure(err error) bool {
	var target runtimeStartFailure
	return errors.As(err, &target)
}

// WarnRuntimeStartFailure is for the startup, which goes on without the runtimes
// that are down: it logs such an error and returns nil, and returns any other
// error as it is. A save of the configuration does not use it and keeps the error.
func WarnRuntimeStartFailure(what string, err error) error {
	if IsRuntimeStartFailure(err) {
		log.Printf("[RUNTIME_APPS][WARN] %s: some runtimes are down: %v", what, err)
		return nil
	}
	return err
}

var (
	daemonRuntimeAppSpecsMu sync.RWMutex
	daemonRuntimeAppSpecs   []daemonRuntimeAppSpec
)

// reconcileDaemonRuntimeSupervisorWithConfig reconciles the daemon apps of cfg.
// The apps come from cfg and not from the Runtime Apps runtime, whose lock the
// caller may hold (apply and rollback do), like the php-fpm and psgi
// materializations that are refreshed from the prepared config first.
func reconcileDaemonRuntimeSupervisorWithConfig(cfg VhostConfigFile) error {
	specs := daemonRuntimeAppSpecsFromConfig(cfg)
	daemonRuntimeAppSpecsMu.Lock()
	daemonRuntimeAppSpecs = specs
	daemonRuntimeAppSpecsMu.Unlock()
	return ReconcileDaemonRuntimeSupervisor()
}

func daemonRuntimeAppSpecsSnapshot() []daemonRuntimeAppSpec {
	daemonRuntimeAppSpecsMu.RLock()
	defer daemonRuntimeAppSpecsMu.RUnlock()
	return append([]daemonRuntimeAppSpec(nil), daemonRuntimeAppSpecs...)
}

func localStartDaemonProcess(appID string) error {
	sup := daemonRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("daemon runtime supervisor is not initialized")
	}
	return sup.StartProcess(normalizeConfigToken(appID), currentDaemonRuntimeAppSpecs())
}

func localStopDaemonProcess(appID string) error {
	sup := daemonRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("daemon runtime supervisor is not initialized")
	}
	return sup.StopProcess(normalizeConfigToken(appID), currentDaemonRuntimeAppSpecs())
}

func localReloadDaemonProcess(appID string) error {
	sup := daemonRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("daemon runtime supervisor is not initialized")
	}
	return sup.ReloadProcess(normalizeConfigToken(appID), currentDaemonRuntimeAppSpecs())
}

func currentDaemonRuntimeAppSpecs() []daemonRuntimeAppSpec {
	return daemonRuntimeAppSpecsFromConfig(currentVhostConfig())
}

func daemonRuntimeAppSpecsFromConfig(cfg VhostConfigFile) []daemonRuntimeAppSpec {
	out := make([]daemonRuntimeAppSpec, 0, len(cfg.Vhosts))
	for _, vhost := range cfg.Vhosts {
		if normalizeVhostMode(vhost.Mode) != "daemon" {
			continue
		}
		appID := normalizeConfigToken(vhost.Name)
		if appID == "" {
			continue
		}
		processID := normalizeConfigToken(vhost.GeneratedTarget)
		if processID == "" {
			processID = appID
		}
		out = append(out, daemonRuntimeAppSpec{
			AppID:           appID,
			ProcessID:       processID,
			Enabled:         vhost.Enabled,
			Command:         vhost.Command,
			Args:            append([]string(nil), vhost.Args...),
			AppRoot:         vhost.AppRoot,
			WorkingDir:      vhost.WorkingDir,
			Env:             cloneStringMap(vhost.Env),
			RunUser:         vhost.RunUser,
			RunGroup:        vhost.RunGroup,
			RestartPolicy:   vhost.RestartPolicy,
			GracefulStopSec: vhost.GracefulStopSec,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AppID < out[j].AppID
	})
	return out
}

func daemonRuntimeSupervisorOptions() daemonruntime.Options {
	return daemonruntime.Options{
		ResolvePath: absoluteRuntimePath,
		ResolveIdentity: func(spec daemonruntime.Spec) (daemonruntime.Identity, error) {
			identity, err := resolveDaemonRuntimeIdentity(spec)
			if err != nil {
				return daemonruntime.Identity{}, err
			}
			return toDaemonRuntimeIdentity(identity), nil
		},
		ValidateIdentity: func(identity daemonruntime.Identity) error {
			return validatePHPRuntimePrivilegeTransition(fromDaemonRuntimeIdentity(identity))
		},
		TrimError:    trimStatusError,
		CurrentSpecs: daemonRuntimeAppSpecsSnapshot,
	}
}

func resolveDaemonRuntimeIdentity(spec daemonRuntimeAppSpec) (phpRuntimeResolvedIdentity, error) {
	currentUID := uint32(os.Geteuid())
	currentGID := uint32(os.Getegid())
	out := phpRuntimeResolvedIdentity{
		ConfiguredUser:  strings.TrimSpace(spec.RunUser),
		ConfiguredGroup: strings.TrimSpace(spec.RunGroup),
		EffectiveUser:   lookupUserLabel(currentUID),
		EffectiveGroup:  lookupGroupLabel(currentGID),
		UID:             currentUID,
		GID:             currentGID,
	}
	if out.ConfiguredUser != "" {
		uid, label, primaryGID, err := resolvePHPRuntimeUserSpec(out.ConfiguredUser)
		if err != nil {
			return phpRuntimeResolvedIdentity{}, fmt.Errorf("daemon app %q run_user: %w", spec.AppID, err)
		}
		out.UID = uid
		out.EffectiveUser = label
		if out.ConfiguredGroup == "" {
			if primaryGID == nil {
				return phpRuntimeResolvedIdentity{}, fmt.Errorf("daemon app %q run_group is required when run_user %q has no passwd entry", spec.AppID, out.ConfiguredUser)
			}
			out.GID = *primaryGID
			out.EffectiveGroup = lookupGroupLabel(*primaryGID)
		}
	}
	if out.ConfiguredGroup != "" {
		gid, label, err := resolvePHPRuntimeGroupSpec(out.ConfiguredGroup)
		if err != nil {
			return phpRuntimeResolvedIdentity{}, fmt.Errorf("daemon app %q run_group: %w", spec.AppID, err)
		}
		out.GID = gid
		out.EffectiveGroup = label
	}
	return out, nil
}

func validateDaemonRuntimeLaunch(spec daemonRuntimeAppSpec, identity phpRuntimeResolvedIdentity) error {
	return daemonruntime.ValidateLaunch(spec, toDaemonRuntimeIdentity(identity), daemonRuntimeSupervisorOptions())
}

func toDaemonRuntimeIdentity(identity phpRuntimeResolvedIdentity) daemonruntime.Identity {
	return daemonruntime.Identity{
		ConfiguredUser:  identity.ConfiguredUser,
		ConfiguredGroup: identity.ConfiguredGroup,
		EffectiveUser:   identity.EffectiveUser,
		EffectiveGroup:  identity.EffectiveGroup,
		UID:             identity.UID,
		GID:             identity.GID,
	}
}

func fromDaemonRuntimeIdentity(identity daemonruntime.Identity) phpRuntimeResolvedIdentity {
	return phpRuntimeResolvedIdentity{
		ConfiguredUser:  identity.ConfiguredUser,
		ConfiguredGroup: identity.ConfiguredGroup,
		EffectiveUser:   identity.EffectiveUser,
		EffectiveGroup:  identity.EffectiveGroup,
		UID:             identity.UID,
		GID:             identity.GID,
	}
}

type RuntimeAppProcessHTTPController struct {
	socketPath string
	client     *http.Client
}

type runtimeAppProcessActionRequest struct {
	Action    string `json:"action"`
	RuntimeID string `json:"runtime_id,omitempty"`
	ProcessID string `json:"process_id,omitempty"`
	MaxBytes  int64  `json:"max_bytes,omitempty"`
}

type runtimeAppProcessControlError struct {
	status  int
	message string
}

func (e runtimeAppProcessControlError) Error() string {
	return "runtime app process control failed: " + e.message
}

type runtimeAppProcessErrorResponse struct {
	Error    string   `json:"error,omitempty"`
	Messages []string `json:"messages,omitempty"`
}

func NewRuntimeAppProcessHTTPController(socketPath string) (*RuntimeAppProcessHTTPController, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, fmt.Errorf("runtime app process control socket path is empty")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialer := &net.Dialer{}
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &RuntimeAppProcessHTTPController{
		socketPath: socketPath,
		client:     &http.Client{Transport: transport},
	}, nil
}

func (c *RuntimeAppProcessHTTPController) PHPRuntimeProcessSnapshot() []PHPRuntimeProcessStatus {
	var out struct {
		Processes []PHPRuntimeProcessStatus `json:"processes"`
	}
	if err := c.doJSON(http.MethodGet, "/v1/php/processes", nil, &out, runtimeAppProcessControlSnapshotTimeout); err != nil {
		return nil
	}
	return out.Processes
}

func (c *RuntimeAppProcessHTTPController) ReconcilePHPRuntimeSupervisor() error {
	return c.reconcile("/v1/php/reconcile")
}

func (c *RuntimeAppProcessHTTPController) StartPHPRuntimeProcess(runtimeID string) error {
	return c.doJSON(http.MethodPost, "/v1/php/action", runtimeAppProcessActionRequest{Action: "start", RuntimeID: runtimeID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) StopPHPRuntimeProcess(runtimeID string) error {
	return c.doJSON(http.MethodPost, "/v1/php/action", runtimeAppProcessActionRequest{Action: "stop", RuntimeID: runtimeID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) ReloadPHPRuntimeProcess(runtimeID string) error {
	return c.doJSON(http.MethodPost, "/v1/php/action", runtimeAppProcessActionRequest{Action: "reload", RuntimeID: runtimeID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) PSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus {
	var out struct {
		Processes []PSGIRuntimeProcessStatus `json:"processes"`
	}
	if err := c.doJSON(http.MethodGet, "/v1/psgi/processes", nil, &out, runtimeAppProcessControlSnapshotTimeout); err != nil {
		return nil
	}
	return out.Processes
}

func (c *RuntimeAppProcessHTTPController) ReconcilePSGIRuntimeSupervisor() error {
	return c.reconcile("/v1/psgi/reconcile")
}

func (c *RuntimeAppProcessHTTPController) StartPSGIProcess(processID string) error {
	return c.doJSON(http.MethodPost, "/v1/psgi/action", runtimeAppProcessActionRequest{Action: "start", ProcessID: processID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) StopPSGIProcess(processID string) error {
	return c.doJSON(http.MethodPost, "/v1/psgi/action", runtimeAppProcessActionRequest{Action: "stop", ProcessID: processID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) ReloadPSGIProcess(processID string) error {
	return c.doJSON(http.MethodPost, "/v1/psgi/action", runtimeAppProcessActionRequest{Action: "reload", ProcessID: processID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) DaemonRuntimeProcessSnapshot() []DaemonRuntimeProcessStatus {
	var out struct {
		Processes []DaemonRuntimeProcessStatus `json:"processes"`
	}
	if err := c.doJSON(http.MethodGet, "/v1/daemon/processes", nil, &out, runtimeAppProcessControlSnapshotTimeout); err != nil {
		return nil
	}
	return out.Processes
}

func (c *RuntimeAppProcessHTTPController) DaemonRuntimeProcessLog(processID string, maxBytes int64) (DaemonRuntimeProcessLog, error) {
	var out DaemonRuntimeProcessLog
	err := c.doJSON(http.MethodPost, "/v1/daemon/log", runtimeAppProcessActionRequest{
		ProcessID: processID,
		MaxBytes:  maxBytes,
	}, &out, runtimeAppProcessControlSnapshotTimeout)
	return out, err
}

func (c *RuntimeAppProcessHTTPController) ReconcileDaemonRuntimeSupervisor() error {
	return c.reconcile("/v1/daemon/reconcile")
}

// reconcile asks the process owner to reconcile. It answers 422 when it did and
// some runtimes are down; any other failure is not that.
func (c *RuntimeAppProcessHTTPController) reconcile(path string) error {
	err := c.doJSON(http.MethodPost, path, nil, nil, runtimeAppProcessControlMutationTimeout)
	var controlErr runtimeAppProcessControlError
	if errors.As(err, &controlErr) && controlErr.status == http.StatusUnprocessableEntity {
		return runtimeStartFailure{err: err}
	}
	return err
}

func (c *RuntimeAppProcessHTTPController) StartDaemonProcess(processID string) error {
	return c.doJSON(http.MethodPost, "/v1/daemon/action", runtimeAppProcessActionRequest{Action: "start", ProcessID: processID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) StopDaemonProcess(processID string) error {
	return c.doJSON(http.MethodPost, "/v1/daemon/action", runtimeAppProcessActionRequest{Action: "stop", ProcessID: processID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) ReloadDaemonProcess(processID string) error {
	return c.doJSON(http.MethodPost, "/v1/daemon/action", runtimeAppProcessActionRequest{Action: "reload", ProcessID: processID}, nil, runtimeAppProcessControlMutationTimeout)
}

func (c *RuntimeAppProcessHTTPController) doJSON(method string, path string, in any, out any, timeout time.Duration) error {
	if c == nil || c.client == nil {
		return fmt.Errorf("runtime app process controller is not initialized")
	}
	if timeout <= 0 {
		timeout = runtimeAppProcessControlMutationTimeout
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("marshal runtime app process control request: %w", err)
		}
		body = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://runtime-apps.local"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("runtime app process control request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read runtime app process control response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		var errResp runtimeAppProcessErrorResponse
		if json.Unmarshal(raw, &errResp) == nil {
			if strings.TrimSpace(errResp.Error) != "" {
				msg = errResp.Error
			} else if len(errResp.Messages) > 0 {
				msg = strings.Join(errResp.Messages, "; ")
			}
		}
		if msg == "" {
			msg = resp.Status
		}
		return runtimeAppProcessControlError{status: resp.StatusCode, message: msg}
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode runtime app process control response: %w", err)
	}
	return nil
}

type PHPRuntimeProcessStatus struct {
	RuntimeID        string   `json:"runtime_id"`
	Running          bool     `json:"running"`
	PID              int      `json:"pid,omitempty"`
	BinaryPath       string   `json:"binary_path,omitempty"`
	ConfiguredUser   string   `json:"configured_user,omitempty"`
	ConfiguredGroup  string   `json:"configured_group,omitempty"`
	EffectiveUser    string   `json:"effective_user,omitempty"`
	EffectiveGroup   string   `json:"effective_group,omitempty"`
	EffectiveUID     int      `json:"effective_uid,omitempty"`
	EffectiveGID     int      `json:"effective_gid,omitempty"`
	ConfigFile       string   `json:"config_file,omitempty"`
	PoolFiles        []string `json:"pool_files,omitempty"`
	SlowLogFiles     []string `json:"slowlog_files,omitempty"`
	GeneratedTargets []string `json:"generated_targets,omitempty"`
	StartedAt        string   `json:"started_at,omitempty"`
	StoppedAt        string   `json:"stopped_at,omitempty"`
	LastAction       string   `json:"last_action,omitempty"`
	LastError        string   `json:"last_error,omitempty"`
}

type phpRuntimeManagedProcess struct {
	runtimeID string
	signature string
	cmd       *exec.Cmd
	logFile   *os.File
	done      chan error
	desired   bool
	stopping  bool
}

type phpRuntimeRestartState struct {
	windowStart time.Time
	count       int
}

type phpRuntimeSupervisor struct {
	// opMu lets one start, stop or reconcile run at a time; mu guards the maps
	// and is never held while waiting for a process.
	opMu            sync.Mutex
	mu              sync.Mutex
	processes       map[string]*phpRuntimeManagedProcess
	statuses        map[string]PHPRuntimeProcessStatus
	restarts        map[string]phpRuntimeRestartState
	manuallyStopped map[string]bool
	// Stop starting children while existing requests drain.
	closed atomic.Bool
}

var (
	phpRuntimeSupervisorMu sync.RWMutex
	phpRuntimeSupervisorRt *phpRuntimeSupervisor
)

func InitPHPRuntimeSupervisor() error {
	sup := &phpRuntimeSupervisor{
		processes:       map[string]*phpRuntimeManagedProcess{},
		statuses:        map[string]PHPRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	phpRuntimeSupervisorMu.Lock()
	phpRuntimeSupervisorRt = sup
	phpRuntimeSupervisorMu.Unlock()
	return ReconcilePHPRuntimeSupervisor()
}

func ShutdownPHPRuntimeSupervisor() error {
	phpRuntimeSupervisorMu.Lock()
	sup := phpRuntimeSupervisorRt
	phpRuntimeSupervisorRt = nil
	phpRuntimeSupervisorMu.Unlock()
	if sup == nil {
		return nil
	}
	return sup.shutdown()
}

func phpRuntimeSupervisorInstance() *phpRuntimeSupervisor {
	phpRuntimeSupervisorMu.RLock()
	defer phpRuntimeSupervisorMu.RUnlock()
	return phpRuntimeSupervisorRt
}

func PHPRuntimeProcessSnapshot() []PHPRuntimeProcessStatus {
	return runtimeAppProcessController().PHPRuntimeProcessSnapshot()
}

func ReconcilePHPRuntimeSupervisor() error {
	return runtimeAppProcessController().ReconcilePHPRuntimeSupervisor()
}

func StartPHPRuntimeProcess(runtimeID string) error {
	return runtimeAppProcessController().StartPHPRuntimeProcess(runtimeID)
}

func StopPHPRuntimeProcess(runtimeID string) error {
	return runtimeAppProcessController().StopPHPRuntimeProcess(runtimeID)
}

func ReloadPHPRuntimeProcess(runtimeID string) error {
	return runtimeAppProcessController().ReloadPHPRuntimeProcess(runtimeID)
}

func localPHPRuntimeProcessSnapshot() []PHPRuntimeProcessStatus {
	sup := phpRuntimeSupervisorInstance()
	if sup == nil {
		return nil
	}
	sup.mu.Lock()
	defer sup.mu.Unlock()
	out := make([]PHPRuntimeProcessStatus, 0, len(sup.statuses))
	for _, status := range sup.statuses {
		cp := status
		cp.PoolFiles = append([]string(nil), status.PoolFiles...)
		cp.SlowLogFiles = append([]string(nil), status.SlowLogFiles...)
		cp.GeneratedTargets = append([]string(nil), status.GeneratedTargets...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RuntimeID < out[j].RuntimeID
	})
	return out
}

func localReconcilePHPRuntimeSupervisor() error {
	sup := phpRuntimeSupervisorInstance()
	if sup == nil {
		return nil
	}
	return asRuntimeStartFailure(sup.reconcile(PHPRuntimeMaterializationSnapshot()))
}

func localStartPHPRuntimeProcess(runtimeID string) error {
	sup := phpRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("php runtime supervisor is not initialized")
	}
	return sup.startRuntime(normalizeConfigToken(runtimeID))
}

func localStopPHPRuntimeProcess(runtimeID string) error {
	sup := phpRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("php runtime supervisor is not initialized")
	}
	return sup.stopRuntime(normalizeConfigToken(runtimeID))
}

func localReloadPHPRuntimeProcess(runtimeID string) error {
	sup := phpRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("php runtime supervisor is not initialized")
	}
	return sup.reloadRuntime(normalizeConfigToken(runtimeID))
}

func (s *phpRuntimeSupervisor) reconcile(desired []PHPRuntimeMaterializedStatus) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	desiredMap := make(map[string]PHPRuntimeMaterializedStatus, len(desired))
	runtimeIDs := make([]string, 0, len(desired))
	for _, mat := range desired {
		desiredMap[mat.RuntimeID] = mat
		runtimeIDs = append(runtimeIDs, mat.RuntimeID)
	}
	sort.Strings(runtimeIDs)

	// A runtime that exited has a status but no process until it is started again.
	s.mu.Lock()
	known := make(map[string]struct{}, len(s.processes)+len(s.statuses))
	for runtimeID := range s.processes {
		known[runtimeID] = struct{}{}
	}
	for runtimeID := range s.statuses {
		known[runtimeID] = struct{}{}
	}
	existingIDs := make([]string, 0, len(known))
	for runtimeID := range known {
		existingIDs = append(existingIDs, runtimeID)
	}
	s.mu.Unlock()
	sort.Strings(existingIDs)
	// One that fails to stop does not keep the others from being stopped.
	var failed []error
	for _, runtimeID := range existingIDs {
		if _, ok := desiredMap[runtimeID]; ok {
			continue
		}
		s.mu.Lock()
		delete(s.manuallyStopped, runtimeID)
		s.mu.Unlock()
		if err := s.stop(runtimeID, true); err != nil {
			failed = append(failed, fmt.Errorf("php runtime %q: %w", runtimeID, err))
		}
	}

	// A runtime that cannot be started does not keep the runtimes after it from
	// being tried. ensureRuntime has recorded in the status why it is down.
	for _, runtimeID := range runtimeIDs {
		mat := desiredMap[runtimeID]
		if err := s.ensureRuntime(mat, ""); err != nil {
			failed = append(failed, fmt.Errorf("php runtime %q: %w", runtimeID, err))
		}
	}
	return errors.Join(failed...)
}

func (s *phpRuntimeSupervisor) shutdown() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.closed.Store(true)
	s.mu.Lock()
	runtimeIDs := make([]string, 0, len(s.processes))
	for runtimeID := range s.processes {
		runtimeIDs = append(runtimeIDs, runtimeID)
	}
	s.mu.Unlock()
	sort.Strings(runtimeIDs)
	var failed []error
	for _, runtimeID := range runtimeIDs {
		if err := s.stop(runtimeID, true); err != nil {
			failed = append(failed, fmt.Errorf("php runtime %q: %w", runtimeID, err))
		}
	}
	return errors.Join(failed...)
}

func (s *phpRuntimeSupervisor) ensureRuntime(mat PHPRuntimeMaterializedStatus, expectedSignature string) error {
	if mat.Error != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		// One that runs goes on with the files it has read.
		if s.processes[mat.RuntimeID] == nil {
			s.updateStatusLocked(mat, nil, false, 0, "materialize_failed", mat.Error)
		}
		return errors.New(mat.Error)
	}
	signature, err := phpRuntimeMaterializationSignature(mat)
	if err != nil {
		s.updateStatus(mat, nil, false, 0, "reconcile_error", err.Error())
		return err
	}
	if expectedSignature != "" && signature != expectedSignature {
		return nil
	}
	identity, err := resolvePHPRuntimeIdentity(mat)
	if err != nil {
		s.updateStatus(mat, nil, false, 0, "identity_error", err.Error())
		return err
	}
	if err := validatePHPRuntimeLaunch(mat, identity); err != nil {
		s.updateStatus(mat, &identity, false, 0, "preflight_failed", err.Error())
		return err
	}

	s.mu.Lock()
	current := s.processes[mat.RuntimeID]
	manualStop := s.manuallyStopped[mat.RuntimeID]
	if current != nil {
		current.desired = true
		if current.signature == signature {
			// Under the same lock, so that an exit is not reported as running.
			s.updateStatusLocked(mat, &identity, true, current.cmd.Process.Pid, "running", "")
			s.mu.Unlock()
			return nil
		}
	}
	s.mu.Unlock()

	if manualStop && current == nil {
		s.updateStatus(mat, &identity, false, 0, "manual_stopped", "")
		return nil
	}
	if current != nil {
		if err := s.stop(mat.RuntimeID, false); err != nil {
			s.updateStatus(mat, &identity, false, 0, "restart_failed", err.Error())
			return err
		}
	}
	if err := s.start(mat, signature, identity); err != nil {
		s.updateStatus(mat, &identity, false, 0, "start_failed", err.Error())
		return err
	}
	return nil
}

func (s *phpRuntimeSupervisor) startRuntime(runtimeID string) error {
	mat, ok := currentMaterializedRuntime(runtimeID)
	if !ok {
		return fmt.Errorf("runtime %q is not materialized; bind it from Runtime Apps first", runtimeID)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	delete(s.manuallyStopped, runtimeID)
	s.mu.Unlock()
	return s.ensureRuntime(mat, "")
}

func (s *phpRuntimeSupervisor) stopRuntime(runtimeID string) error {
	mat, ok := currentMaterializedRuntime(runtimeID)
	if !ok {
		return fmt.Errorf("runtime %q is not materialized", runtimeID)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	s.manuallyStopped[runtimeID] = true
	s.mu.Unlock()
	if err := s.stop(runtimeID, false); err != nil {
		return err
	}
	identity, err := resolvePHPRuntimeIdentity(mat)
	if err == nil {
		s.updateStatus(mat, &identity, false, 0, "manual_stopped", "")
	} else {
		s.updateStatus(mat, nil, false, 0, "manual_stopped", "")
	}
	return nil
}

func (s *phpRuntimeSupervisor) reloadRuntime(runtimeID string) error {
	mat, ok := currentMaterializedRuntime(runtimeID)
	if !ok {
		return fmt.Errorf("runtime %q is not materialized", runtimeID)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	proc := s.processes[runtimeID]
	stoppedByOperator := proc == nil && s.manuallyStopped[runtimeID]
	s.mu.Unlock()
	if stoppedByOperator {
		return fmt.Errorf("runtime %q is not running", runtimeID)
	}
	// A runtime that crashed and waits for its next start is started now.
	if proc != nil {
		if err := s.stop(runtimeID, false); err != nil {
			return err
		}
	}
	return s.ensureRuntime(mat, "")
}

func (s *phpRuntimeSupervisor) start(mat PHPRuntimeMaterializedStatus, signature string, identity phpRuntimeResolvedIdentity) error {
	if s.closed.Load() {
		return fmt.Errorf("php runtime supervisor is closed")
	}
	if strings.TrimSpace(mat.BinaryPath) == "" {
		return fmt.Errorf("runtime %q binary_path is empty", mat.RuntimeID)
	}
	if strings.TrimSpace(mat.ConfigFile) == "" {
		return fmt.Errorf("runtime %q config_file is empty", mat.RuntimeID)
	}
	binaryPath := absoluteRuntimePath(mat.BinaryPath)
	configPath := absoluteRuntimePath(mat.ConfigFile)
	logPath := filepath.Join(filepath.Dir(mat.ConfigFile), "php-fpm-supervisor.log")
	logFile, err := runtimefiles.OpenAppend(filepath.Dir(logPath), logPath, 0o640)
	if err != nil {
		return err
	}
	cmd := exec.Command(binaryPath, "-F", "-y", configPath)
	cmd.Env = childenv.ForApp()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if uint32(os.Geteuid()) != identity.UID || uint32(os.Getegid()) != identity.GID {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: identity.UID,
				Gid: identity.GID,
			},
		}
	}
	// Its own process group, so that workers cannot outlive a master that was killed.
	if err := procgroup.Start(cmd); err != nil {
		_ = logFile.Close()
		return err
	}

	proc := &phpRuntimeManagedProcess{
		runtimeID: mat.RuntimeID,
		signature: signature,
		cmd:       cmd,
		logFile:   logFile,
		done:      make(chan error, 1),
		desired:   true,
	}

	s.mu.Lock()
	s.processes[mat.RuntimeID] = proc
	s.updateStatusLocked(mat, &identity, true, cmd.Process.Pid, "started", "")
	s.mu.Unlock()

	go func() {
		err := procgroup.Wait(cmd)
		proc.done <- err
		close(proc.done)
		s.handleExit(mat, proc, err)
	}()

	return nil
}

func (s *phpRuntimeSupervisor) stop(runtimeID string, deleteStatus bool) error {
	s.mu.Lock()
	proc := s.processes[runtimeID]
	if proc == nil {
		if deleteStatus {
			delete(s.statuses, runtimeID)
			delete(s.restarts, runtimeID)
			delete(s.manuallyStopped, runtimeID)
		}
		s.mu.Unlock()
		return nil
	}
	proc.desired = false
	proc.stopping = true
	delete(s.processes, runtimeID)
	status := s.statuses[runtimeID]
	status.LastAction = "stopping"
	s.statuses[runtimeID] = status
	cmd := proc.cmd
	done := proc.done
	s.mu.Unlock()

	if cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !strings.Contains(strings.ToLower(err.Error()), "finished") {
			return err
		}
	}

	// The process was asked to end, so it counts as stopped whatever it ends with.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		if cmd.Process != nil {
			if err := cmd.Process.Kill(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "finished") {
				return err
			}
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timeout waiting for php-fpm runtime %q to stop", runtimeID)
		}
	}

	if deleteStatus {
		s.mu.Lock()
		delete(s.statuses, runtimeID)
		delete(s.restarts, runtimeID)
		delete(s.manuallyStopped, runtimeID)
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		status := s.statuses[runtimeID]
		status.Running = false
		status.PID = 0
		status.StoppedAt = time.Now().UTC().Format(time.RFC3339Nano)
		status.LastAction = "stopped"
		s.statuses[runtimeID] = status
		s.mu.Unlock()
	}
	return nil
}

func (s *phpRuntimeSupervisor) handleExit(mat PHPRuntimeMaterializedStatus, proc *phpRuntimeManagedProcess, err error) {
	if proc.logFile != nil {
		_ = proc.logFile.Close()
	}

	s.mu.Lock()
	current := s.processes[mat.RuntimeID]
	if current != proc {
		s.mu.Unlock()
		return
	}
	restart := proc.desired && !proc.stopping && !s.closed.Load()
	s.updateStatusLocked(mat, nil, false, 0, "stopped", "")
	if err != nil && !proc.stopping {
		status := s.statuses[mat.RuntimeID]
		status.LastAction = "exited"
		status.LastError = err.Error()
		s.statuses[mat.RuntimeID] = status
	}
	delete(s.processes, mat.RuntimeID)
	var delay time.Duration
	if restart {
		var limited bool
		if delay, limited = s.restartDelayLocked(mat.RuntimeID); limited {
			status := s.statuses[mat.RuntimeID]
			status.LastAction = "restart_limited"
			status.LastError = fmt.Sprintf("php-fpm runtime restart limit reached, next start in %s", delay.Round(time.Second))
			s.statuses[mat.RuntimeID] = status
		}
	}
	state := s.restarts[mat.RuntimeID]
	s.mu.Unlock()

	if restart {
		go func() {
			time.Sleep(delay)
			s.opMu.Lock()
			defer s.opMu.Unlock()
			s.mu.Lock()
			pending := s.restarts[mat.RuntimeID] == state && s.processes[mat.RuntimeID] == nil && !s.manuallyStopped[mat.RuntimeID]
			s.mu.Unlock()
			if !pending || s.closed.Load() {
				return
			}
			if current, ok := currentMaterializedRuntime(mat.RuntimeID); ok && current.RuntimeID == mat.RuntimeID {
				_ = s.ensureRuntime(current, proc.signature)
			}
		}()
	}
}

// restartDelayLocked returns how long to wait before the next start. After too
// many restarts it is the rest of the window, so that a runtime that failed for
// a passing reason comes back without an operator.
func (s *phpRuntimeSupervisor) restartDelayLocked(runtimeID string) (time.Duration, bool) {
	now := time.Now()
	state := s.restarts[runtimeID]
	if now.Sub(state.windowStart) >= phpRuntimeRestartWindow {
		state = phpRuntimeRestartState{windowStart: now}
	}
	state.count++
	s.restarts[runtimeID] = state
	if state.count <= phpRuntimeMaxRestart {
		return phpRuntimeRestartDelay, false
	}
	return max(phpRuntimeRestartWindow-now.Sub(state.windowStart), phpRuntimeRestartDelay), true
}

func (s *phpRuntimeSupervisor) updateStatus(mat PHPRuntimeMaterializedStatus, identity *phpRuntimeResolvedIdentity, running bool, pid int, action string, lastErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateStatusLocked(mat, identity, running, pid, action, lastErr)
}

func (s *phpRuntimeSupervisor) updateStatusLocked(mat PHPRuntimeMaterializedStatus, identity *phpRuntimeResolvedIdentity, running bool, pid int, action string, lastErr string) {
	status := s.statuses[mat.RuntimeID]
	status.RuntimeID = mat.RuntimeID
	status.Running = running
	status.PID = pid
	status.BinaryPath = mat.BinaryPath
	status.ConfiguredUser = mat.RunUser
	status.ConfiguredGroup = mat.RunGroup
	status.ConfigFile = mat.ConfigFile
	status.PoolFiles = append([]string(nil), mat.PoolFiles...)
	status.SlowLogFiles = append([]string(nil), mat.SlowLogFiles...)
	status.GeneratedTargets = append([]string(nil), mat.GeneratedTarget...)
	status.LastAction = action
	status.LastError = strings.TrimSpace(lastErr)
	if identity != nil {
		status.EffectiveUser = identity.EffectiveUser
		status.EffectiveGroup = identity.EffectiveGroup
		status.EffectiveUID = int(identity.UID)
		status.EffectiveGID = int(identity.GID)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if action == "starting" {
		if strings.TrimSpace(status.StartedAt) == "" {
			status.StartedAt = now
		}
		status.StoppedAt = ""
	} else if running {
		if strings.TrimSpace(status.StartedAt) == "" {
			status.StartedAt = now
		}
		status.StoppedAt = ""
	} else {
		status.PID = 0
		status.StoppedAt = now
	}
	s.statuses[mat.RuntimeID] = status
}

func phpRuntimeMaterializationSignature(mat PHPRuntimeMaterializedStatus) (string, error) {
	sum := sha256.New()
	sum.Write([]byte(mat.RuntimeID))
	sum.Write([]byte{0})
	sum.Write([]byte(mat.BinaryPath))
	sum.Write([]byte{0})
	sum.Write([]byte(mat.RunUser))
	sum.Write([]byte{0})
	sum.Write([]byte(mat.RunGroup))
	sum.Write([]byte{0})
	configBody, err := readRuntimeSignatureFile(mat.RuntimeDir, mat.ConfigFile)
	if err != nil {
		return "", err
	}
	sum.Write(configBody)
	sum.Write([]byte{0})
	for _, poolFile := range mat.PoolFiles {
		sum.Write([]byte(poolFile))
		sum.Write([]byte{0})
		body, err := readRuntimeSignatureFile(mat.RuntimeDir, poolFile)
		if err != nil {
			return "", err
		}
		sum.Write(body)
		sum.Write([]byte{0})
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// runtimeSignatureFileMaxBytes caps a file that a signature reads. The files
// that the Gateway writes there are far smaller.
const runtimeSignatureFileMaxBytes = 1 << 20

// readRuntimeSignatureFile reads a whole file of a runtime directory for a
// signature. The runtime user can write there, so the file is read with
// ReadTail, which does not wait on a pipe left in its place, and one larger
// than runtimeSignatureFileMaxBytes is refused before it is read.
func readRuntimeSignatureFile(dir, path string) ([]byte, error) {
	body, err := runtimefiles.ReadTail(dir, path, runtimeSignatureFileMaxBytes+1)
	if err != nil {
		return nil, err
	}
	if len(body) > runtimeSignatureFileMaxBytes {
		return nil, fmt.Errorf("%q is larger than %d bytes", path, runtimeSignatureFileMaxBytes)
	}
	return body, nil
}

func currentMaterializedRuntime(runtimeID string) (PHPRuntimeMaterializedStatus, bool) {
	for _, mat := range PHPRuntimeMaterializationSnapshot() {
		if normalizeConfigToken(mat.RuntimeID) == normalizeConfigToken(runtimeID) {
			return mat, true
		}
	}
	return PHPRuntimeMaterializedStatus{}, false
}

type PSGIRuntimeProcessStatus struct {
	ProcessID       string `json:"process_id"`
	VhostName       string `json:"vhost_name"`
	RuntimeID       string `json:"runtime_id"`
	Running         bool   `json:"running"`
	PID             int    `json:"pid,omitempty"`
	PerlPath        string `json:"perl_path,omitempty"`
	StarmanPath     string `json:"starman_path,omitempty"`
	ConfiguredUser  string `json:"configured_user,omitempty"`
	ConfiguredGroup string `json:"configured_group,omitempty"`
	EffectiveUser   string `json:"effective_user,omitempty"`
	EffectiveGroup  string `json:"effective_group,omitempty"`
	EffectiveUID    int    `json:"effective_uid,omitempty"`
	EffectiveGID    int    `json:"effective_gid,omitempty"`
	AppRoot         string `json:"app_root,omitempty"`
	PSGIFile        string `json:"psgi_file,omitempty"`
	PSGIPath        string `json:"psgi_path,omitempty"`
	ListenHost      string `json:"listen_host,omitempty"`
	ListenPort      int    `json:"listen_port,omitempty"`
	Workers         int    `json:"workers,omitempty"`
	MaxRequests     int    `json:"max_requests,omitempty"`
	IncludeExtlib   bool   `json:"include_extlib"`
	GeneratedTarget string `json:"generated_target,omitempty"`
	StartedAt       string `json:"started_at,omitempty"`
	StoppedAt       string `json:"stopped_at,omitempty"`
	LastAction      string `json:"last_action,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

type psgiRuntimeManagedProcess struct {
	processID string
	signature string
	cmd       *exec.Cmd
	logFile   *os.File
	done      chan error
	desired   bool
	stopping  bool
	ready     bool
	startedAt time.Time
}

type psgiRuntimeSupervisor struct {
	// opMu lets one start, stop or reconcile run at a time; mu guards the maps
	// and is never held while waiting for a process.
	opMu            sync.Mutex
	mu              sync.Mutex
	processes       map[string]*psgiRuntimeManagedProcess
	statuses        map[string]PSGIRuntimeProcessStatus
	restarts        map[string]phpRuntimeRestartState
	manuallyStopped map[string]bool
	// Stop starting children while existing requests drain.
	closed atomic.Bool
}

var (
	psgiRuntimeSupervisorMu sync.RWMutex
	psgiRuntimeSupervisorRt *psgiRuntimeSupervisor
)

func InitPSGIRuntimeSupervisor() error {
	sup := &psgiRuntimeSupervisor{
		processes:       map[string]*psgiRuntimeManagedProcess{},
		statuses:        map[string]PSGIRuntimeProcessStatus{},
		restarts:        map[string]phpRuntimeRestartState{},
		manuallyStopped: map[string]bool{},
	}
	psgiRuntimeSupervisorMu.Lock()
	psgiRuntimeSupervisorRt = sup
	psgiRuntimeSupervisorMu.Unlock()
	return ReconcilePSGIRuntimeSupervisor()
}

func ShutdownPSGIRuntimeSupervisor() error {
	psgiRuntimeSupervisorMu.Lock()
	sup := psgiRuntimeSupervisorRt
	psgiRuntimeSupervisorRt = nil
	psgiRuntimeSupervisorMu.Unlock()
	if sup == nil {
		return nil
	}
	return sup.shutdown()
}

func psgiRuntimeSupervisorInstance() *psgiRuntimeSupervisor {
	psgiRuntimeSupervisorMu.RLock()
	defer psgiRuntimeSupervisorMu.RUnlock()
	return psgiRuntimeSupervisorRt
}

func PSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus {
	return runtimeAppProcessController().PSGIRuntimeProcessSnapshot()
}

func ReconcilePSGIRuntimeSupervisor() error {
	return runtimeAppProcessController().ReconcilePSGIRuntimeSupervisor()
}

func StartPSGIProcess(vhostName string) error {
	return runtimeAppProcessController().StartPSGIProcess(vhostName)
}

func StopPSGIProcess(vhostName string) error {
	return runtimeAppProcessController().StopPSGIProcess(vhostName)
}

func ReloadPSGIProcess(vhostName string) error {
	return runtimeAppProcessController().ReloadPSGIProcess(vhostName)
}

func localPSGIRuntimeProcessSnapshot() []PSGIRuntimeProcessStatus {
	sup := psgiRuntimeSupervisorInstance()
	if sup == nil {
		return nil
	}
	sup.mu.Lock()
	defer sup.mu.Unlock()
	out := make([]PSGIRuntimeProcessStatus, 0, len(sup.statuses))
	for _, status := range sup.statuses {
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ProcessID < out[j].ProcessID
	})
	return out
}

func localReconcilePSGIRuntimeSupervisor() error {
	sup := psgiRuntimeSupervisorInstance()
	if sup == nil {
		return nil
	}
	return asRuntimeStartFailure(sup.reconcile(PSGIRuntimeMaterializationSnapshot()))
}

func localStartPSGIProcess(vhostName string) error {
	sup := psgiRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("psgi runtime supervisor is not initialized")
	}
	return sup.startProcess(normalizeConfigToken(vhostName))
}

func localStopPSGIProcess(vhostName string) error {
	sup := psgiRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("psgi runtime supervisor is not initialized")
	}
	return sup.stopProcess(normalizeConfigToken(vhostName))
}

func localReloadPSGIProcess(vhostName string) error {
	sup := psgiRuntimeSupervisorInstance()
	if sup == nil {
		return fmt.Errorf("psgi runtime supervisor is not initialized")
	}
	return sup.reloadProcess(normalizeConfigToken(vhostName))
}

func (s *psgiRuntimeSupervisor) reconcile(desired []PSGIRuntimeMaterializedStatus) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	desiredMap := make(map[string]PSGIRuntimeMaterializedStatus, len(desired))
	processIDs := make([]string, 0, len(desired))
	for _, mat := range desired {
		desiredMap[mat.ProcessID] = mat
		processIDs = append(processIDs, mat.ProcessID)
	}
	sort.Strings(processIDs)

	// A process that exited has a status but no process until it is started again.
	s.mu.Lock()
	known := make(map[string]struct{}, len(s.processes)+len(s.statuses))
	for processID := range s.processes {
		known[processID] = struct{}{}
	}
	for processID := range s.statuses {
		known[processID] = struct{}{}
	}
	existingIDs := make([]string, 0, len(known))
	for processID := range known {
		existingIDs = append(existingIDs, processID)
	}
	s.mu.Unlock()
	sort.Strings(existingIDs)
	// One that fails to stop does not keep the others from being stopped.
	var failed []error
	for _, processID := range existingIDs {
		if _, ok := desiredMap[processID]; ok {
			continue
		}
		s.mu.Lock()
		delete(s.manuallyStopped, processID)
		s.mu.Unlock()
		if err := s.stop(processID, true); err != nil {
			failed = append(failed, fmt.Errorf("psgi process %q: %w", processID, err))
		}
	}

	// A process that cannot be started does not keep the processes after it from
	// being tried. ensureProcess has recorded in the status why it is down.
	for _, processID := range processIDs {
		mat := desiredMap[processID]
		if err := s.ensureProcess(mat, ""); err != nil {
			failed = append(failed, fmt.Errorf("psgi process %q: %w", processID, err))
		}
	}
	return errors.Join(failed...)
}

func (s *psgiRuntimeSupervisor) shutdown() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.closed.Store(true)
	s.mu.Lock()
	processIDs := make([]string, 0, len(s.processes))
	for processID := range s.processes {
		processIDs = append(processIDs, processID)
	}
	s.mu.Unlock()
	sort.Strings(processIDs)
	var failed []error
	for _, processID := range processIDs {
		if err := s.stop(processID, true); err != nil {
			failed = append(failed, fmt.Errorf("psgi process %q: %w", processID, err))
		}
	}
	return errors.Join(failed...)
}

func (s *psgiRuntimeSupervisor) ensureProcess(mat PSGIRuntimeMaterializedStatus, expectedSignature string) error {
	if mat.Error != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.processes[mat.ProcessID] == nil {
			s.updateStatusLocked(mat, nil, false, 0, "materialize_failed", mat.Error)
		}
		return errors.New(mat.Error)
	}
	signature, err := psgiRuntimeMaterializationSignature(mat)
	if err != nil {
		s.updateStatus(mat, nil, false, 0, "reconcile_error", err.Error())
		return err
	}
	if expectedSignature != "" && signature != expectedSignature {
		return nil
	}
	identity, err := resolvePSGIRuntimeIdentity(mat)
	if err != nil {
		s.updateStatus(mat, nil, false, 0, "identity_error", err.Error())
		return err
	}
	if err := validatePSGIRuntimeLaunch(mat, identity); err != nil {
		s.updateStatus(mat, &identity, false, 0, "preflight_failed", err.Error())
		return err
	}

	s.mu.Lock()
	current := s.processes[mat.ProcessID]
	manualStop := s.manuallyStopped[mat.ProcessID]
	if current != nil {
		current.desired = true
		if current.signature == signature {
			// Under the same lock, so that a process that becomes ready or
			// exits at this moment does not get the older status.
			action := "starting"
			if current.ready {
				action = "running"
			}
			s.updateStatusLocked(mat, &identity, current.ready, current.cmd.Process.Pid, action, "")
			s.mu.Unlock()
			return nil
		}
	}
	s.mu.Unlock()

	if manualStop && current == nil {
		s.updateStatus(mat, &identity, false, 0, "manual_stopped", "")
		return nil
	}
	if current != nil {
		if err := s.stop(mat.ProcessID, false); err != nil {
			s.updateStatus(mat, &identity, false, 0, "restart_failed", err.Error())
			return err
		}
	}
	if err := s.start(mat, signature, identity); err != nil {
		s.updateStatus(mat, &identity, false, 0, "start_failed", err.Error())
		return err
	}
	return nil
}

func (s *psgiRuntimeSupervisor) startProcess(vhostName string) error {
	mat, ok := currentMaterializedPSGIProcess(vhostName)
	if !ok {
		return fmt.Errorf("psgi process %q is not materialized; bind it from Runtime Apps first", vhostName)
	}
	err := func() error {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		s.mu.Lock()
		delete(s.manuallyStopped, mat.ProcessID)
		s.mu.Unlock()
		return s.ensureProcess(mat, "")
	}()
	if err != nil {
		return err
	}
	return s.waitForExplicitStartup(mat)
}

func (s *psgiRuntimeSupervisor) stopProcess(vhostName string) error {
	mat, ok := currentMaterializedPSGIProcess(vhostName)
	if !ok {
		return fmt.Errorf("psgi process %q is not materialized", vhostName)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	s.manuallyStopped[mat.ProcessID] = true
	s.mu.Unlock()
	if err := s.stop(mat.ProcessID, false); err != nil {
		return err
	}
	identity, err := resolvePSGIRuntimeIdentity(mat)
	if err == nil {
		s.updateStatus(mat, &identity, false, 0, "manual_stopped", "")
	} else {
		s.updateStatus(mat, nil, false, 0, "manual_stopped", "")
	}
	return nil
}

func (s *psgiRuntimeSupervisor) reloadProcess(vhostName string) error {
	mat, ok := currentMaterializedPSGIProcess(vhostName)
	if !ok {
		return fmt.Errorf("psgi process %q is not materialized", vhostName)
	}
	err := func() error {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		s.mu.Lock()
		proc := s.processes[mat.ProcessID]
		stoppedByOperator := proc == nil && s.manuallyStopped[mat.ProcessID]
		s.mu.Unlock()
		if stoppedByOperator {
			return fmt.Errorf("psgi process %q is not running", mat.ProcessID)
		}
		// A process that failed is started now.
		if proc != nil {
			if err := s.stop(mat.ProcessID, false); err != nil {
				return err
			}
		}
		return s.ensureProcess(mat, "")
	}()
	if err != nil {
		return err
	}
	return s.waitForExplicitStartup(mat)
}

func (s *psgiRuntimeSupervisor) waitForExplicitStartup(mat PSGIRuntimeMaterializedStatus) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		s.mu.Lock()
		_, alive := s.processes[mat.ProcessID]
		status := s.statuses[mat.ProcessID]
		s.mu.Unlock()
		if status.Running {
			return nil
		}
		if !alive {
			switch status.LastAction {
			case "start_failed", "preflight_failed", "identity_error", "reconcile_error", "restart_failed", "exited":
				if strings.TrimSpace(status.LastError) != "" {
					return fmt.Errorf("%s", status.LastError)
				}
				return fmt.Errorf("psgi process %q failed to start", mat.ProcessID)
			}
			return fmt.Errorf("psgi process %q stopped before accepting connections", mat.ProcessID)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("psgi process %q did not accept connections on %s within 15s", mat.ProcessID, runtimeListenEndpoint(psgiRuntimeListenHost(mat), mat.ListenPort))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *psgiRuntimeSupervisor) start(mat PSGIRuntimeMaterializedStatus, signature string, identity phpRuntimeResolvedIdentity) error {
	if s.closed.Load() {
		return fmt.Errorf("psgi runtime supervisor is closed")
	}
	if strings.TrimSpace(mat.StarmanPath) == "" {
		return fmt.Errorf("psgi process %q starman_path is empty", mat.ProcessID)
	}
	starmanPath := absoluteRuntimePath(mat.StarmanPath)
	if err := preparePSGIRuntimeStarmanPIDFile(mat); err != nil {
		return err
	}
	logPath := filepath.Join(mat.RuntimeDir, "starman-supervisor.log")
	logFile, err := runtimefiles.OpenAppend(mat.RuntimeDir, logPath, 0o640)
	if err != nil {
		return err
	}
	cmd := exec.Command(starmanPath, psgiRuntimeStarmanArgs(mat)...)
	cmd.Dir = absoluteRuntimePath(mat.AppRoot)
	cmd.Env = psgiRuntimeLaunchEnv(mat)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if uint32(os.Geteuid()) != identity.UID || uint32(os.Getegid()) != identity.GID {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: identity.UID,
				Gid: identity.GID,
			},
		}
	}
	// Its own process group, so that workers cannot outlive a master that was killed.
	if err := procgroup.Start(cmd); err != nil {
		_ = logFile.Close()
		return err
	}

	proc := &psgiRuntimeManagedProcess{
		processID: mat.ProcessID,
		signature: signature,
		cmd:       cmd,
		logFile:   logFile,
		done:      make(chan error, 1),
		desired:   true,
		startedAt: time.Now(),
	}

	s.mu.Lock()
	s.processes[mat.ProcessID] = proc
	s.updateStatusLocked(mat, &identity, false, cmd.Process.Pid, "starting", "")
	s.mu.Unlock()

	go s.monitorStartupReadiness(mat, identity, proc)

	go func() {
		err := procgroup.Wait(cmd)
		proc.done <- err
		close(proc.done)
		s.handleExit(mat, proc, err)
	}()

	return nil
}

func preparePSGIRuntimeStarmanPIDFile(mat PSGIRuntimeMaterializedStatus) error {
	pidPath := psgiRuntimePidPath(mat)
	if strings.TrimSpace(pidPath) == "" {
		return fmt.Errorf("psgi process %q pid file path is empty", mat.ProcessID)
	}
	info, err := os.Lstat(pidPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("psgi process %q pid file %q: %w", mat.ProcessID, pidPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("psgi process %q pid file %q is a directory", mat.ProcessID, pidPath)
	}
	if psgiRuntimePortAccepts(psgiRuntimeListenHost(mat), mat.ListenPort) {
		return fmt.Errorf("psgi process %q already has an unmanaged listener on %s", mat.ProcessID, runtimeListenEndpoint(psgiRuntimeListenHost(mat), mat.ListenPort))
	}
	if err := os.Remove(pidPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("psgi process %q remove stale pid file %q: %w", mat.ProcessID, pidPath, err)
	}
	return nil
}

func (s *psgiRuntimeSupervisor) monitorStartupReadiness(mat PSGIRuntimeMaterializedStatus, identity phpRuntimeResolvedIdentity, proc *psgiRuntimeManagedProcess) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if psgiRuntimePortAccepts(psgiRuntimeListenHost(mat), mat.ListenPort) {
			s.mu.Lock()
			if s.processes[mat.ProcessID] == proc && !proc.stopping {
				proc.ready = true
				s.updateStatusLocked(mat, &identity, true, proc.cmd.Process.Pid, "running", "")
			}
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		current := s.processes[mat.ProcessID]
		s.mu.Unlock()
		if current != proc {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func psgiRuntimePortAccepts(host string, port int) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", runtimeListenEndpoint(host, port), 100*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *psgiRuntimeSupervisor) stop(processID string, deleteStatus bool) error {
	s.mu.Lock()
	proc := s.processes[processID]
	if proc == nil {
		if deleteStatus {
			delete(s.statuses, processID)
			delete(s.restarts, processID)
			delete(s.manuallyStopped, processID)
		}
		s.mu.Unlock()
		return nil
	}
	proc.desired = false
	proc.stopping = true
	delete(s.processes, processID)
	status := s.statuses[processID]
	status.LastAction = "stopping"
	s.statuses[processID] = status
	cmd := proc.cmd
	done := proc.done
	s.mu.Unlock()

	if cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !strings.Contains(strings.ToLower(err.Error()), "finished") {
			return err
		}
	}

	// The process was asked to end, so it counts as stopped whatever it ends with.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		if cmd.Process != nil {
			if err := cmd.Process.Kill(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "finished") {
				return err
			}
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timeout waiting for psgi process %q to stop", processID)
		}
	}

	if deleteStatus {
		s.mu.Lock()
		delete(s.statuses, processID)
		delete(s.restarts, processID)
		delete(s.manuallyStopped, processID)
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		status := s.statuses[processID]
		status.Running = false
		status.PID = 0
		status.StoppedAt = time.Now().UTC().Format(time.RFC3339Nano)
		status.LastAction = "stopped"
		s.statuses[processID] = status
		s.mu.Unlock()
	}
	return nil
}

func (s *psgiRuntimeSupervisor) handleExit(mat PSGIRuntimeMaterializedStatus, proc *psgiRuntimeManagedProcess, err error) {
	if proc.logFile != nil {
		_ = proc.logFile.Close()
	}

	s.mu.Lock()
	current := s.processes[mat.ProcessID]
	if current != proc {
		s.mu.Unlock()
		return
	}
	startupFailure := !proc.stopping && !proc.ready
	restart := proc.desired && !proc.stopping && !s.closed.Load() && !startupFailure
	s.updateStatusLocked(mat, nil, false, 0, "stopped", "")
	if startupFailure {
		status := s.statuses[mat.ProcessID]
		status.LastAction = "start_failed"
		if err != nil {
			status.LastError = psgiRuntimeLogErrorSummary(mat.RuntimeDir, err.Error())
		} else {
			status.LastError = "psgi process exited before accepting connections"
		}
		s.statuses[mat.ProcessID] = status
	} else if err != nil && !proc.stopping {
		status := s.statuses[mat.ProcessID]
		status.LastAction = "exited"
		status.LastError = err.Error()
		s.statuses[mat.ProcessID] = status
	}
	delete(s.processes, mat.ProcessID)
	var delay time.Duration
	if restart {
		var limited bool
		if delay, limited = s.restartDelayLocked(mat.ProcessID); limited {
			status := s.statuses[mat.ProcessID]
			status.LastAction = "restart_limited"
			status.LastError = fmt.Sprintf("psgi process restart limit reached, next start in %s", delay.Round(time.Second))
			s.statuses[mat.ProcessID] = status
		}
	}
	state := s.restarts[mat.ProcessID]
	s.mu.Unlock()

	if restart {
		go func() {
			time.Sleep(delay)
			s.opMu.Lock()
			defer s.opMu.Unlock()
			s.mu.Lock()
			pending := s.restarts[mat.ProcessID] == state && s.processes[mat.ProcessID] == nil && !s.manuallyStopped[mat.ProcessID]
			s.mu.Unlock()
			if !pending || s.closed.Load() {
				return
			}
			if current, ok := currentMaterializedPSGIProcess(mat.ProcessID); ok && current.ProcessID == mat.ProcessID {
				_ = s.ensureProcess(current, proc.signature)
			}
		}()
	}
}

// restartDelayLocked returns how long to wait before the next start, with the
// same limit as for php-fpm.
func (s *psgiRuntimeSupervisor) restartDelayLocked(processID string) (time.Duration, bool) {
	now := time.Now()
	state := s.restarts[processID]
	if now.Sub(state.windowStart) >= phpRuntimeRestartWindow {
		state = phpRuntimeRestartState{windowStart: now}
	}
	state.count++
	s.restarts[processID] = state
	if state.count <= phpRuntimeMaxRestart {
		return phpRuntimeRestartDelay, false
	}
	return max(phpRuntimeRestartWindow-now.Sub(state.windowStart), phpRuntimeRestartDelay), true
}

func psgiRuntimeLogErrorSummary(runtimeDir string, fallback string) string {
	logPath := filepath.Join(runtimeDir, "starman-supervisor.log")
	body, err := runtimefiles.ReadTail(runtimeDir, logPath, 64*1024)
	if err != nil || len(body) == 0 {
		return trimStatusError(fallback)
	}
	lines := strings.Split(string(body), "\n")
	patterns := []string{"error while loading", "can't locate", "compilation failed"}
	for _, pattern := range patterns {
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" {
				continue
			}
			if strings.Contains(strings.ToLower(line), pattern) {
				return trimStatusError(line)
			}
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return trimStatusError(line)
		}
	}
	return trimStatusError(fallback)
}

func trimStatusError(value string) string {
	value = sanitizeRuntimeStatusError(strings.TrimSpace(value))
	const maxStatusErrorBytes = 600
	if len(value) <= maxStatusErrorBytes {
		return value
	}
	return strings.TrimSpace(value[:maxStatusErrorBytes]) + "..."
}

func sanitizeRuntimeStatusError(value string) string {
	value = strings.ReplaceAll(value, "\\", "/")
	replacements := map[string]string{}
	addRuntimeStatusPathReplacement(replacements, absoluteRuntimePath("data"), "data")
	addRuntimeStatusPathReplacement(replacements, absoluteRuntimePath("conf"), "conf")
	addRuntimeStatusPathReplacement(replacements, absoluteRuntimePath("cache"), "cache")
	addRuntimeStatusPathReplacement(replacements, "/app/data", "data")
	addRuntimeStatusPathReplacement(replacements, "/app/conf", "conf")
	addRuntimeStatusPathReplacement(replacements, "/app/cache", "cache")
	addRuntimeStatusPathReplacement(replacements, "/app", "")
	if cwd, err := os.Getwd(); err == nil {
		addRuntimeStatusPathReplacement(replacements, cwd, "")
	}
	prefixes := make([]string, 0, len(replacements))
	for prefix := range replacements {
		prefixes = append(prefixes, prefix)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		return len(prefixes[i]) > len(prefixes[j])
	})
	for _, prefix := range prefixes {
		replacement := replacements[prefix]
		if rest, ok := strings.CutPrefix(value, prefix+"/"); ok {
			value = replacement + rest
		}
		for _, sep := range []string{" ", "\t", "\n", "\r", "'", `"`, "(", "=", ":"} {
			value = strings.ReplaceAll(value, sep+prefix+"/", sep+replacement)
		}
	}
	return value
}

func addRuntimeStatusPathReplacement(replacements map[string]string, prefix string, replacement string) {
	prefix = strings.TrimRight(filepath.ToSlash(filepath.Clean(strings.TrimSpace(prefix))), "/")
	if prefix == "" || prefix == "." || prefix == "/" {
		return
	}
	replacement = strings.TrimLeft(filepath.ToSlash(filepath.Clean(strings.TrimSpace(replacement))), "/")
	if replacement == "." {
		replacement = ""
	}
	if replacement != "" {
		replacement += "/"
	}
	replacements[prefix] = replacement
}

func (s *psgiRuntimeSupervisor) updateStatus(mat PSGIRuntimeMaterializedStatus, identity *phpRuntimeResolvedIdentity, running bool, pid int, action string, lastErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateStatusLocked(mat, identity, running, pid, action, lastErr)
}

func (s *psgiRuntimeSupervisor) updateStatusLocked(mat PSGIRuntimeMaterializedStatus, identity *phpRuntimeResolvedIdentity, running bool, pid int, action string, lastErr string) {
	status := s.statuses[mat.ProcessID]
	status.ProcessID = mat.ProcessID
	status.VhostName = mat.VhostName
	status.RuntimeID = mat.RuntimeID
	status.Running = running
	status.PID = pid
	status.PerlPath = mat.PerlPath
	status.StarmanPath = mat.StarmanPath
	status.ConfiguredUser = mat.RunUser
	status.ConfiguredGroup = mat.RunGroup
	status.AppRoot = mat.AppRoot
	status.PSGIFile = mat.PSGIFile
	status.PSGIPath = mat.PSGIPath
	status.ListenHost = psgiRuntimeListenHost(mat)
	status.ListenPort = mat.ListenPort
	status.Workers = mat.Workers
	status.MaxRequests = mat.MaxRequests
	status.IncludeExtlib = mat.IncludeExtlib
	status.GeneratedTarget = mat.GeneratedTarget
	status.LastAction = action
	status.LastError = trimStatusError(lastErr)
	if identity != nil {
		status.EffectiveUser = identity.EffectiveUser
		status.EffectiveGroup = identity.EffectiveGroup
		status.EffectiveUID = int(identity.UID)
		status.EffectiveGID = int(identity.GID)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if action == "starting" {
		if strings.TrimSpace(status.StartedAt) == "" {
			status.StartedAt = now
		}
		status.StoppedAt = ""
	} else if running {
		if strings.TrimSpace(status.StartedAt) == "" {
			status.StartedAt = now
		}
		status.StoppedAt = ""
	} else {
		status.PID = 0
		status.StoppedAt = now
	}
	s.statuses[mat.ProcessID] = status
}

func resolvePSGIRuntimeIdentity(mat PSGIRuntimeMaterializedStatus) (phpRuntimeResolvedIdentity, error) {
	currentUID := uint32(os.Geteuid())
	currentGID := uint32(os.Getegid())
	currentUser := lookupUserLabel(currentUID)
	currentGroup := lookupGroupLabel(currentGID)
	out := phpRuntimeResolvedIdentity{
		ConfiguredUser:  strings.TrimSpace(mat.RunUser),
		ConfiguredGroup: strings.TrimSpace(mat.RunGroup),
		EffectiveUser:   currentUser,
		EffectiveGroup:  currentGroup,
		UID:             currentUID,
		GID:             currentGID,
	}

	if out.ConfiguredUser != "" {
		uid, label, primaryGID, err := resolvePHPRuntimeUserSpec(out.ConfiguredUser)
		if err != nil {
			return phpRuntimeResolvedIdentity{}, fmt.Errorf("psgi process %q run_user: %w", mat.ProcessID, err)
		}
		out.UID = uid
		out.EffectiveUser = label
		if out.ConfiguredGroup == "" {
			if primaryGID == nil {
				return phpRuntimeResolvedIdentity{}, fmt.Errorf("psgi process %q run_group is required when run_user %q has no passwd entry", mat.ProcessID, out.ConfiguredUser)
			}
			out.GID = *primaryGID
			out.EffectiveGroup = lookupGroupLabel(*primaryGID)
		}
	}

	if out.ConfiguredGroup != "" {
		gid, label, err := resolvePHPRuntimeGroupSpec(out.ConfiguredGroup)
		if err != nil {
			return phpRuntimeResolvedIdentity{}, fmt.Errorf("psgi process %q run_group: %w", mat.ProcessID, err)
		}
		out.GID = gid
		out.EffectiveGroup = label
	}
	return out, nil
}

func validatePSGIRuntimeLaunch(mat PSGIRuntimeMaterializedStatus, identity phpRuntimeResolvedIdentity) error {
	if err := validatePHPRuntimePrivilegeTransition(identity); err != nil {
		return err
	}
	if err := ensurePSGIRuntimeDirAccess(mat, identity); err != nil {
		return err
	}
	if err := validatePSGIApplicationPaths(mat, identity); err != nil {
		return err
	}
	return nil
}

func ensurePSGIRuntimeDirAccess(mat PSGIRuntimeMaterializedStatus, identity phpRuntimeResolvedIdentity) error {
	runtimeDir := strings.TrimSpace(mat.RuntimeDir)
	if runtimeDir == "" {
		return fmt.Errorf("psgi process %q runtime_dir is empty", mat.ProcessID)
	}
	rootDir := filepath.Join(psgiRuntimeRootDirFromInventoryPath(currentPSGIRuntimeInventoryPath()), "runtime")
	if err := runtimefiles.ValidateChildDir(rootDir, mat.ProcessID, runtimeDir); err != nil {
		return err
	}
	if os.Geteuid() == 0 && (identity.UID != 0 || identity.GID != 0) {
		if err := runtimefiles.ChownTree(runtimeDir, int(identity.UID), int(identity.GID)); err != nil {
			return fmt.Errorf("psgi process %q runtime_dir ownership update failed: %w", mat.ProcessID, err)
		}
	}
	if err := validateRuntimePathAccess(runtimeDir, identity.UID, identity.GID, 0o7); err != nil {
		return fmt.Errorf("psgi process %q runtime_dir %q: %w", mat.ProcessID, runtimeDir, err)
	}
	if err := validateRuntimePathAccess(mat.ManifestFile, identity.UID, identity.GID, 0o4); err != nil {
		return fmt.Errorf("psgi process %q manifest_file %q: %w", mat.ProcessID, mat.ManifestFile, err)
	}
	return nil
}

func validatePSGIApplicationPaths(mat PSGIRuntimeMaterializedStatus, identity phpRuntimeResolvedIdentity) error {
	for label, path := range map[string]string{
		"perl_path":     mat.PerlPath,
		"starman_path":  mat.StarmanPath,
		"app_root":      mat.AppRoot,
		"document_root": mat.DocumentRoot,
		"psgi_path":     mat.PSGIPath,
	} {
		if strings.TrimSpace(path) == "" {
			return fmt.Errorf("psgi process %q %s is empty", mat.ProcessID, label)
		}
	}
	if err := validateRuntimePathAccess(mat.PerlPath, identity.UID, identity.GID, 0o5); err != nil {
		return fmt.Errorf("psgi process %q perl_path %q: %w", mat.ProcessID, mat.PerlPath, err)
	}
	if err := validateRuntimePathAccess(mat.StarmanPath, identity.UID, identity.GID, 0o5); err != nil {
		return fmt.Errorf("psgi process %q starman_path %q: %w", mat.ProcessID, mat.StarmanPath, err)
	}
	if err := validateRuntimeDirPath(mat.ProcessID, "app_root", mat.AppRoot, identity); err != nil {
		return err
	}
	if err := validateRuntimeDirPath(mat.ProcessID, "document_root", mat.DocumentRoot, identity); err != nil {
		return err
	}
	if err := validateRuntimePathAccess(mat.PSGIPath, identity.UID, identity.GID, 0o4); err != nil {
		return fmt.Errorf("psgi process %q psgi_path %q: %w", mat.ProcessID, mat.PSGIPath, err)
	}
	return nil
}

func validateRuntimeDirPath(processID string, label string, path string, identity phpRuntimeResolvedIdentity) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("psgi process %q %s %q: %w", processID, label, path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("psgi process %q %s %q must be a directory", processID, label, path)
	}
	if err := validateRuntimePathAccess(path, identity.UID, identity.GID, 0o5); err != nil {
		return fmt.Errorf("psgi process %q %s %q: %w", processID, label, path, err)
	}
	return nil
}

func psgiRuntimeMaterializationSignature(mat PSGIRuntimeMaterializedStatus) (string, error) {
	sum := sha256.New()
	writeHashPart := func(value string) {
		sum.Write([]byte(value))
		sum.Write([]byte{0})
	}
	writeHashPart(mat.ProcessID)
	writeHashPart(mat.VhostName)
	writeHashPart(mat.RuntimeID)
	writeHashPart(mat.PerlPath)
	writeHashPart(mat.StarmanPath)
	writeHashPart(mat.RunUser)
	writeHashPart(mat.RunGroup)
	writeHashPart(mat.AppRoot)
	writeHashPart(mat.DocumentRoot)
	writeHashPart(mat.PSGIFile)
	writeHashPart(mat.PSGIPath)
	writeHashPart(psgiRuntimeListenHost(mat))
	writeHashPart(fmt.Sprintf("%d", mat.ListenPort))
	writeHashPart(fmt.Sprintf("%d", mat.Workers))
	writeHashPart(fmt.Sprintf("%d", mat.MaxRequests))
	writeHashPart(fmt.Sprintf("%t", mat.IncludeExtlib))
	writeHashPart(mat.GeneratedTarget)
	writeHashPart(psgiRuntimeArgsSignature(mat))
	keys := make([]string, 0, len(mat.Env))
	for key := range mat.Env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		writeHashPart(key)
		writeHashPart(mat.Env[key])
	}
	manifest, err := readRuntimeSignatureFile(mat.RuntimeDir, mat.ManifestFile)
	if err != nil {
		return "", err
	}
	sum.Write(manifest)
	return hex.EncodeToString(sum.Sum(nil)), nil
}
