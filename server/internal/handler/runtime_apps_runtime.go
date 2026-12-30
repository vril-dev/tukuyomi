package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/runtimefiles"
)

const defaultVhostConfigRaw = "{\n  \"vhosts\": []\n}\n"

type vhostConfigPutBody struct {
	Raw string `json:"raw"`
}

func GetRuntimeApps(c *gin.Context) {
	raw, etag, cfg, rollbackDepth := VhostConfigSnapshot()
	c.JSON(http.StatusOK, gin.H{
		"etag":              etag,
		"raw":               raw,
		"runtime_apps":      cfg,
		"runtime_status":    VhostRuntimeStatusSnapshot(),
		"materialized":      PHPRuntimeMaterializationSnapshot(),
		"psgi_materialized": PSGIRuntimeMaterializationSnapshot(),
		"daemon_processes":  DaemonRuntimeProcessSnapshot(),
		"rollback_depth":    rollbackDepth,
	})
}

func ValidateRuntimeApps(c *gin.Context) {
	var in vhostConfigPutBody
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cfg, err := ValidateVhostConfigRawWithInventories(in.Raw, currentPHPRuntimeInventoryConfig(), currentPSGIRuntimeInventoryConfig())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"ok":       false,
			"messages": []string{err.Error()},
		})
		return
	}
	if err := validateVhostProcessNames(cfg); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"ok":       false,
			"messages": []string{err.Error()},
		})
		return
	}
	if err := validatePSGIVhostRuntimePreflight(cfg, currentPSGIRuntimeInventoryConfig()); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"ok":       false,
			"messages": []string{err.Error()},
		})
		return
	}
	if _, err := prepareProxyRulesRawWithSitesAndVhosts(currentProxyRawConfigRaw(), currentSiteConfig(), cfg); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"ok":       false,
			"messages": []string{err.Error()},
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":           true,
		"messages":     []string{},
		"runtime_apps": cfg,
	})
}

func PutRuntimeApps(c *gin.Context) {
	var in vhostConfigPutBody
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ifMatch := strings.TrimSpace(c.GetHeader("If-Match"))
	if ifMatch == "" {
		c.JSON(http.StatusPreconditionRequired, gin.H{"error": "If-Match header is required"})
		return
	}
	etag, cfg, err := applyVhostConfigRaw(ifMatch, in.Raw, adminAuditActor(c))
	if err != nil {
		var conflict proxyRulesConflictError
		if asProxyRulesConflict(err, &conflict) {
			c.JSON(http.StatusConflict, gin.H{"error": "conflict", "currentETag": conflict.CurrentETag})
			return
		}
		if respondIfConfigDBStoreRequired(c, err) {
			return
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "messages": []string{err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":           true,
		"etag":         etag,
		"runtime_apps": cfg,
	})
}

func RollbackRuntimeApps(c *gin.Context) {
	etag, cfg, restored, err := rollbackVhostConfig(adminAuditActor(c))
	if err != nil {
		if strings.Contains(err.Error(), "no rollback snapshot") {
			c.JSON(http.StatusConflict, gin.H{"error": "no rollback snapshot"})
			return
		}
		if respondIfConfigDBStoreRequired(c, err) {
			return
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "messages": []string{err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":            true,
		"etag":          etag,
		"runtime_apps":  cfg,
		"rollback":      true,
		"restored_from": restored,
	})
}

type VhostConfigFile struct {
	Vhosts []VhostConfig `json:"vhosts,omitempty"`
}

type VhostConfig struct {
	Name         string `json:"name,omitempty"`
	Mode         string `json:"mode,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	ListenPort   int    `json:"listen_port,omitempty"`
	DocumentRoot string `json:"document_root,omitempty"`
	// MaxRequestBodyBytes limits request bodies before PHP-FPM/PSGI receive them.
	MaxRequestBodyBytes int64 `json:"max_request_body_bytes,omitempty"`
	// PHPPoolSettings contains allowlisted PHP-FPM pool directives.
	PHPPoolSettings string `json:"php_fpm_pool_settings,omitempty"`
	// Deprecated: accepted only to migrate old configs; ignored at runtime.
	OverrideFileName   string             `json:"override_file_name,omitempty"`
	TryFiles           []string           `json:"try_files,omitempty"`
	RewriteRules       []VhostRewriteRule `json:"rewrite_rules,omitempty"`
	AccessRules        []VhostAccessRule  `json:"access_rules,omitempty"`
	BasicAuth          *VhostBasicAuth    `json:"basic_auth,omitempty"`
	PHPValues          map[string]string  `json:"php_value,omitempty"`
	PHPAdminValues     map[string]string  `json:"php_admin_value,omitempty"`
	AppRoot            string             `json:"app_root,omitempty"`
	PSGIFile           string             `json:"psgi_file,omitempty"`
	Workers            int                `json:"workers,omitempty"`
	MaxRequests        int                `json:"max_requests,omitempty"`
	IncludeExtlib      *bool              `json:"include_extlib,omitempty"`
	Env                map[string]string  `json:"env,omitempty"`
	Enabled            bool               `json:"enabled,omitempty"`
	Command            string             `json:"command,omitempty"`
	Args               []string           `json:"args,omitempty"`
	WorkingDir         string             `json:"working_dir,omitempty"`
	RunUser            string             `json:"run_user,omitempty"`
	RunGroup           string             `json:"run_group,omitempty"`
	RestartPolicy      string             `json:"restart_policy,omitempty"`
	GracefulStopSec    int                `json:"graceful_stop_sec,omitempty"`
	PersistentPaths    []string           `json:"persistent_paths,omitempty"`
	RuntimeID          string             `json:"runtime_id,omitempty"`
	GeneratedTarget    string             `json:"generated_target,omitempty"`
	LinkedUpstreamName string             `json:"linked_upstream_name,omitempty"`
}

type VhostRewriteRule struct {
	Pattern       string `json:"pattern,omitempty"`
	Replacement   string `json:"replacement,omitempty"`
	Flag          string `json:"flag,omitempty"`
	PreserveQuery bool   `json:"preserve_query,omitempty"`
	compiled      *regexp.Regexp
}

type VhostAccessRule struct {
	PathPattern string          `json:"path_pattern,omitempty"`
	Action      string          `json:"action,omitempty"`
	CIDRs       []string        `json:"cidrs,omitempty"`
	BasicAuth   *VhostBasicAuth `json:"basic_auth,omitempty"`
}

type VhostBasicAuth struct {
	Realm string               `json:"realm,omitempty"`
	Users []VhostBasicAuthUser `json:"users,omitempty"`
}

type VhostBasicAuthUser struct {
	Username     string `json:"username,omitempty"`
	PasswordHash string `json:"password_hash,omitempty"`
}

const (
	defaultVhostMaxRequestBodyBytes int64 = 64 * 1024 * 1024
	maxVhostMaxRequestBodyBytes     int64 = 2 * 1024 * 1024 * 1024

	defaultVhostSlowRequestTraceDepth = 30
	maxVhostSlowRequestTimeoutSec     = 86400
	maxVhostSlowRequestTraceDepth     = 200
	maxVhostPHPPoolSettingsBytes      = 4096
	maxVhostPHPPoolSettingsLineBytes  = 512
	maxVhostPHPPoolMaxChildren        = 1024
	maxVhostPHPPoolMaxRequests        = 100000
	maxVhostPHPPoolRLimitFiles        = 1048576
)

type vhostPreparedConfig struct {
	cfg       VhostConfigFile
	raw       string
	etag      string
	versionID int64
}

type VhostRuntimeStatus struct {
	Degraded  bool   `json:"degraded"`
	LastError string `json:"last_error,omitempty"`
}

type vhostStartupConfigError struct {
	path string
	err  error
}

func (e vhostStartupConfigError) Error() string {
	return fmt.Sprintf("invalid Runtime Apps config (%s): %v", e.path, e.err)
}

func (e vhostStartupConfigError) Unwrap() error {
	return e.err
}

type vhostRuntime struct {
	mu            sync.RWMutex
	configPath    string
	raw           string
	etag          string
	versionID     int64
	cfg           VhostConfigFile
	loadError     string
	rollbackMax   int
	rollbackStack []proxyRollbackEntry
}

var (
	vhostRuntimeMu sync.RWMutex
	vhostRt        *vhostRuntime
)

func InitVhostRuntime(path string, rollbackMax int) error {
	cfgPath := strings.TrimSpace(path)
	if cfgPath == "" {
		cfgPath = "data/php-fpm/vhosts.json"
	}
	if store := getLogsStatsStore(); store != nil {
		cfg, rec, found, err := store.loadActiveVhostConfig()
		if err != nil {
			return fmt.Errorf("read Runtime Apps config db: %w", err)
		}
		if found {
			prepared, err := prepareVhostConfigRawWithInventories(mustJSON(cfg), currentPHPRuntimeInventoryConfig(), currentPSGIRuntimeInventoryConfig())
			if err != nil {
				return fmt.Errorf("read Runtime Apps config db: %w", err)
			}
			prepared.etag = rec.ETag
			prepared.versionID = rec.VersionID
			rt := newVhostRuntime(cfgPath, prepared.raw, prepared.cfg, "", rollbackMax)
			rt.etag = prepared.etag
			rt.versionID = prepared.versionID
			setVhostRuntime(rt)
			if err := WarnRuntimeStartFailure("materialize php runtime config", RefreshPHPRuntimeMaterialization()); err != nil {
				return fmt.Errorf("materialize php runtime config: %w", err)
			}
			if err := WarnRuntimeStartFailure("reconcile php runtime supervisor", ReconcilePHPRuntimeSupervisor()); err != nil {
				return fmt.Errorf("reconcile php runtime supervisor: %w", err)
			}
			if err := WarnRuntimeStartFailure("materialize psgi runtime config", RefreshPSGIRuntimeMaterialization()); err != nil {
				return fmt.Errorf("materialize psgi runtime config: %w", err)
			}
			if err := WarnRuntimeStartFailure("reconcile psgi runtime supervisor", ReconcilePSGIRuntimeSupervisor()); err != nil {
				return fmt.Errorf("reconcile psgi runtime supervisor: %w", err)
			}
			if err := WarnRuntimeStartFailure("reconcile daemon runtime supervisor", reconcileDaemonRuntimeSupervisorWithConfig(prepared.cfg)); err != nil {
				return fmt.Errorf("reconcile daemon runtime supervisor: %w", err)
			}
			return nil
		}
		return fmt.Errorf("normalized Runtime Apps config missing in db; run make db-import before removing seed files")
	}
	rawBytes, _, err := readFileMaybe(cfgPath)
	if err != nil {
		return fmt.Errorf("read Runtime Apps config (%s): %w", cfgPath, err)
	}
	raw := string(rawBytes)
	if strings.TrimSpace(raw) == "" {
		raw = defaultVhostConfigRaw
	}
	prepared, err := prepareVhostConfigRawWithInventories(raw, currentPHPRuntimeInventoryConfig(), currentPSGIRuntimeInventoryConfig())
	if err != nil {
		startupErr := vhostStartupConfigError{path: cfgPath, err: err}
		rt := newVhostRuntime(cfgPath, raw, VhostConfigFile{}, "invalid Runtime Apps config: "+err.Error(), rollbackMax)
		setVhostRuntime(rt)
		if err := WarnRuntimeStartFailure("materialize isolated php runtime config", refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), VhostConfigFile{})); err != nil {
			return fmt.Errorf("materialize isolated php runtime config: %w", err)
		}
		if err := WarnRuntimeStartFailure("reconcile isolated php runtime supervisor", ReconcilePHPRuntimeSupervisor()); err != nil {
			return fmt.Errorf("reconcile isolated php runtime supervisor: %w", err)
		}
		if err := WarnRuntimeStartFailure("materialize isolated psgi runtime config", refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), VhostConfigFile{})); err != nil {
			return fmt.Errorf("materialize isolated psgi runtime config: %w", err)
		}
		if err := WarnRuntimeStartFailure("reconcile isolated psgi runtime supervisor", ReconcilePSGIRuntimeSupervisor()); err != nil {
			return fmt.Errorf("reconcile isolated psgi runtime supervisor: %w", err)
		}
		if err := WarnRuntimeStartFailure("reconcile isolated daemon runtime supervisor", reconcileDaemonRuntimeSupervisorWithConfig(VhostConfigFile{})); err != nil {
			return fmt.Errorf("reconcile isolated daemon runtime supervisor: %w", err)
		}
		return startupErr
	}
	if store := getLogsStatsStore(); store != nil {
		rec, err := store.writeVhostConfigVersion("", prepared.cfg, configVersionSourceImport, "", "Runtime Apps file import", 0)
		if err != nil {
			return fmt.Errorf("import Runtime Apps config db: %w", err)
		}
		prepared.etag = rec.ETag
		prepared.versionID = rec.VersionID
	}
	rt := newVhostRuntime(cfgPath, prepared.raw, prepared.cfg, "", rollbackMax)
	rt.etag = prepared.etag
	rt.versionID = prepared.versionID
	setVhostRuntime(rt)
	if err := WarnRuntimeStartFailure("materialize php runtime config", RefreshPHPRuntimeMaterialization()); err != nil {
		return fmt.Errorf("materialize php runtime config: %w", err)
	}
	if err := WarnRuntimeStartFailure("reconcile php runtime supervisor", ReconcilePHPRuntimeSupervisor()); err != nil {
		return fmt.Errorf("reconcile php runtime supervisor: %w", err)
	}
	if err := WarnRuntimeStartFailure("materialize psgi runtime config", RefreshPSGIRuntimeMaterialization()); err != nil {
		return fmt.Errorf("materialize psgi runtime config: %w", err)
	}
	if err := WarnRuntimeStartFailure("reconcile psgi runtime supervisor", ReconcilePSGIRuntimeSupervisor()); err != nil {
		return fmt.Errorf("reconcile psgi runtime supervisor: %w", err)
	}
	if err := WarnRuntimeStartFailure("reconcile daemon runtime supervisor", reconcileDaemonRuntimeSupervisorWithConfig(prepared.cfg)); err != nil {
		return fmt.Errorf("reconcile daemon runtime supervisor: %w", err)
	}
	return nil
}

func newVhostRuntime(path string, raw string, cfg VhostConfigFile, loadError string, rollbackMax int) *vhostRuntime {
	return &vhostRuntime{
		configPath:    path,
		raw:           raw,
		etag:          bypassconf.ComputeETag([]byte(raw)),
		cfg:           cloneVhostConfigFile(cfg),
		loadError:     strings.TrimSpace(loadError),
		rollbackMax:   clampProxyRollbackMax(rollbackMax),
		rollbackStack: make([]proxyRollbackEntry, 0, clampProxyRollbackMax(rollbackMax)),
	}
}

func setVhostRuntime(rt *vhostRuntime) {
	vhostRuntimeMu.Lock()
	vhostRt = rt
	vhostRuntimeMu.Unlock()
}

func IsVhostStartupConfigError(err error) bool {
	var target vhostStartupConfigError
	return errors.As(err, &target)
}

func vhostRuntimeInstance() *vhostRuntime {
	vhostRuntimeMu.RLock()
	defer vhostRuntimeMu.RUnlock()
	return vhostRt
}

func VhostConfigSnapshot() (raw string, etag string, cfg VhostConfigFile, rollbackDepth int) {
	rt := vhostRuntimeInstance()
	if rt == nil {
		return defaultVhostConfigRaw, bypassconf.ComputeETag([]byte(defaultVhostConfigRaw)), VhostConfigFile{}, 0
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.raw, rt.etag, cloneVhostConfigFile(rt.cfg), len(rt.rollbackStack)
}

func VhostRuntimeStatusSnapshot() VhostRuntimeStatus {
	rt := vhostRuntimeInstance()
	if rt == nil {
		return VhostRuntimeStatus{}
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	lastErr := strings.TrimSpace(rt.loadError)
	return VhostRuntimeStatus{
		Degraded:  lastErr != "",
		LastError: lastErr,
	}
}

func ValidateVhostConfigRaw(raw string) (VhostConfigFile, error) {
	return ValidateVhostConfigRawWithInventories(raw, currentPHPRuntimeInventoryConfig(), currentPSGIRuntimeInventoryConfig())
}

func ValidateVhostConfigRawWithInventory(raw string, inventory PHPRuntimeInventoryFile) (VhostConfigFile, error) {
	return ValidateVhostConfigRawWithInventories(raw, inventory, currentPSGIRuntimeInventoryConfig())
}

func ValidateVhostConfigRawWithInventories(raw string, phpInventory PHPRuntimeInventoryFile, psgiInventory PSGIRuntimeInventoryFile) (VhostConfigFile, error) {
	prepared, err := prepareVhostConfigRawWithInventories(raw, phpInventory, psgiInventory)
	if err != nil {
		return VhostConfigFile{}, err
	}
	return cloneVhostConfigFile(prepared.cfg), nil
}

// validateVhostProcessNames rejects PSGI apps, or daemon apps, whose names
// differ only in case: their process is named after the name in lower case, so
// only one of them would run. It is checked when a configuration is saved and
// not when it is loaded, so that the Gateway still starts with one that was
// saved before.
func validateVhostProcessNames(cfg VhostConfigFile) error {
	seen := make(map[[2]string]string, len(cfg.Vhosts))
	for i, vhost := range cfg.Vhosts {
		if vhost.Mode != "psgi" && vhost.Mode != "daemon" {
			continue
		}
		key := [2]string{vhost.Mode, normalizeConfigToken(vhost.Name)}
		if first, exists := seen[key]; exists {
			return fmt.Errorf("vhosts[%d].name duplicates %q: the name differs only in case", i, first)
		}
		seen[key] = vhost.Name
	}
	return nil
}

func validatePSGIVhostRuntimePreflight(cfg VhostConfigFile, psgiInventory PSGIRuntimeInventoryFile) error {
	materialized, _, err := buildPSGIRuntimeMaterializations(psgiInventory, cfg)
	if err != nil {
		return err
	}
	processIDs := make([]string, 0, len(materialized))
	for processID := range materialized {
		processIDs = append(processIDs, processID)
	}
	sort.Strings(processIDs)
	for _, processID := range processIDs {
		mat := materialized[processID]
		identity, err := resolvePSGIRuntimeIdentity(mat)
		if err != nil {
			return err
		}
		if err := validatePSGIApplicationPaths(mat, identity); err != nil {
			return err
		}
	}
	return nil
}

func ApplyVhostConfigRaw(ifMatch string, raw string) (string, VhostConfigFile, error) {
	return applyVhostConfigRaw(ifMatch, raw, "")
}

func applyVhostConfigRaw(ifMatch string, raw string, actor string) (string, VhostConfigFile, error) {
	rt := vhostRuntimeInstance()
	if rt == nil {
		return "", VhostConfigFile{}, fmt.Errorf("vhost runtime is not initialized")
	}
	prepared, err := prepareVhostConfigRawWithInventories(raw, currentPHPRuntimeInventoryConfig(), currentPSGIRuntimeInventoryConfig())
	if err != nil {
		return "", VhostConfigFile{}, err
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	syncEquivalentVhostDBVersionLocked(rt)
	if ifMatch = strings.TrimSpace(ifMatch); ifMatch != "" && ifMatch != rt.etag && !configVersionETagSameContent(ifMatch, rt.etag) {
		return "", VhostConfigFile{}, proxyRulesConflictError{CurrentETag: currentConfigVersionETag(vhostConfigDomain, rt.etag)}
	}

	prevRaw := rt.raw
	prevETag := rt.etag
	prevVersionID := rt.versionID
	prevCfg := cloneVhostConfigFile(rt.cfg)
	prevLoadError := rt.loadError
	if _, err := prepareProxyRulesRawWithSitesAndVhosts(currentProxyRawConfigRaw(), currentSiteConfig(), prepared.cfg); err != nil {
		return "", VhostConfigFile{}, err
	}
	if err := validateVhostProcessNames(prepared.cfg); err != nil {
		return "", VhostConfigFile{}, err
	}
	if err := validatePSGIVhostRuntimePreflight(prepared.cfg, currentPSGIRuntimeInventoryConfig()); err != nil {
		return "", VhostConfigFile{}, err
	}
	nextETag, nextVersionID, err := persistVhostConfigAuthoritative(rt.configPath, rt.etag, prepared, configVersionSourceApply, actor, 0)
	if err != nil {
		if errors.Is(err, errConfigVersionConflict) {
			return "", VhostConfigFile{}, proxyRulesConflictError{CurrentETag: currentConfigVersionETag(vhostConfigDomain, rt.etag)}
		}
		return "", VhostConfigFile{}, err
	}
	prepared.etag = nextETag
	prepared.versionID = nextVersionID
	rt.raw = prepared.raw
	rt.etag = prepared.etag
	rt.versionID = prepared.versionID
	rt.cfg = cloneVhostConfigFile(prepared.cfg)
	rt.loadError = ""
	if err := refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		return "", VhostConfigFile{}, err
	}
	if err := ReconcilePHPRuntimeSupervisor(); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		return "", VhostConfigFile{}, err
	}
	if err := refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		return "", VhostConfigFile{}, err
	}
	if err := ReconcilePSGIRuntimeSupervisor(); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		return "", VhostConfigFile{}, err
	}
	if err := reconcileDaemonRuntimeSupervisorWithConfig(prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		return "", VhostConfigFile{}, err
	}
	if err := reloadProxyRuntimeWithSitesAndVhosts(currentSiteConfig(), prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceRollback, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		return "", VhostConfigFile{}, err
	}
	rt.pushRollbackLocked(proxyRollbackEntry{
		Raw:       prevRaw,
		ETag:      prevETag,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
	return rt.etag, cloneVhostConfigFile(rt.cfg), nil
}

func RollbackVhostConfig() (string, VhostConfigFile, proxyRollbackEntry, error) {
	return rollbackVhostConfig("")
}

func rollbackVhostConfig(actor string) (string, VhostConfigFile, proxyRollbackEntry, error) {
	rt := vhostRuntimeInstance()
	if rt == nil {
		return "", VhostConfigFile{}, proxyRollbackEntry{}, fmt.Errorf("vhost runtime is not initialized")
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	if len(rt.rollbackStack) == 0 {
		return "", VhostConfigFile{}, proxyRollbackEntry{}, fmt.Errorf("no rollback snapshot")
	}
	entry := rt.rollbackStack[len(rt.rollbackStack)-1]
	rt.rollbackStack = rt.rollbackStack[:len(rt.rollbackStack)-1]

	prepared, err := prepareVhostConfigRawWithInventories(entry.Raw, currentPHPRuntimeInventoryConfig(), currentPSGIRuntimeInventoryConfig())
	if err != nil {
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	prevRaw := rt.raw
	prevETag := rt.etag
	prevVersionID := rt.versionID
	prevCfg := cloneVhostConfigFile(rt.cfg)
	prevLoadError := rt.loadError
	if _, err := prepareProxyRulesRawWithSitesAndVhosts(currentProxyRawConfigRaw(), currentSiteConfig(), prepared.cfg); err != nil {
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	if err := validateVhostProcessNames(prepared.cfg); err != nil {
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	restoredVersionID := int64(0)
	if store := getLogsStatsStore(); store != nil {
		if foundID, found, err := store.findConfigVersionIDByETag(vhostConfigDomain, entry.ETag); err == nil && found {
			restoredVersionID = foundID
		}
	}
	nextETag, nextVersionID, err := persistVhostConfigAuthoritative(rt.configPath, rt.etag, prepared, configVersionSourceRollback, actor, restoredVersionID)
	if err != nil {
		if errors.Is(err, errConfigVersionConflict) {
			return "", VhostConfigFile{}, proxyRollbackEntry{}, proxyRulesConflictError{CurrentETag: currentConfigVersionETag(vhostConfigDomain, rt.etag)}
		}
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	prepared.etag = nextETag
	prepared.versionID = nextVersionID

	rt.raw = prepared.raw
	rt.etag = prepared.etag
	rt.versionID = prepared.versionID
	rt.cfg = cloneVhostConfigFile(prepared.cfg)
	rt.loadError = ""
	if err := refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	if err := ReconcilePHPRuntimeSupervisor(); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	if err := refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	if err := ReconcilePSGIRuntimeSupervisor(); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	if err := reconcileDaemonRuntimeSupervisorWithConfig(prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	if err := reloadProxyRuntimeWithSitesAndVhosts(currentSiteConfig(), prepared.cfg); err != nil {
		rt.raw = prevRaw
		rt.etag = prevETag
		rt.versionID = prevVersionID
		rt.cfg = prevCfg
		rt.loadError = prevLoadError
		if restoredETag, restoredVersionID, restoreErr := persistVhostConfigAuthoritative(rt.configPath, prepared.etag, vhostPreparedConfig{raw: prevRaw, etag: prevETag, cfg: prevCfg}, configVersionSourceApply, actor, prevVersionID); restoreErr == nil {
			rt.etag = restoredETag
			rt.versionID = restoredVersionID
		}
		_ = refreshPHPRuntimeMaterializationWithConfig(currentPHPRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePHPRuntimeSupervisor()
		_ = refreshPSGIRuntimeMaterializationWithConfig(currentPSGIRuntimeInventoryConfig(), prevCfg)
		_ = ReconcilePSGIRuntimeSupervisor()
		_ = reconcileDaemonRuntimeSupervisorWithConfig(prevCfg)
		rt.pushRollbackLocked(entry)
		return "", VhostConfigFile{}, proxyRollbackEntry{}, err
	}
	return rt.etag, cloneVhostConfigFile(rt.cfg), entry, nil
}

func currentVhostConfig() VhostConfigFile {
	rt := vhostRuntimeInstance()
	if rt != nil {
		rt.mu.RLock()
		defer rt.mu.RUnlock()
		return cloneVhostConfigFile(rt.cfg)
	}
	return VhostConfigFile{}
}

func prepareVhostConfigRawWithInventory(raw string, inventory PHPRuntimeInventoryFile) (vhostPreparedConfig, error) {
	return prepareVhostConfigRawWithInventories(raw, inventory, currentPSGIRuntimeInventoryConfig())
}

func prepareVhostConfigRawWithInventories(raw string, phpInventory PHPRuntimeInventoryFile, psgiInventory PSGIRuntimeInventoryFile) (vhostPreparedConfig, error) {
	cfg, err := parseVhostConfigRaw(raw)
	if err != nil {
		return vhostPreparedConfig{}, err
	}
	if err := validateVhostConfigFileWithInventories(cfg, phpInventory, psgiInventory); err != nil {
		return vhostPreparedConfig{}, err
	}
	normalizedRaw := mustJSON(cfg)
	return vhostPreparedConfig{
		cfg:  cfg,
		raw:  normalizedRaw,
		etag: bypassconf.ComputeETag([]byte(normalizedRaw)),
	}, nil
}

func parseVhostConfigRaw(raw string) (VhostConfigFile, error) {
	var in VhostConfigFile
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return VhostConfigFile{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return VhostConfigFile{}, fmt.Errorf("invalid json")
	}
	if err := validateVhostRawModeFieldSeparation(in); err != nil {
		return VhostConfigFile{}, err
	}
	return normalizeVhostConfigFile(in), nil
}

func validateVhostRawModeFieldSeparation(in VhostConfigFile) error {
	for i, vhost := range in.Vhosts {
		field := fmt.Sprintf("vhosts[%d]", i)
		if strings.TrimSpace(vhost.Mode) == "" && strings.TrimSpace(vhost.RuntimeID) != "" {
			return fmt.Errorf("%s.runtime_id requires mode", field)
		}
		mode := normalizeVhostMode(vhost.Mode)
		if err := validateVhostRawPHPPoolSettings(vhost.PHPPoolSettings, mode, field+".php_fpm_pool_settings"); err != nil {
			return err
		}
		if mode == "daemon" {
			if vhost.Hostname != "" || vhost.ListenPort != 0 || vhost.DocumentRoot != "" || vhost.MaxRequestBodyBytes != 0 || strings.TrimSpace(vhost.PHPPoolSettings) != "" || vhost.OverrideFileName != "" || len(vhost.TryFiles) > 0 || len(vhost.RewriteRules) > 0 || len(vhost.AccessRules) > 0 || vhost.BasicAuth != nil || len(vhost.PHPValues) > 0 || len(vhost.PHPAdminValues) > 0 || vhost.PSGIFile != "" || vhost.Workers != 0 || vhost.MaxRequests != 0 || vhost.IncludeExtlib != nil || vhost.RuntimeID != "" || vhost.LinkedUpstreamName != "" {
				return fmt.Errorf("%s HTTP/PHP/PSGI listener fields are not allowed when mode=daemon", field)
			}
			continue
		}
		if vhost.Command != "" || len(vhost.Args) > 0 || vhost.WorkingDir != "" || vhost.RunUser != "" || vhost.RunGroup != "" || vhost.RestartPolicy != "" || vhost.GracefulStopSec != 0 || len(vhost.PersistentPaths) > 0 {
			return fmt.Errorf("%s command/args/working_dir/run_user/run_group/restart_policy/graceful_stop_sec/persistent_paths require mode=daemon", field)
		}
	}
	return nil
}

func normalizeVhostConfigFile(in VhostConfigFile) VhostConfigFile {
	out := VhostConfigFile{
		Vhosts: make([]VhostConfig, 0, len(in.Vhosts)),
	}
	linkedAliases := make(map[string]struct{}, len(in.Vhosts))
	usedGeneratedTargets := make(map[string]struct{}, len(in.Vhosts))
	for _, vhost := range in.Vhosts {
		vhost.Name = strings.TrimSpace(vhost.Name)
		vhost.Mode = normalizeVhostMode(vhost.Mode)
		vhost.Hostname = normalizeRuntimeListenHost(vhost.Hostname)
		vhost.DocumentRoot = strings.TrimSpace(filepath.Clean(strings.TrimSpace(vhost.DocumentRoot)))
		if vhost.MaxRequestBodyBytes == 0 {
			vhost.MaxRequestBodyBytes = defaultVhostMaxRequestBodyBytes
		}
		vhost.PHPPoolSettings = normalizeVhostPHPPoolSettings(vhost.PHPPoolSettings)
		vhost.OverrideFileName = ""
		vhost.TryFiles = normalizeVhostTryFiles(vhost.TryFiles)
		vhost.RewriteRules = normalizeVhostRewriteRules(vhost.RewriteRules)
		vhost.AccessRules = normalizeVhostAccessRules(vhost.AccessRules)
		vhost.BasicAuth = normalizeVhostBasicAuth(vhost.BasicAuth)
		vhost.PHPValues = normalizeVhostINIOverrides(vhost.PHPValues)
		vhost.PHPAdminValues = normalizeVhostINIOverrides(vhost.PHPAdminValues)
		vhost.AppRoot = normalizeOptionalLocalPath(vhost.AppRoot)
		vhost.PSGIFile = normalizeRelativeLocalPath(vhost.PSGIFile)
		vhost.Env = normalizeVhostEnv(vhost.Env)
		vhost.Command = normalizeRelativeLocalPath(vhost.Command)
		vhost.Args = normalizeVhostDaemonArgs(vhost.Args)
		vhost.WorkingDir = normalizeOptionalRelativeLocalPath(vhost.WorkingDir)
		vhost.RunUser = strings.TrimSpace(vhost.RunUser)
		vhost.RunGroup = strings.TrimSpace(vhost.RunGroup)
		if vhost.Mode == "daemon" {
			vhost.RestartPolicy = normalizeVhostDaemonRestartPolicy(vhost.RestartPolicy)
		} else {
			vhost.RestartPolicy = ""
		}
		vhost.PersistentPaths = normalizeVhostDaemonPersistentPaths(vhost.PersistentPaths)
		vhost.RuntimeID = normalizeConfigToken(vhost.RuntimeID)
		vhost.GeneratedTarget = normalizeConfigToken(vhost.GeneratedTarget)
		vhost.LinkedUpstreamName = normalizeConfigToken(vhost.LinkedUpstreamName)
		if vhost.LinkedUpstreamName != "" {
			linkedAliases[vhost.LinkedUpstreamName] = struct{}{}
		}
		if vhost.GeneratedTarget != "" {
			usedGeneratedTargets[vhost.GeneratedTarget] = struct{}{}
		}
		if vhost.Mode == "static" {
			vhost.RuntimeID = ""
		}
		if vhost.Mode == "daemon" {
			vhost.Hostname = ""
			vhost.ListenPort = 0
			vhost.DocumentRoot = ""
			vhost.MaxRequestBodyBytes = 0
			vhost.PHPPoolSettings = ""
			vhost.TryFiles = nil
			vhost.RewriteRules = nil
			vhost.AccessRules = nil
			vhost.BasicAuth = nil
			vhost.PHPValues = nil
			vhost.PHPAdminValues = nil
			vhost.PSGIFile = ""
			vhost.Workers = 0
			vhost.MaxRequests = 0
			vhost.IncludeExtlib = nil
			vhost.RuntimeID = ""
			vhost.LinkedUpstreamName = ""
		}
		if vhost.Mode == "psgi" {
			if vhost.Workers == 0 {
				vhost.Workers = 2
			}
			if vhost.MaxRequests == 0 {
				vhost.MaxRequests = 200
			}
			if vhost.IncludeExtlib == nil {
				include := true
				vhost.IncludeExtlib = &include
			}
		}
		out.Vhosts = append(out.Vhosts, vhost)
	}
	for i := range out.Vhosts {
		if out.Vhosts[i].GeneratedTarget != "" {
			continue
		}
		base := slugConfigToken(out.Vhosts[i].Name)
		if base == "" {
			base = "vhost-" + strconv.Itoa(i+1)
		}
		if _, exists := linkedAliases[base]; exists {
			base += generatedTargetConflictSuffix(out.Vhosts[i].Mode)
		}
		out.Vhosts[i].GeneratedTarget = uniqueGeneratedTarget(base, i+1, linkedAliases, usedGeneratedTargets)
		usedGeneratedTargets[out.Vhosts[i].GeneratedTarget] = struct{}{}
	}
	return out
}

func generatedTargetConflictSuffix(mode string) string {
	switch normalizeVhostMode(mode) {
	case "php-fpm":
		return "-php"
	case "psgi":
		return "-psgi"
	case "daemon":
		return "-daemon"
	case "static":
		return "-static"
	default:
		return "-vhost"
	}
}

func uniqueGeneratedTarget(base string, index int, linkedAliases map[string]struct{}, usedGeneratedTargets map[string]struct{}) string {
	base = normalizeConfigToken(base)
	if base == "" {
		base = "vhost-" + strconv.Itoa(index)
	}
	if !generatedTargetReserved(base, linkedAliases, usedGeneratedTargets) {
		return base
	}
	for suffix := 2; ; suffix++ {
		candidate := base + "-" + strconv.Itoa(suffix)
		if !generatedTargetReserved(candidate, linkedAliases, usedGeneratedTargets) {
			return candidate
		}
	}
}

func generatedTargetReserved(candidate string, linkedAliases map[string]struct{}, usedGeneratedTargets map[string]struct{}) bool {
	if _, exists := linkedAliases[candidate]; exists {
		return true
	}
	_, exists := usedGeneratedTargets[candidate]
	return exists
}

func validateVhostConfigFile(cfg VhostConfigFile, inventory PHPRuntimeInventoryFile) error {
	return validateVhostConfigFileWithInventories(cfg, inventory, currentPSGIRuntimeInventoryConfig())
}

func runtimeAvailabilitySuffix(message string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return ""
	}
	return ": " + message
}

func validateVhostConfigFileWithInventories(cfg VhostConfigFile, phpInventory PHPRuntimeInventoryFile, psgiInventory PSGIRuntimeInventoryFile) error {
	seenNames := make(map[string]struct{}, len(cfg.Vhosts))
	seenUpstreamAliases := make(map[string]struct{}, len(cfg.Vhosts)*2)
	seenListenPairs := make(map[string]struct{}, len(cfg.Vhosts))
	knownPHPRuntimes := make(map[string]PHPRuntimeRecord, len(phpInventory.Runtimes))
	for _, runtime := range phpInventory.Runtimes {
		knownPHPRuntimes[runtime.RuntimeID] = runtime
	}
	knownPSGIRuntimes := make(map[string]PSGIRuntimeRecord, len(psgiInventory.Runtimes))
	for _, runtime := range psgiInventory.Runtimes {
		knownPSGIRuntimes[runtime.RuntimeID] = runtime
	}
	for i, vhost := range cfg.Vhosts {
		field := fmt.Sprintf("vhosts[%d]", i)
		if vhost.Name == "" {
			return fmt.Errorf("%s.name is required", field)
		}
		if vhost.Mode == "psgi" && !runtimefiles.ValidDirectoryName(normalizeConfigToken(vhost.Name)) {
			return fmt.Errorf("%s.name must be a single directory name when mode=psgi", field)
		}
		if _, exists := seenNames[vhost.Name]; exists {
			return fmt.Errorf("%s.name duplicates %q", field, vhost.Name)
		}
		seenNames[vhost.Name] = struct{}{}
		switch vhost.Mode {
		case "static", "php-fpm", "psgi", "daemon":
		default:
			return fmt.Errorf("%s.mode must be one of: static, php-fpm, psgi, daemon", field)
		}
		if vhost.Mode != "daemon" {
			if err := validateRuntimeListenHost(vhost.Hostname, field+".hostname"); err != nil {
				return err
			}
			if vhost.ListenPort < 1 || vhost.ListenPort > 65535 {
				return fmt.Errorf("%s.listen_port must be between 1 and 65535", field)
			}
			pairKey := runtimeListenEndpoint(vhost.Hostname, vhost.ListenPort)
			if _, exists := seenListenPairs[pairKey]; exists {
				return fmt.Errorf("%s listen target duplicates %q", field, pairKey)
			}
			seenListenPairs[pairKey] = struct{}{}
			if vhost.DocumentRoot == "" || vhost.DocumentRoot == "." {
				return fmt.Errorf("%s.document_root is required", field)
			}
			if err := validateVhostRootPath(vhost.DocumentRoot); err != nil {
				return fmt.Errorf("%s.document_root: %w", field, err)
			}
			if vhost.MaxRequestBodyBytes < 0 {
				return fmt.Errorf("%s.max_request_body_bytes must not be negative", field)
			}
			if vhost.MaxRequestBodyBytes > maxVhostMaxRequestBodyBytes {
				return fmt.Errorf("%s.max_request_body_bytes must be <= %d", field, maxVhostMaxRequestBodyBytes)
			}
			if err := validateVhostTryFiles(vhost.TryFiles, field); err != nil {
				return err
			}
			if vhost.Mode != "psgi" && vhostTryFilesContainPSGI(vhost.TryFiles) {
				return fmt.Errorf("%s.try_files @psgi requires mode=psgi", field)
			}
			if err := validateVhostRewriteRules(vhost.RewriteRules, field); err != nil {
				return err
			}
			if err := validateVhostAccessRules(vhost.AccessRules, field); err != nil {
				return err
			}
			if err := validateVhostBasicAuth(vhost.BasicAuth, field+".basic_auth"); err != nil {
				return err
			}
		}
		if vhost.GeneratedTarget == "" {
			return fmt.Errorf("%s.generated_target is required", field)
		}
		if !isValidConfigToken(vhost.GeneratedTarget) {
			return fmt.Errorf("%s.generated_target must contain only [a-z0-9._-]", field)
		}
		if _, exists := seenUpstreamAliases[vhost.GeneratedTarget]; exists {
			return fmt.Errorf("%s.generated_target duplicates %q", field, vhost.GeneratedTarget)
		}
		seenUpstreamAliases[vhost.GeneratedTarget] = struct{}{}
		if vhost.LinkedUpstreamName != "" {
			if vhost.LinkedUpstreamName == vhost.GeneratedTarget {
				return fmt.Errorf("%s.linked_upstream_name must differ from generated_target", field)
			}
			if !isValidConfigToken(vhost.LinkedUpstreamName) {
				return fmt.Errorf("%s.linked_upstream_name must contain only [a-z0-9._-]", field)
			}
			if _, exists := seenUpstreamAliases[vhost.LinkedUpstreamName]; exists {
				return fmt.Errorf("%s.linked_upstream_name duplicates %q", field, vhost.LinkedUpstreamName)
			}
			seenUpstreamAliases[vhost.LinkedUpstreamName] = struct{}{}
		}
		if vhost.Mode == "php-fpm" {
			if vhost.RuntimeID == "" {
				return fmt.Errorf("%s.runtime_id is required when mode=php-fpm", field)
			}
			if !runtimefiles.ValidDirectoryName(vhost.RuntimeID) {
				return fmt.Errorf("%s.runtime_id must be a single directory name", field)
			}
			runtime, ok := knownPHPRuntimes[vhost.RuntimeID]
			if !ok {
				return fmt.Errorf("%s.runtime_id references unknown runtime %q", field, vhost.RuntimeID)
			}
			if !runtime.Available {
				return fmt.Errorf("%s.runtime_id references unavailable runtime %q%s", field, vhost.RuntimeID, runtimeAvailabilitySuffix(runtime.AvailabilityMessage))
			}
			if err := validateVhostINIOverrides(vhost.PHPValues, field+".php_value"); err != nil {
				return err
			}
			if err := validateVhostINIOverrides(vhost.PHPAdminValues, field+".php_admin_value"); err != nil {
				return err
			}
			if err := validateVhostPHPPoolSettings(vhost.PHPPoolSettings, field+".php_fpm_pool_settings"); err != nil {
				return err
			}
		}
		if vhost.Mode != "php-fpm" && vhost.PHPPoolSettings != "" {
			return fmt.Errorf("%s.php_fpm_pool_settings requires mode=php-fpm", field)
		}
		if vhost.Mode == "psgi" {
			if vhost.RuntimeID == "" {
				return fmt.Errorf("%s.runtime_id is required when mode=psgi", field)
			}
			runtime, ok := knownPSGIRuntimes[vhost.RuntimeID]
			if !ok {
				return fmt.Errorf("%s.runtime_id references unknown psgi runtime %q", field, vhost.RuntimeID)
			}
			if !runtime.Available {
				return fmt.Errorf("%s.runtime_id references unavailable psgi runtime %q%s", field, vhost.RuntimeID, runtimeAvailabilitySuffix(runtime.AvailabilityMessage))
			}
			if vhost.AppRoot == "" || vhost.AppRoot == "." {
				return fmt.Errorf("%s.app_root is required when mode=psgi", field)
			}
			if err := validateVhostRootPath(vhost.AppRoot); err != nil {
				return fmt.Errorf("%s.app_root: %w", field, err)
			}
			if vhost.PSGIFile == "" {
				return fmt.Errorf("%s.psgi_file is required when mode=psgi", field)
			}
			if err := validateVhostRelativePath(vhost.PSGIFile); err != nil {
				return fmt.Errorf("%s.psgi_file: %w", field, err)
			}
			if !strings.HasSuffix(strings.ToLower(vhost.PSGIFile), ".psgi") {
				return fmt.Errorf("%s.psgi_file must end with .psgi", field)
			}
			if vhost.Workers < 1 || vhost.Workers > 64 {
				return fmt.Errorf("%s.workers must be between 1 and 64", field)
			}
			if vhost.MaxRequests < 1 || vhost.MaxRequests > 100000 {
				return fmt.Errorf("%s.max_requests must be between 1 and 100000", field)
			}
			if len(vhost.PHPValues) > 0 || len(vhost.PHPAdminValues) > 0 {
				return fmt.Errorf("%s php_value/php_admin_value require mode=php-fpm", field)
			}
			if err := validateVhostEnv(vhost.Env, field+".env"); err != nil {
				return err
			}
		}
		if vhost.Mode == "static" && vhost.RuntimeID != "" {
			return fmt.Errorf("%s.runtime_id must be empty when mode=static", field)
		}
		if vhost.Mode == "static" && (len(vhost.PHPValues) > 0 || len(vhost.PHPAdminValues) > 0) {
			return fmt.Errorf("%s php_value/php_admin_value require mode=php-fpm", field)
		}
		if vhost.Mode == "daemon" {
			if vhost.AppRoot == "" || vhost.AppRoot == "." {
				return fmt.Errorf("%s.app_root is required when mode=daemon", field)
			}
			if err := validateVhostRootPath(vhost.AppRoot); err != nil {
				return fmt.Errorf("%s.app_root: %w", field, err)
			}
			if vhost.Command == "" {
				return fmt.Errorf("%s.command is required when mode=daemon", field)
			}
			if err := validateVhostRelativePath(vhost.Command); err != nil {
				return fmt.Errorf("%s.command: %w", field, err)
			}
			if vhost.WorkingDir != "" {
				if err := validateVhostRelativePath(vhost.WorkingDir); err != nil {
					return fmt.Errorf("%s.working_dir: %w", field, err)
				}
			}
			if vhost.RunUser != "" && !isValidRuntimePrincipalToken(vhost.RunUser) {
				return fmt.Errorf("%s.run_user must contain only [A-Za-z0-9._-]", field)
			}
			if vhost.RunGroup != "" && !isValidRuntimePrincipalToken(vhost.RunGroup) {
				return fmt.Errorf("%s.run_group must contain only [A-Za-z0-9._-]", field)
			}
			if err := validateVhostDaemonArgs(vhost.Args, field+".args"); err != nil {
				return err
			}
			if err := validateVhostEnv(vhost.Env, field+".env"); err != nil {
				return err
			}
			if err := validateVhostDaemonRestartPolicy(vhost.RestartPolicy, field+".restart_policy"); err != nil {
				return err
			}
			if err := validateVhostDaemonPersistentPaths(vhost.PersistentPaths, field+".persistent_paths"); err != nil {
				return err
			}
			if vhost.GracefulStopSec < 0 || vhost.GracefulStopSec > 60 {
				return fmt.Errorf("%s.graceful_stop_sec must be between 0 and 60", field)
			}
		}
		if vhost.Mode != "psgi" && vhost.Mode != "daemon" && (vhost.AppRoot != "" || vhost.PSGIFile != "" || vhost.Workers != 0 || vhost.MaxRequests != 0 || vhost.IncludeExtlib != nil || len(vhost.Env) > 0) {
			return fmt.Errorf("%s app_root/psgi_file/workers/max_requests/include_extlib/env require mode=psgi or mode=daemon", field)
		}
		if vhost.Mode != "daemon" && (vhost.Command != "" || len(vhost.Args) > 0 || vhost.WorkingDir != "" || vhost.RunUser != "" || vhost.RunGroup != "" || vhost.RestartPolicy != "" || vhost.GracefulStopSec != 0 || len(vhost.PersistentPaths) > 0) {
			return fmt.Errorf("%s command/args/working_dir/run_user/run_group/restart_policy/graceful_stop_sec/persistent_paths require mode=daemon", field)
		}
		if vhost.Mode == "daemon" && (vhost.Hostname != "" || vhost.ListenPort != 0 || vhost.DocumentRoot != "" || vhost.PHPPoolSettings != "" || len(vhost.TryFiles) > 0 || len(vhost.RewriteRules) > 0 || len(vhost.AccessRules) > 0 || vhost.BasicAuth != nil || len(vhost.PHPValues) > 0 || len(vhost.PHPAdminValues) > 0 || vhost.PSGIFile != "" || vhost.Workers != 0 || vhost.MaxRequests != 0 || vhost.IncludeExtlib != nil || vhost.RuntimeID != "" || vhost.LinkedUpstreamName != "") {
			return fmt.Errorf("%s HTTP/PHP/PSGI listener fields are not allowed when mode=daemon", field)
		}
	}
	return nil
}

func cloneVhostConfigFile(in VhostConfigFile) VhostConfigFile {
	out := VhostConfigFile{
		Vhosts: make([]VhostConfig, len(in.Vhosts)),
	}
	for i, vhost := range in.Vhosts {
		cp := vhost
		cp.TryFiles = append([]string(nil), vhost.TryFiles...)
		cp.RewriteRules = append([]VhostRewriteRule(nil), vhost.RewriteRules...)
		cp.AccessRules = cloneVhostAccessRules(vhost.AccessRules)
		cp.BasicAuth = cloneVhostBasicAuth(vhost.BasicAuth)
		cp.PHPValues = cloneStringMap(vhost.PHPValues)
		cp.PHPAdminValues = cloneStringMap(vhost.PHPAdminValues)
		cp.IncludeExtlib = cloneBoolPtr(vhost.IncludeExtlib)
		cp.Env = cloneStringMap(vhost.Env)
		cp.Args = append([]string(nil), vhost.Args...)
		cp.PersistentPaths = append([]string(nil), vhost.PersistentPaths...)
		out.Vhosts[i] = cp
	}
	return out
}

func countVhostsByMode(cfg VhostConfigFile, mode string) int {
	mode = normalizeVhostMode(mode)
	count := 0
	for _, vhost := range cfg.Vhosts {
		if normalizeVhostMode(vhost.Mode) == mode {
			count++
		}
	}
	return count
}

func persistVhostConfigAuthoritative(path string, expectedETag string, prepared vhostPreparedConfig, source string, actor string, restoredFromVersionID int64) (string, int64, error) {
	store, err := requireConfigDBStore()
	if err != nil {
		return "", 0, err
	}
	rec, err := store.writeVhostConfigVersion(expectedETag, prepared.cfg, source, actor, "Runtime Apps config update", restoredFromVersionID)
	if err != nil {
		return "", 0, err
	}
	return rec.ETag, rec.VersionID, nil
}

func syncEquivalentVhostDBVersionLocked(rt *vhostRuntime) {
	if rt == nil {
		return
	}
	store := getLogsStatsStore()
	if store == nil {
		return
	}
	rec, found, err := store.loadActiveConfigVersion(vhostConfigDomain)
	if err != nil || !found {
		return
	}
	if rec.ETag == "" || rec.ETag == rt.etag {
		return
	}
	if !configVersionETagSameContent(rec.ETag, rt.etag) {
		return
	}
	rt.etag = rec.ETag
	rt.versionID = rec.VersionID
}

func normalizeVhostMode(v string) string {
	x := strings.ToLower(strings.TrimSpace(v))
	if x == "" {
		return "static"
	}
	return x
}

type phpFPMPoolSetting struct {
	Name  string
	Value string
}

type phpFPMPoolSettings struct {
	Directives []phpFPMPoolSetting
	byName     map[string]string
}

func (s phpFPMPoolSettings) has(name string) bool {
	_, ok := s.byName[name]
	return ok
}

func (s phpFPMPoolSettings) value(name string) (string, bool) {
	value, ok := s.byName[name]
	return value, ok
}

func (s phpFPMPoolSettings) slowLogEnabled() bool {
	value, ok := s.value("request_slowlog_timeout")
	if !ok {
		return false
	}
	seconds, ok := parseVhostPHPPoolDurationSeconds(value)
	return ok && seconds > 0
}

var allowedVhostPHPPoolSettings = map[string]struct{}{
	"pm.max_children":                          {},
	"pm.max_requests":                          {},
	"pm.process_idle_timeout":                  {},
	"request_terminate_timeout":                {},
	"request_terminate_timeout_track_finished": {},
	"request_slowlog_timeout":                  {},
	"request_slowlog_trace_depth":              {},
	"security.limit_extensions":                {},
	"catch_workers_output":                     {},
	"decorate_workers_output":                  {},
	"rlimit_files":                             {},
}

func normalizeVhostPHPPoolSettings(in string) string {
	if strings.TrimSpace(in) == "" {
		return ""
	}
	var out []string
	in = strings.ReplaceAll(in, "\r\n", "\n")
	in = strings.ReplaceAll(in, "\r", "\n")
	for _, line := range strings.Split(in, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, "="); idx >= 0 {
			name := strings.ToLower(strings.TrimSpace(line[:idx]))
			value := strings.TrimSpace(line[idx+1:])
			line = name + " = " + value
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func validateVhostRawPHPPoolSettings(in string, mode string, field string) error {
	if strings.TrimSpace(in) == "" {
		return nil
	}
	if normalizeVhostMode(mode) != "php-fpm" {
		return fmt.Errorf("%s requires mode=php-fpm", field)
	}
	return nil
}

func validateVhostPHPPoolSettings(in string, field string) error {
	_, err := parseVhostPHPPoolSettings(in, field)
	return err
}

func parseVhostPHPPoolSettings(in string, field string) (phpFPMPoolSettings, error) {
	in = normalizeVhostPHPPoolSettings(in)
	if in == "" {
		return phpFPMPoolSettings{byName: map[string]string{}}, nil
	}
	if len(in) > maxVhostPHPPoolSettingsBytes {
		return phpFPMPoolSettings{}, fmt.Errorf("%s must be <= %d bytes", field, maxVhostPHPPoolSettingsBytes)
	}
	settings := phpFPMPoolSettings{
		Directives: []phpFPMPoolSetting{},
		byName:     map[string]string{},
	}
	for i, line := range strings.Split(in, "\n") {
		lineField := fmt.Sprintf("%s line %d", field, i+1)
		if len(line) > maxVhostPHPPoolSettingsLineBytes {
			return phpFPMPoolSettings{}, fmt.Errorf("%s must be <= %d bytes", lineField, maxVhostPHPPoolSettingsLineBytes)
		}
		idx := strings.Index(line, "=")
		if idx < 0 {
			return phpFPMPoolSettings{}, fmt.Errorf("%s must be directive = value", lineField)
		}
		name := strings.ToLower(strings.TrimSpace(line[:idx]))
		value := strings.TrimSpace(line[idx+1:])
		if name == "" || value == "" {
			return phpFPMPoolSettings{}, fmt.Errorf("%s must be directive = value", lineField)
		}
		if !isValidVhostPHPPoolDirectiveName(name) {
			return phpFPMPoolSettings{}, fmt.Errorf("%s directive %q is invalid", lineField, name)
		}
		if _, ok := allowedVhostPHPPoolSettings[name]; !ok {
			return phpFPMPoolSettings{}, fmt.Errorf("%s directive %q is not allowed", lineField, name)
		}
		if _, exists := settings.byName[name]; exists {
			return phpFPMPoolSettings{}, fmt.Errorf("%s directive %q is duplicated", lineField, name)
		}
		if err := validateVhostPHPPoolSettingValue(name, value, lineField); err != nil {
			return phpFPMPoolSettings{}, err
		}
		settings.Directives = append(settings.Directives, phpFPMPoolSetting{Name: name, Value: value})
		settings.byName[name] = value
	}
	if settings.slowLogEnabled() && !settings.has("request_slowlog_trace_depth") {
		settings.Directives = append(settings.Directives, phpFPMPoolSetting{
			Name:  "request_slowlog_trace_depth",
			Value: strconv.Itoa(defaultVhostSlowRequestTraceDepth),
		})
		settings.byName["request_slowlog_trace_depth"] = strconv.Itoa(defaultVhostSlowRequestTraceDepth)
	}
	return settings, nil
}

func isValidVhostPHPPoolDirectiveName(name string) bool {
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '.', r == '_':
		default:
			return false
		}
	}
	return true
}

func validateVhostPHPPoolSettingValue(name string, value string, field string) error {
	switch name {
	case "pm.max_children":
		return validateVhostPHPPoolInt(value, 1, maxVhostPHPPoolMaxChildren, field)
	case "pm.max_requests":
		return validateVhostPHPPoolInt(value, 0, maxVhostPHPPoolMaxRequests, field)
	case "pm.process_idle_timeout":
		seconds, ok := parseVhostPHPPoolDurationSeconds(value)
		if !ok || seconds < 1 || seconds > maxVhostSlowRequestTimeoutSec {
			return fmt.Errorf("%s must be a duration between 1s and %ds", field, maxVhostSlowRequestTimeoutSec)
		}
	case "request_terminate_timeout":
		seconds, ok := parseVhostPHPPoolDurationSeconds(value)
		if !ok || seconds < 0 || seconds > maxVhostSlowRequestTimeoutSec {
			return fmt.Errorf("%s must be a duration between 0s and %ds", field, maxVhostSlowRequestTimeoutSec)
		}
	case "request_terminate_timeout_track_finished", "catch_workers_output", "decorate_workers_output":
		if !isVhostPHPPoolBool(value) {
			return fmt.Errorf("%s must be a boolean", field)
		}
	case "request_slowlog_timeout":
		seconds, ok := parseVhostPHPPoolDurationSeconds(value)
		if !ok || seconds < 0 || seconds > maxVhostSlowRequestTimeoutSec {
			return fmt.Errorf("%s must be a duration between 0s and %ds", field, maxVhostSlowRequestTimeoutSec)
		}
	case "request_slowlog_trace_depth":
		return validateVhostPHPPoolInt(value, 1, maxVhostSlowRequestTraceDepth, field)
	case "security.limit_extensions":
		if err := validateVhostPHPPoolSecurityLimitExtensions(value); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	case "rlimit_files":
		return validateVhostPHPPoolInt(value, 0, maxVhostPHPPoolRLimitFiles, field)
	default:
		return fmt.Errorf("%s directive %q is not allowed", field, name)
	}
	return nil
}

func validateVhostPHPPoolInt(value string, min int, max int, field string) error {
	if value == "" {
		return fmt.Errorf("%s must be an integer", field)
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return fmt.Errorf("%s must be an integer", field)
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < min || n > max {
		return fmt.Errorf("%s must be between %d and %d", field, min, max)
	}
	return nil
}

func parseVhostPHPPoolDurationSeconds(value string) (int64, bool) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return 0, false
	}
	unit := int64(1)
	last := value[len(value)-1]
	if last < '0' || last > '9' {
		switch last {
		case 's':
			unit = 1
		case 'm':
			unit = 60
		case 'h':
			unit = 3600
		case 'd':
			unit = 86400
		default:
			return 0, false
		}
		value = strings.TrimSpace(value[:len(value)-1])
	}
	if value == "" {
		return 0, false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n > maxVhostSlowRequestTimeoutSec {
		return 0, false
	}
	if n > maxVhostSlowRequestTimeoutSec/unit {
		return 0, false
	}
	return n * unit, true
}

func isVhostPHPPoolBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "0", "yes", "no", "true", "false", "on", "off":
		return true
	default:
		return false
	}
}

func validateVhostPHPPoolSecurityLimitExtensions(value string) error {
	parts := strings.Fields(value)
	if len(parts) == 0 || len(parts) > 16 {
		return fmt.Errorf("must contain 1 to 16 extensions")
	}
	for _, part := range parts {
		if len(part) < 2 || len(part) > 32 || !strings.HasPrefix(part, ".") {
			return fmt.Errorf("extension %q must start with . and be <= 32 bytes", part)
		}
		for _, r := range part[1:] {
			switch {
			case r >= 'a' && r <= 'z':
			case r >= 'A' && r <= 'Z':
			case r >= '0' && r <= '9':
			case r == '_', r == '-':
			default:
				return fmt.Errorf("extension %q contains an invalid character", part)
			}
		}
	}
	return nil
}

func normalizeRuntimeListenHost(value string) string {
	host := strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		if addr, err := netip.ParseAddr(inner); err == nil {
			return addr.String()
		}
		return inner
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String()
	}
	return host
}

func validateRuntimeListenHost(host string, field string) error {
	host = normalizeRuntimeListenHost(host)
	if host == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.Contains(host, "://") || strings.Contains(host, "/") || strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("%s must not include scheme, path, or whitespace", field)
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return fmt.Errorf("%s must not include a port", field)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if strings.Contains(host, ":") {
		return fmt.Errorf("%s must be a hostname or IP address without a port", field)
	}
	return nil
}

func runtimeListenEndpoint(host string, port int) string {
	return net.JoinHostPort(normalizeRuntimeListenHost(host), strconv.Itoa(port))
}

func normalizeVhostTryFiles(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, entry := range in {
		next := strings.TrimSpace(entry)
		if next == "" {
			continue
		}
		if _, ok := seen[next]; ok {
			continue
		}
		seen[next] = struct{}{}
		out = append(out, next)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateVhostTryFiles(tryFiles []string, field string) error {
	for i, entry := range tryFiles {
		if entry == "" {
			return fmt.Errorf("%s.try_files[%d] must not be empty", field, i)
		}
		if strings.ContainsAny(entry, "\r\n") {
			return fmt.Errorf("%s.try_files[%d] must be a single line", field, i)
		}
		if entry == "@psgi" {
			continue
		}
		if strings.HasPrefix(entry, "$uri") || strings.HasPrefix(entry, "/") {
			continue
		}
		return fmt.Errorf("%s.try_files[%d] must start with $uri or /, or be @psgi", field, i)
	}
	return nil
}

func vhostTryFilesContainPSGI(tryFiles []string) bool {
	for _, entry := range tryFiles {
		if strings.TrimSpace(entry) == "@psgi" {
			return true
		}
	}
	return false
}

func normalizeVhostRewriteRules(in []VhostRewriteRule) []VhostRewriteRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]VhostRewriteRule, 0, len(in))
	for _, rule := range in {
		next := VhostRewriteRule{
			Pattern:       strings.TrimSpace(rule.Pattern),
			Replacement:   strings.TrimSpace(rule.Replacement),
			Flag:          normalizeVhostRewriteFlag(rule.Flag),
			PreserveQuery: rule.PreserveQuery,
		}
		if next.Pattern == "" && next.Replacement == "" && next.Flag == "" && !next.PreserveQuery {
			continue
		}
		out = append(out, next)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeVhostRewriteFlag(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "break":
		return "break"
	case "last", "redirect", "permanent":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func validateVhostRewriteRules(rules []VhostRewriteRule, field string) error {
	for i, rule := range rules {
		ruleField := fmt.Sprintf("%s.rewrite_rules[%d]", field, i)
		if rule.Pattern == "" {
			return fmt.Errorf("%s.pattern is required", ruleField)
		}
		if strings.ContainsAny(rule.Pattern, "\r\n") {
			return fmt.Errorf("%s.pattern must be a single line", ruleField)
		}
		compiled, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return fmt.Errorf("%s.pattern: %w", ruleField, err)
		}
		rules[i].compiled = compiled
		if strings.ContainsAny(rule.Replacement, "\r\n") {
			return fmt.Errorf("%s.replacement must be a single line", ruleField)
		}
		switch rule.Flag {
		case "break", "last", "redirect", "permanent":
		default:
			return fmt.Errorf("%s.flag must be one of: break, last, redirect, permanent", ruleField)
		}
	}
	return nil
}

func normalizeVhostAccessRules(in []VhostAccessRule) []VhostAccessRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]VhostAccessRule, 0, len(in))
	for _, rule := range in {
		next := VhostAccessRule{
			PathPattern: normalizeVhostRequestPath(strings.TrimSpace(rule.PathPattern)),
			Action:      normalizeVhostAccessAction(rule.Action),
			CIDRs:       normalizeCIDRStrings(rule.CIDRs),
			BasicAuth:   normalizeVhostBasicAuth(rule.BasicAuth),
		}
		if strings.TrimSpace(rule.PathPattern) == "" {
			next.PathPattern = ""
		}
		if next.PathPattern == "" && next.Action == "" && len(next.CIDRs) == 0 && next.BasicAuth == nil {
			continue
		}
		out = append(out, next)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeVhostAccessAction(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func validateVhostAccessRules(rules []VhostAccessRule, field string) error {
	for i, rule := range rules {
		ruleField := fmt.Sprintf("%s.access_rules[%d]", field, i)
		if rule.PathPattern == "" {
			return fmt.Errorf("%s.path_pattern is required", ruleField)
		}
		if !strings.HasPrefix(rule.PathPattern, "/") {
			return fmt.Errorf("%s.path_pattern must start with '/'", ruleField)
		}
		if strings.ContainsAny(rule.PathPattern, "\r\n") {
			return fmt.Errorf("%s.path_pattern must be a single line", ruleField)
		}
		switch rule.Action {
		case "allow", "deny":
		default:
			return fmt.Errorf("%s.action must be one of: allow, deny", ruleField)
		}
		for j, cidr := range rule.CIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("%s.cidrs[%d]: %w", ruleField, j, err)
			}
		}
		if rule.Action == "deny" && rule.BasicAuth != nil {
			return fmt.Errorf("%s.basic_auth cannot be combined with action=deny", ruleField)
		}
		if err := validateVhostBasicAuth(rule.BasicAuth, ruleField+".basic_auth"); err != nil {
			return err
		}
	}
	return nil
}

func normalizeVhostBasicAuth(in *VhostBasicAuth) *VhostBasicAuth {
	if in == nil {
		return nil
	}
	out := &VhostBasicAuth{
		Realm: strings.TrimSpace(in.Realm),
		Users: make([]VhostBasicAuthUser, 0, len(in.Users)),
	}
	if out.Realm == "" {
		out.Realm = "Restricted"
	}
	for _, user := range in.Users {
		next := VhostBasicAuthUser{
			Username:     strings.TrimSpace(user.Username),
			PasswordHash: strings.TrimSpace(user.PasswordHash),
		}
		if next.Username == "" && next.PasswordHash == "" {
			continue
		}
		out.Users = append(out.Users, next)
	}
	if len(out.Users) == 0 {
		return nil
	}
	return out
}

func validateVhostBasicAuth(in *VhostBasicAuth, field string) error {
	if in == nil {
		return nil
	}
	if strings.ContainsAny(in.Realm, "\r\n") {
		return fmt.Errorf("%s.realm must be a single line", field)
	}
	if len(in.Users) == 0 {
		return fmt.Errorf("%s.users must not be empty", field)
	}
	seenUsers := make(map[string]struct{}, len(in.Users))
	for i, user := range in.Users {
		userField := fmt.Sprintf("%s.users[%d]", field, i)
		if user.Username == "" {
			return fmt.Errorf("%s.username is required", userField)
		}
		if strings.ContainsAny(user.Username, ":\r\n") {
			return fmt.Errorf("%s.username must not contain ':' or newlines", userField)
		}
		if _, exists := seenUsers[user.Username]; exists {
			return fmt.Errorf("%s.username duplicates %q", userField, user.Username)
		}
		seenUsers[user.Username] = struct{}{}
		if user.PasswordHash == "" {
			return fmt.Errorf("%s.password_hash is required", userField)
		}
		if _, err := bcrypt.Cost([]byte(user.PasswordHash)); err != nil {
			return fmt.Errorf("%s.password_hash must be a valid bcrypt hash", userField)
		}
	}
	return nil
}

func normalizeVhostINIOverrides(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		nextKey := strings.TrimSpace(key)
		nextValue := strings.TrimSpace(value)
		if nextKey == "" {
			continue
		}
		out[nextKey] = nextValue
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateVhostINIOverrides(in map[string]string, field string) error {
	for key, value := range in {
		if key == "" {
			return fmt.Errorf("%s contains an empty key", field)
		}
		if strings.ContainsAny(key, "[]=\r\n") {
			return fmt.Errorf("%s[%q] has an invalid key", field, key)
		}
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("%s[%q] must be a single line", field, key)
		}
	}
	return nil
}

func normalizeOptionalLocalPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = filepath.Clean(value)
	if value == "." {
		return ""
	}
	return value
}

func normalizeRelativeLocalPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = filepath.ToSlash(filepath.Clean(value))
	if value == "." {
		return ""
	}
	return value
}

func normalizeOptionalRelativeLocalPath(value string) string {
	value = normalizeRelativeLocalPath(value)
	if value == "." {
		return ""
	}
	return value
}

func validateVhostRootPath(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("is required")
	}
	if strings.Contains(value, "\x00") {
		return fmt.Errorf("must not contain NUL bytes")
	}
	cleaned := filepath.Clean(value)
	if cleaned == "." || cleaned == ".." {
		return fmt.Errorf("must not be the current or parent directory")
	}
	for _, part := range strings.Split(filepath.ToSlash(cleaned), "/") {
		if part == ".." {
			return fmt.Errorf("must not contain '..' path segments")
		}
	}
	if filepath.IsAbs(cleaned) && vhostRootPathIsSensitive(cleaned) {
		return fmt.Errorf("must not point to a system directory")
	}
	return nil
}

func vhostRootPathIsSensitive(value string) bool {
	cleaned := filepath.ToSlash(filepath.Clean(value))
	for _, root := range []string{"/", "/bin", "/boot", "/dev", "/etc", "/proc", "/root", "/run", "/sbin", "/sys"} {
		if cleaned == root || strings.HasPrefix(cleaned, root+"/") {
			return true
		}
	}
	return false
}

func validateVhostRelativePath(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("is required")
	}
	if filepath.IsAbs(value) || strings.HasPrefix(value, "/") {
		return fmt.Errorf("must be relative")
	}
	for _, part := range strings.Split(filepath.ToSlash(value), "/") {
		switch part {
		case "", ".", "..":
			return fmt.Errorf("must not contain empty, '.', or '..' path segments")
		}
	}
	return nil
}

func normalizeVhostDaemonArgs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, value := range in {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateVhostDaemonArgs(in []string, field string) error {
	if len(in) > 128 {
		return fmt.Errorf("%s must contain at most 128 entries", field)
	}
	for i, value := range in {
		if strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%s[%d] must be a single line without NUL", field, i)
		}
		if len(value) > 4096 {
			return fmt.Errorf("%s[%d] is too long", field, i)
		}
	}
	return nil
}

func normalizeVhostDaemonRestartPolicy(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "", "on-failure":
		return "on-failure"
	case "none", "always":
		return value
	default:
		return value
	}
}

func validateVhostDaemonRestartPolicy(value string, field string) error {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "none", "on-failure", "always":
		return nil
	default:
		return fmt.Errorf("%s must be one of: none, on-failure, always", field)
	}
}

func normalizeVhostDaemonPersistentPaths(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, value := range in {
		value = normalizeRelativeLocalPath(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func validateVhostDaemonPersistentPaths(in []string, field string) error {
	if len(in) > 64 {
		return fmt.Errorf("%s must contain at most 64 entries", field)
	}
	for i, value := range in {
		if err := validateVhostRelativePath(value); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}

func normalizeVhostEnv(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateVhostEnv(in map[string]string, field string) error {
	for key, value := range in {
		if key == "" {
			return fmt.Errorf("%s contains an empty key", field)
		}
		if !isValidVhostEnvName(key) {
			return fmt.Errorf("%s[%q] has an invalid name", field, key)
		}
		if strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%s[%q] must be a single line without NUL", field, key)
		}
	}
	return nil
}

func isValidVhostEnvName(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

func cloneVhostAccessRules(in []VhostAccessRule) []VhostAccessRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]VhostAccessRule, len(in))
	for i, rule := range in {
		out[i] = VhostAccessRule{
			PathPattern: rule.PathPattern,
			Action:      rule.Action,
			CIDRs:       append([]string(nil), rule.CIDRs...),
			BasicAuth:   cloneVhostBasicAuth(rule.BasicAuth),
		}
	}
	return out
}

func cloneVhostBasicAuth(in *VhostBasicAuth) *VhostBasicAuth {
	if in == nil {
		return nil
	}
	out := &VhostBasicAuth{
		Realm: in.Realm,
		Users: append([]VhostBasicAuthUser(nil), in.Users...),
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func cloneBoolPtr(in *bool) *bool {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

func normalizeCIDRStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, entry := range in {
		next := strings.TrimSpace(entry)
		if next == "" {
			continue
		}
		if _, ok := seen[next]; ok {
			continue
		}
		seen[next] = struct{}{}
		out = append(out, next)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeConfigToken(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func isValidConfigToken(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func slugConfigToken(v string) string {
	var b strings.Builder
	v = strings.ToLower(strings.TrimSpace(v))
	lastDash := false
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
			lastDash = false
		case r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case r == '.', r == '_', r == '-':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func (rt *vhostRuntime) pushRollbackLocked(entry proxyRollbackEntry) {
	if rt.rollbackMax <= 0 {
		rt.rollbackMax = clampProxyRollbackMax(rt.rollbackMax)
	}
	rt.rollbackStack = append(rt.rollbackStack, entry)
	if len(rt.rollbackStack) > rt.rollbackMax {
		rt.rollbackStack = append([]proxyRollbackEntry(nil), rt.rollbackStack[len(rt.rollbackStack)-rt.rollbackMax:]...)
	}
}
