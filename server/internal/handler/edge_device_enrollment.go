package handler

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"

	"tukuyomi/internal/appdeploybundle"
	"tukuyomi/internal/buildinfo"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/centertls"
	"tukuyomi/internal/config"
	"tukuyomi/internal/daemonruntime"
	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/remotestream"
	"tukuyomi/internal/runtimeartifactbundle"
	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafblocks"
	"tukuyomi/internal/wafexclusion"
)

const (
	edgeDeviceIdentityID                   = int64(1)
	edgeEnrollmentTokenMaxBytes            = 256
	edgeEnrollmentHTTPTimeout              = 10 * time.Second
	edgeRuntimeArtifactTimeout             = 10 * time.Minute
	edgeProxyRuleBundleMaxBytes            = edgeconfigsnapshot.MaxBytes
	edgeWAFRuleArtifactMaxBytes            = edgeartifactbundle.MaxCompressedBytes
	edgeAppDeployPackageTimeout            = 10 * time.Minute
	edgeDaemonLogArchiveMaxBytes           = 16 * 1024 * 1024
	edgeDaemonLogArchiveMaxUploadBodyBytes = edgeDaemonLogArchiveMaxBytes*2 + 64*1024
)

const (
	centerProtectedBootstrapActor        = "system:center-protected-bootstrap"
	centerProtectedUpstreamName          = "center"
	centerProtectedDefaultGatewayAPIPath = "/center-api"
	centerProtectedDefaultCenterAPIPath  = "/center-manage-api"
	centerProtectedDefaultCenterUIPath   = "/center-ui"
	centerDeviceAPIPathPrefix            = "/v1"
)

const (
	edgeEnrollmentStatusApproved     = "approved"
	edgeEnrollmentStatusArchived     = "archived"
	edgeEnrollmentStatusFailed       = "failed"
	edgeEnrollmentStatusLocal        = "local"
	edgeEnrollmentStatusPending      = "pending"
	edgeEnrollmentStatusProductShift = "product_changed"
	edgeEnrollmentStatusRevoked      = "revoked"
	edgeEnrollmentStatusUnconfigured = "unconfigured"

	edgeProxyLockReasonAuthDisabled    = "device_auth_disabled"
	edgeProxyLockReasonIdentityMissing = "identity_unconfigured"
	edgeProxyLockReasonNotApproved     = "device_not_approved"
	edgeProxyLockReasonStoreError      = "store_error"
	edgeProxyLockReasonStoreMissing    = "store_unavailable"
)

// edgeAppDeployScriptWaitDelay is how long the output of a deploy script is read
// after the script ended or was stopped. A child that keeps the output open does
// not hold up the status refresh longer than this.
var edgeAppDeployScriptWaitDelay = 5 * time.Second

var (
	edgeDeviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	edgeKeyIDPattern    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

	errEdgeDeviceIdentityNotFound               = errors.New("edge device identity not found")
	errEdgeCenterStatusResponseTooLarge         = errors.New("center status response exceeds the size limit")
	errEdgeRemoteSSHCenterSigningKeyUnavailable = errors.New("center remote ssh signing key unavailable")

	edgeDeviceStatusRefreshTriggerMu sync.RWMutex
	edgeDeviceStatusRefreshTrigger   chan struct{}
	edgeDeviceCenterRefreshMu        sync.Mutex

	edgeRuleArtifactUploadMu       sync.Mutex
	edgeRuleArtifactUploadRevision string

	edgeRuntimeAssignmentMu         sync.Mutex
	edgeRuntimeAssignmentActive     = map[string]struct{}{}
	edgeRuntimeApplyStatusMu        sync.RWMutex
	edgeRuntimeApplyStatuses        = map[string]edgeRuntimeApplyStatus{}
	edgeProxyRuleAssignmentMu       sync.Mutex
	edgeProxyRuleAssignmentActive   bool
	edgeProxyRuleApplyStatusMu      sync.RWMutex
	edgeProxyRuleApplyStatusCurrent *edgeProxyRuleApplyStatus
	edgeWAFRuleAssignmentMu         sync.Mutex
	edgeWAFRuleAssignmentActive     bool
	edgeWAFRuleApplyStatusMu        sync.RWMutex
	edgeWAFRuleApplyStatusCurrent   *edgeWAFRuleApplyStatus
	edgeAppDeployAssignmentMu       sync.Mutex
	edgeAppDeployAssignmentActive   = map[string]struct{}{}
	edgeAppDeployApplyStatusMu      sync.RWMutex
	edgeAppDeployApplyStatuses      = map[string]edgeAppDeployApplyStatus{}
)

type edgeDeviceIdentityRecord struct {
	DeviceID                   string
	KeyID                      string
	PrivateKeyPEM              string
	PublicKeyFingerprintSHA256 string
	EnrollmentStatus           string
	CenterURL                  string
	CenterProductID            string
	CenterStatusCheckedAtUnix  int64
	CenterStatusError          string
	ConfigSnapshotRevision     string
	ConfigSnapshotPushedAtUnix int64
	ConfigSnapshotError        string
	RuleArtifactRevision       string
	RuleArtifactPushedAtUnix   int64
	RuleArtifactError          string
	LastEnrollmentAtUnix       int64
	LastEnrollmentError        string
	CreatedAtUnix              int64
	UpdatedAtUnix              int64
}

type edgeDeviceAuthStatusResponse struct {
	StoreAvailable             bool   `json:"store_available"`
	EdgeEnabled                bool   `json:"edge_enabled"`
	DeviceAuthEnabled          bool   `json:"device_auth_enabled"`
	RequireDeviceApproval      bool   `json:"require_device_approval"`
	ProxyLocked                bool   `json:"proxy_locked"`
	ProxyLockReason            string `json:"proxy_lock_reason"`
	IdentityConfigured         bool   `json:"identity_configured"`
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	EnrollmentStatus           string `json:"enrollment_status"`
	CenterURL                  string `json:"center_url"`
	CenterURLRefused           bool   `json:"center_url_refused"`
	CenterProductID            string `json:"center_product_id"`
	CenterStatusCheckedAtUnix  int64  `json:"center_status_checked_at_unix"`
	CenterStatusError          string `json:"center_status_error"`
	ConfigSnapshotRevision     string `json:"config_snapshot_revision"`
	ConfigSnapshotPushedAtUnix int64  `json:"config_snapshot_pushed_at_unix"`
	ConfigSnapshotError        string `json:"config_snapshot_error"`
	RuleArtifactRevision       string `json:"rule_artifact_revision"`
	RuleArtifactPushedAtUnix   int64  `json:"rule_artifact_pushed_at_unix"`
	RuleArtifactError          string `json:"rule_artifact_error"`
	LastEnrollmentAtUnix       int64  `json:"last_enrollment_at_unix"`
	LastEnrollmentError        string `json:"last_enrollment_error"`
}

type edgeDeviceEnrollmentRequest struct {
	CenterURL       string `json:"center_url"`
	EnrollmentToken string `json:"enrollment_token"`
	DeviceID        string `json:"device_id"`
	KeyID           string `json:"key_id"`
}

type edgeRemoteSSHSigningKeyRefreshRequest struct {
	Confirm bool `json:"confirm"`
}

type CenterProtectedGatewayBootstrapOptions struct {
	CenterURL                string
	GatewayAPIBasePath       string
	CenterAPIBasePath        string
	CenterUIBasePath         string
	DeviceID                 string
	KeyID                    string
	CenterTLSCABundleFile    string
	CenterTLSServerName      string
	StatusRefreshIntervalSec int
	GatewayAdminExternalMode string
	MarkApproved             bool
}

type centerProtectedGatewayRouteConfig struct {
	GatewayAPIBasePath string
	CenterAPIBasePath  string
	CenterUIBasePath   string
}

type CenterProtectedGatewayBootstrapResult struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyPEM               string `json:"public_key_pem"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	CenterURL                  string `json:"center_url"`
	EnrollmentStatus           string `json:"enrollment_status"`
	AppConfigUpdated           bool   `json:"app_config_updated"`
}

type edgeDeviceEnrollmentWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyPEMB64            string `json:"public_key_pem_b64"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
}

type edgeDeviceStatusWireRequest struct {
	DeviceID                   string                     `json:"device_id"`
	KeyID                      string                     `json:"key_id"`
	PublicKeyFingerprintSHA256 string                     `json:"public_key_fingerprint_sha256"`
	Timestamp                  string                     `json:"timestamp"`
	Nonce                      string                     `json:"nonce"`
	RuntimeRole                string                     `json:"runtime_role,omitempty"`
	BuildVersion               string                     `json:"build_version,omitempty"`
	GoVersion                  string                     `json:"go_version,omitempty"`
	OS                         string                     `json:"os,omitempty"`
	Arch                       string                     `json:"arch,omitempty"`
	KernelVersion              string                     `json:"kernel_version,omitempty"`
	DistroID                   string                     `json:"distro_id,omitempty"`
	DistroIDLike               string                     `json:"distro_id_like,omitempty"`
	DistroVersion              string                     `json:"distro_version,omitempty"`
	RuntimeDeploymentSupported bool                       `json:"runtime_deployment_supported,omitempty"`
	RuntimeInventory           []edgeDeviceRuntimeSummary `json:"runtime_inventory,omitempty"`
	AppDeployCandidates        []edgeAppDeployCandidate   `json:"app_deploy_candidates,omitempty"`
	ProxyRuleApplyStatus       *edgeProxyRuleApplyStatus  `json:"proxy_rule_apply_status,omitempty"`
	WAFRuleApplyStatus         *edgeWAFRuleApplyStatus    `json:"waf_rule_apply_status,omitempty"`
	AppDeployApplyStatus       []edgeAppDeployApplyStatus `json:"app_deploy_apply_status,omitempty"`
	BodyHash                   string                     `json:"body_hash"`
	SignatureB64               string                     `json:"signature_b64"`
}

type edgeDeviceRuntimeSummary struct {
	RuntimeFamily       string   `json:"runtime_family"`
	RuntimeID           string   `json:"runtime_id"`
	DisplayName         string   `json:"display_name,omitempty"`
	DetectedVersion     string   `json:"detected_version,omitempty"`
	Source              string   `json:"source,omitempty"`
	Available           bool     `json:"available"`
	AvailabilityMessage string   `json:"availability_message,omitempty"`
	ModuleCount         int      `json:"module_count"`
	UsageReported       bool     `json:"usage_reported"`
	AppCount            int      `json:"app_count"`
	GeneratedTargets    []string `json:"generated_targets,omitempty"`
	ProcessRunning      bool     `json:"process_running"`
	ArtifactRevision    string   `json:"artifact_revision,omitempty"`
	ArtifactHash        string   `json:"artifact_hash,omitempty"`
	ApplyState          string   `json:"apply_state,omitempty"`
	ApplyError          string   `json:"apply_error,omitempty"`
}

type edgeGatewayPlatformMetadata struct {
	OS            string
	Arch          string
	KernelVersion string
	DistroID      string
	DistroIDLike  string
	DistroVersion string
}

type edgeDeviceConfigSnapshotWireRequest struct {
	DeviceID                   string          `json:"device_id"`
	KeyID                      string          `json:"key_id"`
	PublicKeyFingerprintSHA256 string          `json:"public_key_fingerprint_sha256"`
	Timestamp                  string          `json:"timestamp"`
	Nonce                      string          `json:"nonce"`
	ConfigRevision             string          `json:"config_revision"`
	PayloadHash                string          `json:"payload_hash"`
	BodyHash                   string          `json:"body_hash"`
	SignatureB64               string          `json:"signature_b64"`
	Snapshot                   json.RawMessage `json:"snapshot"`
}

type edgeRuleArtifactBundleWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	BundleRevision             string `json:"bundle_revision"`
	BundleHash                 string `json:"bundle_hash"`
	CompressedSize             int64  `json:"compressed_size"`
	UncompressedSize           int64  `json:"uncompressed_size"`
	FileCount                  int    `json:"file_count"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
	BundleB64                  string `json:"bundle_b64"`
}

type edgeRuntimeArtifactDownloadWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	RuntimeFamily              string `json:"runtime_family"`
	RuntimeID                  string `json:"runtime_id"`
	ArtifactRevision           string `json:"artifact_revision"`
	ArtifactHash               string `json:"artifact_hash"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
}

type edgeProxyRulesBundleDownloadWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	BundleRevision             string `json:"bundle_revision"`
	PayloadHash                string `json:"payload_hash"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
}

type edgeWAFRuleArtifactDownloadWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	BundleRevision             string `json:"bundle_revision"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
}

type edgeAppDeployPackageDownloadWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	AppID                      string `json:"app_id"`
	PackageRevision            string `json:"package_revision"`
	PackageHash                string `json:"package_hash"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
}

type edgeAppDeployBaselineUploadWireRequest struct {
	DeviceID                   string              `json:"device_id"`
	KeyID                      string              `json:"key_id"`
	PublicKeyFingerprintSHA256 string              `json:"public_key_fingerprint_sha256"`
	Timestamp                  string              `json:"timestamp"`
	Nonce                      string              `json:"nonce"`
	AppID                      string              `json:"app_id"`
	RuntimeFamily              string              `json:"runtime_family"`
	RuntimeID                  string              `json:"runtime_id,omitempty"`
	ProfileRevision            string              `json:"profile_revision"`
	Roots                      []edgeAppDeployRoot `json:"roots"`
	PackageHash                string              `json:"package_hash"`
	CompressedSize             int64               `json:"compressed_size"`
	UncompressedSize           int64               `json:"uncompressed_size"`
	FileCount                  int                 `json:"file_count"`
	BodyHash                   string              `json:"body_hash"`
	SignatureB64               string              `json:"signature_b64"`
	PackageB64                 string              `json:"package_b64"`
}

type edgeDaemonLogArchiveUploadWireRequest struct {
	DeviceID                   string `json:"device_id"`
	KeyID                      string `json:"key_id"`
	PublicKeyFingerprintSHA256 string `json:"public_key_fingerprint_sha256"`
	Timestamp                  string `json:"timestamp"`
	Nonce                      string `json:"nonce"`
	AppID                      string `json:"app_id"`
	ProcessID                  string `json:"process_id,omitempty"`
	LogFile                    string `json:"log_file,omitempty"`
	ArchiveName                string `json:"archive_name,omitempty"`
	ArchiveHash                string `json:"archive_hash"`
	CompressedSize             int64  `json:"compressed_size"`
	UncompressedSize           int64  `json:"uncompressed_size"`
	RotatedAtUnix              int64  `json:"rotated_at_unix"`
	BodyHash                   string `json:"body_hash"`
	SignatureB64               string `json:"signature_b64"`
	ArchiveB64                 string `json:"archive_b64"`
}

type edgeAppDeployBaselineUploadResponse struct {
	Package struct {
		PackageRevision string `json:"package_revision"`
		PackageHash     string `json:"package_hash"`
	} `json:"package"`
}

type edgeDeviceCenterStatusResponse struct {
	Status                       string                         `json:"status"`
	DeviceID                     string                         `json:"device_id"`
	KeyID                        string                         `json:"key_id"`
	ProductID                    string                         `json:"product_id"`
	CheckedAtUnix                int64                          `json:"checked_at_unix"`
	RuleArtifactUploadRequired   bool                           `json:"rule_artifact_upload_required,omitempty"`
	ConfigSnapshotUploadRequired bool                           `json:"config_snapshot_upload_required,omitempty"`
	RuntimeAssignments           []edgeRuntimeDeviceAssignment  `json:"runtime_assignments,omitempty"`
	ProxyRuleAssignment          *edgeProxyRuleDeviceAssignment `json:"proxy_rule_assignment,omitempty"`
	WAFRuleAssignment            *edgeWAFRuleDeviceAssignment   `json:"waf_rule_assignment,omitempty"`
	AppDeployAssignment          *edgeAppDeployDeviceAssignment `json:"app_deploy_assignment,omitempty"`
	RemoteSSHSession             *edgeRemoteSSHDeviceSession    `json:"remote_ssh_session,omitempty"`
	FPTuner                      *edgeFPTunerCenterStatus       `json:"fp_tuner,omitempty"`
}

// edgeFPTunerCenterStatus comes only from a Center that knows FP Tuner.
type edgeFPTunerCenterStatus struct {
	Exclusions *edgeWAFExclusionSet `json:"exclusions,omitempty"`
	Blocks     *edgeWAFBlocksStatus `json:"blocks,omitempty"`
	Task       *wafblocks.Task      `json:"task,omitempty"`
}

// edgeWAFBlocksStatus says which report of the WAF blocks Center has. Revision is empty
// when it has none.
type edgeWAFBlocksStatus struct {
	Revision  string `json:"revision"`
	Requested bool   `json:"requested"`
}

type edgeWAFExclusionSet struct {
	Revision  string `json:"revision"`
	SizeBytes int64  `json:"size_bytes"`
	Count     int    `json:"count"`
}

type edgeRemoteSSHCenterSigningKeyResponse struct {
	PublicKey string `json:"public_key"`
	Algorithm string `json:"algorithm"`
}

type edgeRuntimeDeviceAssignment struct {
	RuntimeFamily    string `json:"runtime_family"`
	RuntimeID        string `json:"runtime_id"`
	ArtifactRevision string `json:"artifact_revision,omitempty"`
	ArtifactHash     string `json:"artifact_hash,omitempty"`
	CompressedSize   int64  `json:"compressed_size,omitempty"`
	UncompressedSize int64  `json:"uncompressed_size,omitempty"`
	FileCount        int    `json:"file_count,omitempty"`
	DetectedVersion  string `json:"detected_version,omitempty"`
	DesiredState     string `json:"desired_state"`
	AssignedAtUnix   int64  `json:"assigned_at_unix"`
}

type edgeRuntimeApplyStatus struct {
	RuntimeFamily    string
	RuntimeID        string
	ArtifactRevision string
	ArtifactHash     string
	ApplyState       string
	ApplyError       string
}

type edgeProxyRuleDeviceAssignment struct {
	BundleRevision  string `json:"bundle_revision"`
	PayloadHash     string `json:"payload_hash"`
	PayloadETag     string `json:"payload_etag"`
	SourceProxyETag string `json:"source_proxy_etag"`
	SizeBytes       int64  `json:"size_bytes"`
	AssignedAtUnix  int64  `json:"assigned_at_unix"`
}

type edgeProxyRuleApplyStatus struct {
	DesiredBundleRevision string `json:"desired_bundle_revision,omitempty"`
	LocalProxyETag        string `json:"local_proxy_etag,omitempty"`
	ApplyState            string `json:"apply_state,omitempty"`
	ApplyError            string `json:"apply_error,omitempty"`
}

type edgeWAFRuleDeviceAssignment struct {
	BundleRevision     string `json:"bundle_revision"`
	BaseBundleRevision string `json:"base_bundle_revision"`
	CompressedSize     int64  `json:"compressed_size"`
	UncompressedSize   int64  `json:"uncompressed_size"`
	FileCount          int    `json:"file_count"`
	AssignedAtUnix     int64  `json:"assigned_at_unix"`
}

type edgeWAFRuleApplyStatus struct {
	DesiredBundleRevision string `json:"desired_bundle_revision,omitempty"`
	LocalBundleRevision   string `json:"local_bundle_revision,omitempty"`
	ApplyState            string `json:"apply_state,omitempty"`
	ApplyError            string `json:"apply_error,omitempty"`
}

type edgeAppDeployRoot struct {
	RootID         string `json:"root_id"`
	RuntimeField   string `json:"runtime_field"`
	SourcePath     string `json:"source_path,omitempty"`
	PackagePrefix  string `json:"package_prefix"`
	TargetSubpath  string `json:"target_subpath"`
	RuntimeSubpath string `json:"runtime_subpath,omitempty"`
	Required       bool   `json:"required"`
}

type edgeAppDeployCandidate struct {
	AppID         string              `json:"app_id"`
	RuntimeFamily string              `json:"runtime_family"`
	RuntimeID     string              `json:"runtime_id,omitempty"`
	Roots         []edgeAppDeployRoot `json:"roots,omitempty"`
	Managed       bool                `json:"managed,omitempty"`
}

type edgeAppDeployDeviceAssignment struct {
	RequestID           int64               `json:"request_id"`
	AppID               string              `json:"app_id"`
	Operation           string              `json:"operation"`
	PackageRevision     string              `json:"package_revision,omitempty"`
	PackageHash         string              `json:"package_hash,omitempty"`
	BasePackageRevision string              `json:"base_package_revision,omitempty"`
	ProfileRevision     string              `json:"profile_revision"`
	Roots               []edgeAppDeployRoot `json:"roots"`
	RuntimeFamily       string              `json:"runtime_family,omitempty"`
	RuntimeID           string              `json:"runtime_id,omitempty"`
	CompressedSize      int64               `json:"compressed_size,omitempty"`
	UncompressedSize    int64               `json:"uncompressed_size,omitempty"`
	FileCount           int                 `json:"file_count,omitempty"`
	RestartBehavior     string              `json:"restart_behavior"`
	ScriptTimeoutSec    int64               `json:"script_timeout_sec"`
	PreSwitchScript     string              `json:"pre_switch_script,omitempty"`
	PostSwitchScript    string              `json:"post_switch_script,omitempty"`
	AssignedAtUnix      int64               `json:"assigned_at_unix"`
}

type edgeAppDeployApplyStatus struct {
	AppID                  string `json:"app_id"`
	DesiredPackageRevision string `json:"desired_package_revision,omitempty"`
	LocalPackageRevision   string `json:"local_package_revision,omitempty"`
	LocalPackageHash       string `json:"local_package_hash,omitempty"`
	ApplyState             string `json:"apply_state,omitempty"`
	ApplyError             string `json:"apply_error,omitempty"`
	OutputTail             string `json:"output_tail,omitempty"`
}

type edgeDeviceConfigSnapshotResponse struct {
	Status         string `json:"status"`
	ConfigRevision string `json:"config_revision"`
	ReceivedAtUnix int64  `json:"received_at_unix"`
}

type edgeRuleArtifactBundleResponse struct {
	Status         string `json:"status"`
	BundleRevision string `json:"bundle_revision"`
	ReceivedAtUnix int64  `json:"received_at_unix"`
}

type edgeProxyIdentityStatus struct {
	found            bool
	enrollmentStatus string
	expiresAt        time.Time
}

type edgeProxyGateState struct {
	Locked bool
	Reason string
}

func GetEdgeDeviceAuthStatus(c *gin.Context) {
	status, err := currentEdgeDeviceAuthStatus()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load edge device identity"})
		return
	}
	c.JSON(http.StatusOK, status)
}

func PostEdgeDeviceStatusRefresh(c *gin.Context) {
	status, err := refreshEdgeDeviceCenterStatus(c.Request.Context())
	if err != nil {
		respondEdgeDeviceEnrollmentError(c, err)
		return
	}
	c.JSON(http.StatusOK, status)
}

func PostEdgeRemoteSSHSigningKeyRefresh(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req edgeRemoteSSHSigningKeyRefreshRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh signing key refresh request"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh signing key refresh request"})
		return
	}
	if !req.Confirm {
		c.JSON(http.StatusPreconditionRequired, gin.H{"error": "confirm is required"})
		return
	}
	identity, err := approvedEdgeDeviceIdentityForRemoteSSHCenterSigningKey()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	key, err := persistRemoteSSHGatewayCenterSigningKeyFromApprovedCenter(c.Request.Context(), identity, true, adminAuditActor(c))
	if err != nil {
		switch {
		case errors.Is(err, errEdgeRemoteSSHCenterSigningKeyUnavailable):
			c.JSON(http.StatusConflict, gin.H{"error": "center remote ssh signing key is unavailable"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to refresh remote ssh signing key"})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"center_signing_public_key": key,
		"algorithm":                 "ed25519",
	})
}

func PostEdgeDeviceEnrollment(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req edgeDeviceEnrollmentRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment request"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment request"})
		return
	}

	status, err := enrollEdgeDevice(c.Request.Context(), req)
	if err != nil {
		respondEdgeDeviceEnrollmentError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, status)
}

// StartEdgeDeviceStatusRefreshLoop returns a channel closed after cancellation
// has stopped the loop and its current refresh. Callers must wait before teardown.
func StartEdgeDeviceStatusRefreshLoop(ctx context.Context, interval time.Duration) <-chan struct{} {
	done := make(chan struct{})
	if ctx.Err() != nil || interval <= 0 || !config.EdgeEnabled || !config.EdgeDeviceAuthEnabled {
		close(done)
		return done
	}
	trigger := make(chan struct{}, 1)
	edgeDeviceStatusRefreshTriggerMu.Lock()
	edgeDeviceStatusRefreshTrigger = trigger
	edgeDeviceStatusRefreshTriggerMu.Unlock()
	go func() {
		defer close(done)
		defer stopFPTunerCenterWork()
		defer func() {
			edgeDeviceStatusRefreshTriggerMu.Lock()
			if edgeDeviceStatusRefreshTrigger == trigger {
				edgeDeviceStatusRefreshTrigger = nil
			}
			edgeDeviceStatusRefreshTriggerMu.Unlock()
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		log.Printf("[EDGE][DEVICE] center status refresh loop enabled interval=%s", interval)
		lastError := ""
		lastStatus := ""
		refresh := func() {
			if ctx.Err() != nil {
				return
			}
			status, attempted, err := autoRefreshEdgeDeviceCenterStatus(ctx)
			if !attempted {
				return
			}
			if err != nil {
				msg := strings.TrimSpace(err.Error())
				if msg != "" && msg != lastError {
					log.Printf("[EDGE][DEVICE][WARN] center status refresh failed: %s", msg)
					lastError = msg
				}
				return
			}
			lastError = ""
			if status.EnrollmentStatus != "" && status.EnrollmentStatus != lastStatus {
				log.Printf("[EDGE][DEVICE] center status=%s proxy_locked=%t", status.EnrollmentStatus, status.ProxyLocked)
				lastStatus = status.EnrollmentStatus
			}
		}
		refresh()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			case <-trigger:
				refresh()
			}
		}
	}()
	return done
}

func TriggerEdgeDeviceStatusRefresh() {
	edgeDeviceStatusRefreshTriggerMu.RLock()
	trigger := edgeDeviceStatusRefreshTrigger
	edgeDeviceStatusRefreshTriggerMu.RUnlock()
	if trigger == nil {
		return
	}
	select {
	case trigger <- struct{}{}:
	default:
	}
}

func currentEdgeDeviceAuthStatus() (edgeDeviceAuthStatusResponse, error) {
	status := edgeDeviceAuthStatusResponse{
		StoreAvailable:        getLogsStatsStore() != nil,
		EdgeEnabled:           config.EdgeEnabled,
		DeviceAuthEnabled:     config.EdgeDeviceAuthEnabled,
		RequireDeviceApproval: config.EdgeRequireDeviceApproval,
		EnrollmentStatus:      edgeEnrollmentStatusUnconfigured,
	}
	store := getLogsStatsStore()
	if store == nil {
		applyEdgeProxyGateStatus(&status)
		return status, nil
	}
	rec, found, err := loadEdgeDeviceIdentity(store)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	if !found {
		applyEdgeProxyGateStatus(&status)
		return status, nil
	}
	status.IdentityConfigured = true
	status.DeviceID = rec.DeviceID
	status.KeyID = rec.KeyID
	status.PublicKeyFingerprintSHA256 = rec.PublicKeyFingerprintSHA256
	status.EnrollmentStatus = rec.EnrollmentStatus
	status.CenterURL = rec.CenterURL
	status.CenterURLRefused = centerURLRefused(rec.CenterURL)
	status.CenterProductID = rec.CenterProductID
	status.CenterStatusCheckedAtUnix = rec.CenterStatusCheckedAtUnix
	status.CenterStatusError = rec.CenterStatusError
	status.ConfigSnapshotRevision = rec.ConfigSnapshotRevision
	status.ConfigSnapshotPushedAtUnix = rec.ConfigSnapshotPushedAtUnix
	status.ConfigSnapshotError = rec.ConfigSnapshotError
	status.RuleArtifactRevision = rec.RuleArtifactRevision
	status.RuleArtifactPushedAtUnix = rec.RuleArtifactPushedAtUnix
	status.RuleArtifactError = rec.RuleArtifactError
	status.LastEnrollmentAtUnix = rec.LastEnrollmentAtUnix
	status.LastEnrollmentError = rec.LastEnrollmentError
	applyEdgeProxyGateStatus(&status)
	return status, nil
}

func enrollEdgeDevice(ctx context.Context, req edgeDeviceEnrollmentRequest) (edgeDeviceAuthStatusResponse, error) {
	if !config.EdgeEnabled || !config.EdgeDeviceAuthEnabled {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusConflict, message: "edge device authentication is not enabled in the running process"}
	}
	store := getLogsStatsStore()
	if store == nil {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusServiceUnavailable, message: "runtime DB store is not initialized"}
	}
	enrollCandidates, err := centerEnrollmentURLCandidates(req.CenterURL)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadRequest, message: err.Error()}
	}
	if identity, found, err := loadEdgeDeviceIdentity(store); err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	} else if found && !edgeCanRequestEnrollment(identity.EnrollmentStatus) && centerURLRefused(identity.CenterURL) {
		return changeRefusedEdgeCenterURL(ctx, req)
	}
	token := strings.TrimSpace(req.EnrollmentToken)
	if token == "" {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadRequest, message: "enrollment token is required"}
	}
	if len(token) > edgeEnrollmentTokenMaxBytes {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadRequest, message: "enrollment token is too long"}
	}

	identity, err := prepareEdgeDeviceIdentity(store, req)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	if !edgeCanRequestEnrollment(identity.EnrollmentStatus) {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusConflict, message: edgeEnrollmentBlockedMessage(identity.EnrollmentStatus)}
	}

	wireReq, err := signedEdgeDeviceEnrollmentRequest(identity)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	var centerBaseURL string
	var centerStatus int
	var centerBody []byte
	centerEnrollmentAccepted := false
	for i, candidate := range enrollCandidates {
		centerStatus, centerBody, err = sendEdgeDeviceEnrollment(ctx, candidate.EndpointURL, token, wireReq)
		if err == nil && centerStatus >= 200 && centerStatus < 300 {
			centerEnrollmentAccepted = validCenterEnrollmentResponse(centerBody)
			if centerEnrollmentAccepted {
				centerBaseURL = candidate.BaseURL
				break
			}
			if i == len(enrollCandidates)-1 {
				break
			}
			continue
		}
		if i == len(enrollCandidates)-1 || !shouldTryCenterDeviceAPIBaseFallback(centerStatus, centerBody, err) {
			break
		}
	}
	if !centerEnrollmentAccepted {
		centerBaseURL = enrollCandidates[0].BaseURL
	}
	now := time.Now().UTC().Unix()
	identity.CenterURL = centerBaseURL
	identity.LastEnrollmentAtUnix = now
	identity.UpdatedAtUnix = now
	if err != nil {
		identity.EnrollmentStatus = edgeEnrollmentStatusFailed
		identity.LastEnrollmentError = clampEdgeText(err.Error(), 4096)
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: err.Error()}
	}
	if centerStatus < 200 || centerStatus >= 300 {
		message := centerEnrollmentErrorMessage(centerStatus, centerBody)
		identity.EnrollmentStatus = edgeEnrollmentStatusFailed
		identity.LastEnrollmentError = clampEdgeText(message, 4096)
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: message}
	}
	if !centerEnrollmentAccepted {
		message := "center enrollment response is invalid JSON"
		identity.EnrollmentStatus = edgeEnrollmentStatusFailed
		identity.LastEnrollmentError = message
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: message}
	}
	identity.EnrollmentStatus = edgeEnrollmentStatusPending
	identity.LastEnrollmentError = ""
	identity.CenterStatusError = ""
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	TriggerEdgeDeviceStatusRefresh()
	return edgeDeviceStatusFromIdentity(identity), nil
}

// changeRefusedEdgeCenterURL gives an enrolled Gateway the https address of its
// Center when the saved address is refused. The Center already knows the
// device, so this takes no enrollment token, and the host stays the same. The
// saved address changes only after the Center has answered at the new one.
func changeRefusedEdgeCenterURL(ctx context.Context, req edgeDeviceEnrollmentRequest) (edgeDeviceAuthStatusResponse, error) {
	edgeDeviceCenterRefreshMu.Lock()
	defer edgeDeviceCenterRefreshMu.Unlock()

	store := getLogsStatsStore()
	if store == nil {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusServiceUnavailable, message: "runtime DB store is not initialized"}
	}
	identity, err := prepareEdgeDeviceIdentity(store, req)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	centerURL, err := httpsCenterURL(identity.CenterURL, req.CenterURL)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadRequest, message: err.Error()}
	}
	candidates, err := centerDeviceStatusURLCandidates(centerURL)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadRequest, message: err.Error()}
	}
	message := ""
	for _, candidate := range candidates {
		wireReq, err := signedEdgeDeviceStatusRequest(identity)
		if err != nil {
			return edgeDeviceAuthStatusResponse{}, err
		}
		status, body, err := sendEdgeDeviceStatus(ctx, candidate.EndpointURL, wireReq)
		var payload edgeDeviceCenterStatusResponse
		if err == nil && status >= 200 && status < 300 && json.Unmarshal(body, &payload) == nil && normalizeEdgeStatus(payload.Status) != "" {
			identity.CenterURL = candidate.BaseURL
			identity.CenterStatusError = ""
			identity.UpdatedAtUnix = time.Now().UTC().Unix()
			if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
				return edgeDeviceAuthStatusResponse{}, err
			}
			TriggerEdgeDeviceStatusRefresh()
			return edgeDeviceStatusFromIdentity(identity), nil
		}
		if err != nil {
			message = err.Error()
		} else {
			message = centerHTTPErrorMessage("center did not accept the device at the new URL", status, body)
		}
		if !shouldTryCenterDeviceAPIBaseFallback(status, body, err) {
			break
		}
	}
	return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: message}
}

func refreshEdgeDeviceCenterStatus(ctx context.Context) (edgeDeviceAuthStatusResponse, error) {
	edgeDeviceCenterRefreshMu.Lock()
	defer edgeDeviceCenterRefreshMu.Unlock()

	if !config.EdgeEnabled || !config.EdgeDeviceAuthEnabled {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusConflict, message: "edge device authentication is not enabled in the running process"}
	}
	store := getLogsStatsStore()
	if store == nil {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusServiceUnavailable, message: "runtime DB store is not initialized"}
	}
	identity, found, err := loadEdgeDeviceIdentity(store)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	if !found {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusConflict, message: "local device identity is not configured"}
	}
	if strings.TrimSpace(identity.CenterURL) == "" {
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusConflict, message: "center URL is not configured"}
	}
	statusCandidates, err := centerDeviceStatusURLCandidates(identity.CenterURL)
	if err != nil {
		if identity.CenterStatusError != err.Error() {
			identity.CenterStatusError = err.Error()
			if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
				return edgeDeviceAuthStatusResponse{}, updateErr
			}
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadRequest, message: err.Error()}
	}
	var centerHTTPStatus int
	var centerBody []byte
	var centerBaseURL string
	centerStatusAccepted := false
	for i, candidate := range statusCandidates {
		// The Center accepts each signature once.
		wireReq, signErr := signedEdgeDeviceStatusRequest(identity)
		if signErr != nil {
			return edgeDeviceAuthStatusResponse{}, signErr
		}
		centerHTTPStatus, centerBody, err = sendEdgeDeviceStatus(ctx, candidate.EndpointURL, wireReq)
		if err == nil && centerHTTPStatus >= 200 && centerHTTPStatus < 300 && json.Valid(centerBody) {
			centerBaseURL = candidate.BaseURL
			centerStatusAccepted = true
			break
		}
		if i == len(statusCandidates)-1 || !shouldTryCenterDeviceAPIBaseFallback(centerHTTPStatus, centerBody, err) {
			break
		}
	}
	now := time.Now().UTC().Unix()
	identity.UpdatedAtUnix = now
	identity.CenterStatusCheckedAtUnix = now
	if centerStatusAccepted && strings.TrimSpace(centerBaseURL) != "" {
		identity.CenterURL = centerBaseURL
	}
	if err != nil {
		identity.CenterStatusError = clampEdgeText(err.Error(), 4096)
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: err.Error()}
	}
	if centerHTTPStatus < 200 || centerHTTPStatus >= 300 {
		message := centerHTTPErrorMessage("center status refresh failed", centerHTTPStatus, centerBody)
		identity.CenterStatusError = clampEdgeText(message, 4096)
		if centerHTTPStatus == http.StatusNotFound {
			identity.EnrollmentStatus = edgeEnrollmentStatusUnconfigured
		} else if centerHTTPStatus >= 400 && centerHTTPStatus < 500 {
			identity.EnrollmentStatus = edgeEnrollmentStatusFailed
		}
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: message}
	}
	var payload edgeDeviceCenterStatusResponse
	if err := json.Unmarshal(centerBody, &payload); err != nil {
		identity.CenterStatusError = "center status response is invalid JSON"
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: "center status response is invalid JSON"}
	}
	nextStatus := normalizeEdgeStatus(payload.Status)
	if nextStatus == "" {
		identity.CenterStatusError = "center status response is missing status"
		if updateErr := upsertEdgeDeviceIdentity(store, identity); updateErr != nil {
			return edgeDeviceAuthStatusResponse{}, updateErr
		}
		return edgeDeviceAuthStatusResponse{}, edgeEnrollmentError{status: http.StatusBadGateway, message: "center status response is missing status"}
	}
	identity.EnrollmentStatus = nextStatus
	identity.CenterProductID = clampEdgeText(payload.ProductID, 191)
	identity.CenterStatusError = ""
	if identity.EnrollmentStatus == edgeEnrollmentStatusApproved {
		if payload.FPTuner != nil {
			// First: an approval must not wait for the downloads below.
			runEdgeFPTunerTask(ctx, identity, payload.FPTuner.Task)
		}
		importRemoteSSHGatewayCenterSigningKeyFromApprovedCenter(ctx, identity)
		applyEdgeProxyRuleAssignment(ctx, identity, payload.ProxyRuleAssignment)
		pruneCompletedEdgeProxyRuleApplyStatus(payload.ProxyRuleAssignment)
		applyEdgeWAFRuleAssignment(ctx, &identity, payload.WAFRuleAssignment)
		pruneCompletedEdgeWAFRuleApplyStatus(payload.WAFRuleAssignment)
		if payload.FPTuner != nil {
			applyEdgeWAFExclusionSet(ctx, identity, payload.FPTuner.Exclusions)
		}
		applyEdgeRuntimeAssignments(ctx, identity, payload.RuntimeAssignments)
		pruneCompletedEdgeRuntimeApplyStatuses(payload.RuntimeAssignments)
		applyEdgeAppDeployAssignment(ctx, identity, payload.AppDeployAssignment)
		pruneCompletedEdgeAppDeployApplyStatuses(payload.AppDeployAssignment)
		applyEdgeRemoteSSHSession(ctx, identity, payload.RemoteSSHSession)
		if pushEdgeRuleArtifactBundle(ctx, &identity, payload.RuleArtifactUploadRequired) {
			pushEdgeConfigSnapshot(ctx, &identity, payload.ConfigSnapshotUploadRequired)
		}
		pushEdgeDaemonLogArchives(ctx, &identity)
		if payload.FPTuner != nil {
			pushEdgeWAFBlocks(ctx, identity, payload.FPTuner.Blocks)
		}
	}
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		return edgeDeviceAuthStatusResponse{}, err
	}
	return edgeDeviceStatusFromIdentity(identity), nil
}

func autoRefreshEdgeDeviceCenterStatus(ctx context.Context) (edgeDeviceAuthStatusResponse, bool, error) {
	if !config.EdgeEnabled || !config.EdgeDeviceAuthEnabled {
		return edgeDeviceAuthStatusResponse{}, false, nil
	}
	store := getLogsStatsStore()
	if store == nil {
		return edgeDeviceAuthStatusResponse{}, false, nil
	}
	identity, found, err := loadEdgeDeviceIdentity(store)
	if err != nil {
		return edgeDeviceAuthStatusResponse{}, true, err
	}
	if !found || strings.TrimSpace(identity.CenterURL) == "" {
		return edgeDeviceAuthStatusResponse{}, false, nil
	}
	status, err := refreshEdgeDeviceCenterStatus(ctx)
	return status, true, err
}

func prepareEdgeDeviceIdentity(store *wafEventStore, req edgeDeviceEnrollmentRequest) (edgeDeviceIdentityRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()

	identity, found, err := loadEdgeDeviceIdentityUnlocked(store)
	if err != nil {
		return edgeDeviceIdentityRecord{}, err
	}
	if found {
		if err := verifyRequestedEdgeIdentity(identity, req.DeviceID, req.KeyID); err != nil {
			return edgeDeviceIdentityRecord{}, edgeEnrollmentError{status: http.StatusConflict, message: err.Error()}
		}
		return identity, nil
	}

	identity, err = newEdgeDeviceIdentity(req.DeviceID, req.KeyID)
	if err != nil {
		return edgeDeviceIdentityRecord{}, edgeEnrollmentError{status: http.StatusBadRequest, message: err.Error()}
	}
	if err := upsertEdgeDeviceIdentityUnlocked(store, identity); err != nil {
		return edgeDeviceIdentityRecord{}, err
	}
	return identity, nil
}

func BootstrapCenterProtectedGateway(ctx context.Context, opts CenterProtectedGatewayBootstrapOptions) (CenterProtectedGatewayBootstrapResult, error) {
	_ = ctx
	centerURL, _, err := normalizeCenterEnrollmentURL(opts.CenterURL)
	if err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}
	routeCfg, err := normalizeCenterProtectedGatewayRouteConfig(opts)
	if err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}
	if opts.StatusRefreshIntervalSec < 0 || opts.StatusRefreshIntervalSec > config.MaxEdgeDeviceStatusRefreshSec {
		return CenterProtectedGatewayBootstrapResult{}, fmt.Errorf("status refresh interval must be between 0 and %d", config.MaxEdgeDeviceStatusRefreshSec)
	}
	gatewayAdminExternalMode, err := normalizeCenterProtectedGatewayAdminExternalMode(opts.GatewayAdminExternalMode)
	if err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}
	store := getLogsStatsStore()
	if store == nil {
		return CenterProtectedGatewayBootstrapResult{}, fmt.Errorf("db store is not initialized")
	}

	appUpdated, err := bootstrapCenterProtectedGatewayAppConfig(opts.StatusRefreshIntervalSec, opts.CenterTLSCABundleFile, opts.CenterTLSServerName, gatewayAdminExternalMode)
	if err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}
	if err := bootstrapCenterProtectedGatewayRouting(store, centerURL, routeCfg); err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}

	identity, err := prepareEdgeDeviceIdentity(store, edgeDeviceEnrollmentRequest{
		DeviceID: opts.DeviceID,
		KeyID:    opts.KeyID,
	})
	if err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}
	if opts.MarkApproved && !edgeCanMarkBootstrapApproved(identity.EnrollmentStatus) {
		return CenterProtectedGatewayBootstrapResult{}, fmt.Errorf("local device identity status %q cannot be auto-approved", identity.EnrollmentStatus)
	}

	publicPEM, err := edgeDevicePublicKeyPEM(identity)
	if err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}

	now := time.Now().UTC().Unix()
	identity.CenterURL = centerURL
	identity.CenterStatusError = ""
	identity.UpdatedAtUnix = now
	if opts.MarkApproved {
		identity.EnrollmentStatus = edgeEnrollmentStatusApproved
		identity.LastEnrollmentError = ""
	}
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		return CenterProtectedGatewayBootstrapResult{}, err
	}

	return CenterProtectedGatewayBootstrapResult{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyPEM:               publicPEM,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		CenterURL:                  centerURL,
		EnrollmentStatus:           identity.EnrollmentStatus,
		AppConfigUpdated:           appUpdated,
	}, nil
}

func normalizeCenterProtectedGatewayAdminExternalMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", "deny_external", "api_only_external", "full_external":
		return mode, nil
	default:
		return "", fmt.Errorf("gateway admin external mode must be one of: deny_external, api_only_external, full_external")
	}
}

func bootstrapCenterProtectedGatewayAppConfig(statusRefreshIntervalSec int, centerTLSCABundleFile string, centerTLSServerName string, gatewayAdminExternalMode string) (bool, error) {
	_, etag, cfg, err := loadAppConfigStorage(true)
	if err != nil {
		return false, err
	}
	changed := false
	centerTLSCABundleFile = strings.TrimSpace(centerTLSCABundleFile)
	centerTLSServerName = strings.TrimSpace(centerTLSServerName)
	if !cfg.Edge.Enabled {
		cfg.Edge.Enabled = true
		changed = true
	}
	if !cfg.Edge.DeviceAuth.Enabled {
		cfg.Edge.DeviceAuth.Enabled = true
		changed = true
	}
	if statusRefreshIntervalSec > 0 && cfg.Edge.DeviceAuth.StatusRefreshIntervalSec != statusRefreshIntervalSec {
		cfg.Edge.DeviceAuth.StatusRefreshIntervalSec = statusRefreshIntervalSec
		changed = true
	} else if cfg.Edge.DeviceAuth.StatusRefreshIntervalSec == 0 {
		cfg.Edge.DeviceAuth.StatusRefreshIntervalSec = config.DefaultEdgeDeviceStatusRefreshSec
		changed = true
	}
	if centerTLSCABundleFile != "" && cfg.RemoteSSH.Gateway.CenterTLSCABundleFile != centerTLSCABundleFile {
		cfg.RemoteSSH.Gateway.CenterTLSCABundleFile = centerTLSCABundleFile
		changed = true
	}
	if centerTLSServerName != "" && cfg.RemoteSSH.Gateway.CenterTLSServerName != centerTLSServerName {
		cfg.RemoteSSH.Gateway.CenterTLSServerName = centerTLSServerName
		changed = true
	}
	if gatewayAdminExternalMode != "" && cfg.Admin.ExternalMode != gatewayAdminExternalMode {
		cfg.Admin.ExternalMode = gatewayAdminExternalMode
		changed = true
	}
	if !changed {
		return false, nil
	}
	if _, err := persistSettingsAppConfig(cfg, etag, centerProtectedBootstrapActor); err != nil {
		return false, err
	}
	return true, nil
}

func bootstrapCenterProtectedGatewayRouting(store *wafEventStore, centerURL string, routeCfg centerProtectedGatewayRouteConfig) error {
	if err := bootstrapCenterProtectedGatewayProxyRoutes(store, centerURL, routeCfg); err != nil {
		return err
	}
	return nil
}

func bootstrapCenterProtectedGatewayProxyRoutes(store *wafEventStore, centerURL string, routeCfg centerProtectedGatewayRouteConfig) error {
	cfg, rec, found, err := store.loadActiveProxyConfig()
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	changed := false
	nextUpstream := ProxyUpstream{
		Enabled: true,
		Name:    centerProtectedUpstreamName,
		URL:     centerURL,
		Weight:  1,
	}
	upstreamFound := false
	for i := range cfg.Upstreams {
		if cfg.Upstreams[i].Name != centerProtectedUpstreamName {
			continue
		}
		upstreamFound = true
		if mustJSON(cfg.Upstreams[i]) != mustJSON(nextUpstream) {
			cfg.Upstreams[i] = nextUpstream
			changed = true
		}
		break
	}
	if !upstreamFound {
		cfg.Upstreams = append(cfg.Upstreams, nextUpstream)
		changed = true
	}

	legacyManageRoute, legacyManageRouteFound := centerProtectedLegacyManageRoute(cfg.Routes, routeCfg)
	legacyManageHosts := append([]string(nil), legacyManageRoute.Match.Hosts...)
	legacyManageAccess := cloneCenterProtectedGatewayRouteAccess(legacyManageRoute.Access)
	centerRouteHosts := centerProtectedGatewayFirstNonEmptyHosts(
		centerProtectedGatewayRouteHosts(cfg.Routes, "center-manage-api"),
		centerProtectedGatewayRouteHosts(cfg.Routes, "center-ui"),
		legacyManageHosts,
	)
	nextRoutes := centerProtectedGatewayRoutes(routeCfg)
	filteredRoutes := cfg.Routes[:0]
	for _, route := range cfg.Routes {
		if route.Name == "center-device-api" {
			changed = true
			continue
		}
		filteredRoutes = append(filteredRoutes, route)
	}
	cfg.Routes = filteredRoutes
	for _, nextRoute := range nextRoutes {
		routeFound := false
		for i := range cfg.Routes {
			if cfg.Routes[i].Name != nextRoute.Name {
				continue
			}
			routeFound = true
			mergedRoute := mergeCenterProtectedGatewayRoute(cfg.Routes[i], nextRoute)
			if nextRoute.Name == "center-api" && centerProtectedRouteIsLegacyManageRoute(cfg.Routes[i], routeCfg) {
				mergedRoute.Access = nil
			}
			if nextRoute.Name == "center-api" && len(mergedRoute.Match.Hosts) == 0 && len(centerRouteHosts) > 0 {
				mergedRoute.Match.Hosts = append([]string(nil), centerRouteHosts...)
			}
			if nextRoute.Name == "center-manage-api" && legacyManageRouteFound {
				if len(mergedRoute.Match.Hosts) == 0 && len(legacyManageHosts) > 0 {
					mergedRoute.Match.Hosts = append([]string(nil), legacyManageHosts...)
				}
				if mergedRoute.Access == nil && legacyManageAccess != nil {
					mergedRoute.Access = cloneCenterProtectedGatewayRouteAccess(legacyManageAccess)
				}
			}
			if mustJSON(cfg.Routes[i]) != mustJSON(mergedRoute) {
				cfg.Routes[i] = mergedRoute
				changed = true
			}
			break
		}
		if !routeFound {
			if nextRoute.Name == "center-api" && len(nextRoute.Match.Hosts) == 0 && len(centerRouteHosts) > 0 {
				nextRoute.Match.Hosts = append([]string(nil), centerRouteHosts...)
			}
			if nextRoute.Name == "center-manage-api" && legacyManageRouteFound {
				if len(nextRoute.Match.Hosts) == 0 && len(legacyManageHosts) > 0 {
					nextRoute.Match.Hosts = append([]string(nil), legacyManageHosts...)
				}
				if nextRoute.Access == nil && legacyManageAccess != nil {
					nextRoute.Access = cloneCenterProtectedGatewayRouteAccess(legacyManageAccess)
				}
			}
			cfg.Routes = append(cfg.Routes, nextRoute)
			changed = true
		}
	}
	if strings.TrimSpace(cfg.HealthCheckPath) == "" {
		cfg.HealthCheckPath = "/healthz"
		changed = true
	}
	if !changed {
		return nil
	}
	_, err = store.writeProxyConfigVersion(rec.ETag, cfg, configVersionSourceApply, centerProtectedBootstrapActor, "center-protected proxy route bootstrap", 0)
	return err
}

func centerProtectedGatewayRouteHosts(routes []ProxyRoute, name string) []string {
	for _, route := range routes {
		if route.Name == name {
			return append([]string(nil), route.Match.Hosts...)
		}
	}
	return nil
}

func centerProtectedGatewayFirstNonEmptyHosts(groups ...[]string) []string {
	for _, hosts := range groups {
		if len(hosts) > 0 {
			return append([]string(nil), hosts...)
		}
	}
	return nil
}

func centerProtectedLegacyManageRoute(routes []ProxyRoute, routeCfg centerProtectedGatewayRouteConfig) (ProxyRoute, bool) {
	for _, route := range routes {
		if centerProtectedRouteIsLegacyManageRoute(route, routeCfg) {
			return route, true
		}
	}
	return ProxyRoute{}, false
}

func centerProtectedRouteIsLegacyManageRoute(route ProxyRoute, routeCfg centerProtectedGatewayRouteConfig) bool {
	if route.Name != "center-api" || routeCfg.CenterAPIBasePath == routeCfg.GatewayAPIBasePath {
		return false
	}
	if route.Match.Path == nil || strings.TrimRight(route.Match.Path.Value, "/") != strings.TrimRight(routeCfg.GatewayAPIBasePath, "/") {
		return false
	}
	if route.Action.PathRewrite == nil {
		return true
	}
	prefix := strings.TrimRight(route.Action.PathRewrite.Prefix, "/")
	if prefix == "" {
		prefix = "/"
	}
	centerAPIBase := strings.TrimRight(routeCfg.CenterAPIBasePath, "/")
	if centerAPIBase == "" {
		centerAPIBase = "/"
	}
	return prefix == centerAPIBase
}

func mergeCenterProtectedGatewayRoute(current ProxyRoute, next ProxyRoute) ProxyRoute {
	merged := next
	merged.Enabled = current.Enabled
	merged.Priority = current.Priority
	merged.Match.Hosts = append([]string(nil), current.Match.Hosts...)
	merged.Access = cloneCenterProtectedGatewayRouteAccess(current.Access)
	return merged
}

func cloneCenterProtectedGatewayRouteAccess(access *ProxyRouteAccess) *ProxyRouteAccess {
	if access == nil {
		return nil
	}
	return &ProxyRouteAccess{
		AllowCIDRs: append([]string(nil), access.AllowCIDRs...),
		DenyCIDRs:  append([]string(nil), access.DenyCIDRs...),
	}
}

func centerProtectedGatewayRoutes(routeCfg centerProtectedGatewayRouteConfig) []ProxyRoute {
	return []ProxyRoute{
		{
			Name:     "center-api",
			Priority: 5,
			Match: ProxyRouteMatch{Path: &ProxyRoutePathMatch{
				Type:  "prefix",
				Value: routeCfg.GatewayAPIBasePath,
			}},
			Action: ProxyRouteAction{
				Upstream:    centerProtectedUpstreamName,
				PathRewrite: &ProxyRoutePathRewrite{Prefix: "/"},
			},
		},
		{
			Name:     "center-manage-api",
			Priority: 10,
			Match: ProxyRouteMatch{Path: &ProxyRoutePathMatch{
				Type:  "prefix",
				Value: routeCfg.CenterAPIBasePath,
			}},
			Action: ProxyRouteAction{Upstream: centerProtectedUpstreamName},
		},
		{
			Name:     "center-ui",
			Priority: 20,
			Match: ProxyRouteMatch{Path: &ProxyRoutePathMatch{
				Type:  "prefix",
				Value: routeCfg.CenterUIBasePath,
			}},
			Action: ProxyRouteAction{Upstream: centerProtectedUpstreamName},
		},
	}
}

func normalizeCenterProtectedGatewayRouteConfig(opts CenterProtectedGatewayBootstrapOptions) (centerProtectedGatewayRouteConfig, error) {
	gatewayAPIBase, err := normalizeCenterProtectedGatewayBasePath(opts.GatewayAPIBasePath, centerProtectedDefaultGatewayAPIPath)
	if err != nil {
		return centerProtectedGatewayRouteConfig{}, fmt.Errorf("gateway api base path: %w", err)
	}
	centerAPIBase, err := normalizeCenterProtectedGatewayBasePath(opts.CenterAPIBasePath, centerProtectedDefaultCenterAPIPath)
	if err != nil {
		return centerProtectedGatewayRouteConfig{}, fmt.Errorf("center api base path: %w", err)
	}
	centerUIBase, err := normalizeCenterProtectedGatewayBasePath(opts.CenterUIBasePath, centerProtectedDefaultCenterUIPath)
	if err != nil {
		return centerProtectedGatewayRouteConfig{}, fmt.Errorf("center ui base path: %w", err)
	}
	if gatewayAPIBase == centerUIBase {
		return centerProtectedGatewayRouteConfig{}, fmt.Errorf("gateway api base path and center ui base path must differ")
	}
	if gatewayAPIBase == centerAPIBase {
		return centerProtectedGatewayRouteConfig{}, fmt.Errorf("gateway api base path and center api base path must differ")
	}
	if centerAPIBase == centerUIBase {
		return centerProtectedGatewayRouteConfig{}, fmt.Errorf("center api base path and center ui base path must differ")
	}
	return centerProtectedGatewayRouteConfig{
		GatewayAPIBasePath: gatewayAPIBase,
		CenterAPIBasePath:  centerAPIBase,
		CenterUIBasePath:   centerUIBase,
	}, nil
}

func normalizeCenterProtectedGatewayBasePath(raw, fallback string) (string, error) {
	base := strings.TrimSpace(raw)
	if base == "" {
		base = fallback
	}
	if base == "" {
		return "", fmt.Errorf("base path is empty")
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	for _, segment := range strings.Split(base, "/") {
		switch segment {
		case ".", "..":
			return "", fmt.Errorf("base path must not contain dot segments")
		}
	}
	clean := path.Clean(base)
	if clean == "." || clean == "/" {
		return "", fmt.Errorf("base path must not be root")
	}
	if strings.Contains(clean, "*") {
		return "", fmt.Errorf("base path must not contain wildcard")
	}
	return clean, nil
}

func edgeCanMarkBootstrapApproved(status string) bool {
	switch normalizeEdgeStatus(status) {
	case "", edgeEnrollmentStatusApproved, edgeEnrollmentStatusFailed, edgeEnrollmentStatusLocal, edgeEnrollmentStatusPending, edgeEnrollmentStatusUnconfigured:
		return true
	default:
		return false
	}
}

func edgeDevicePublicKeyPEM(identity edgeDeviceIdentityRecord) (string, error) {
	_, publicDER, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return "", err
	}
	publicPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})))
	if publicPEM == "" {
		return "", fmt.Errorf("device public key is empty")
	}
	return publicPEM + "\n", nil
}

type edgeEnrollmentError struct {
	status  int
	message string
}

func (e edgeEnrollmentError) Error() string {
	return e.message
}

func respondEdgeDeviceEnrollmentError(c *gin.Context, err error) {
	var enrollmentErr edgeEnrollmentError
	if errors.As(err, &enrollmentErr) {
		c.JSON(enrollmentErr.status, gin.H{"error": enrollmentErr.message})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to request device enrollment"})
}

func normalizeCenterEnrollmentURL(raw string) (string, string, error) {
	candidates, err := centerEnrollmentURLCandidates(raw)
	if err != nil {
		return "", "", err
	}
	return candidates[0].BaseURL, candidates[0].EndpointURL, nil
}

func centerDeviceStatusURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/device-status")
}

type centerEndpointCandidate struct {
	BaseURL     string
	EndpointURL string
}

func centerEnrollmentURLCandidates(raw string) ([]centerEndpointCandidate, error) {
	return centerDeviceAPIEndpointCandidates(raw, "/v1/enroll")
}

func centerDeviceStatusURLCandidates(centerBaseURL string) ([]centerEndpointCandidate, error) {
	return centerDeviceAPIEndpointCandidates(centerBaseURL, "/v1/device-status")
}

func centerDeviceAPIEndpointCandidates(raw string, endpoint string) ([]centerEndpointCandidate, error) {
	baseURL, err := normalizeCenterDeviceAPIBaseURL(raw)
	if err != nil {
		return nil, err
	}
	primary, err := centerDeviceAPIURL(baseURL, endpoint)
	if err != nil {
		return nil, err
	}
	candidates := []centerEndpointCandidate{{BaseURL: baseURL, EndpointURL: primary}}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(parsed.Path) == "" {
		fallback := *parsed
		fallback.Path = centerProtectedDefaultGatewayAPIPath
		fallback.RawPath = ""
		fallbackURL := fallback.String()
		if fallbackURL != baseURL {
			fallbackEndpoint, err := centerDeviceAPIURL(fallbackURL, endpoint)
			if err != nil {
				return nil, err
			}
			candidates = append(candidates, centerEndpointCandidate{BaseURL: fallbackURL, EndpointURL: fallbackEndpoint})
		}
	} else if centerDeviceAPIBaseIsLocalLoopbackWithPath(parsed) {
		fallback := *parsed
		fallback.Path = ""
		fallback.RawPath = ""
		fallbackURL := fallback.String()
		if fallbackURL != baseURL {
			fallbackEndpoint, err := centerDeviceAPIURL(fallbackURL, endpoint)
			if err != nil {
				return nil, err
			}
			candidates = append(candidates, centerEndpointCandidate{BaseURL: fallbackURL, EndpointURL: fallbackEndpoint})
		}
	}
	return candidates, nil
}

func centerDeviceAPIBaseIsLocalLoopbackWithPath(u *url.URL) bool {
	if u == nil {
		return false
	}
	pathValue := strings.TrimRight(strings.TrimSpace(u.Path), "/")
	if pathValue == "" {
		return false
	}
	host := strings.TrimSpace(u.Hostname())
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// errCenterURLNeedsHTTPS refuses a Center behind plain HTTP. The replies of
// the Center install configurations and programs on this host, and only the
// certificate shows that they come from the Center.
var errCenterURLNeedsHTTPS = errors.New("center URL must use https; http is allowed for loopback addresses, and with admin.allow_insecure_defaults=true for local testing")

// centerURLAllowsHTTP is remoteSSHCenterURLAllowsHTTP and accepts the name
// localhost too.
func centerURLAllowsHTTP(u *url.URL) bool {
	return remoteSSHCenterURLAllowsHTTP(u) || strings.EqualFold(u.Hostname(), "localhost")
}

// centerURLRefused reports whether the saved Center URL uses HTTP in a way that
// this version refuses.
func centerURLRefused(centerURL string) bool {
	if strings.TrimSpace(centerURL) == "" {
		return false
	}
	_, err := normalizeCenterDeviceAPIBaseURL(centerURL)
	return errors.Is(err, errCenterURLNeedsHTTPS)
}

// httpsCenterURL returns the https address of the Center at saved. The host
// comes from saved, and only the port and a known path from requested: whoever
// changes the address must not lead an approved device to another server.
func httpsCenterURL(saved, requested string) (string, error) {
	normalized, err := normalizeCenterDeviceAPIBaseURL(requested)
	if err != nil {
		return "", err
	}
	next, err := url.Parse(normalized)
	if err != nil {
		return "", err
	}
	current, err := url.Parse(strings.TrimSpace(saved))
	if err != nil {
		return "", err
	}
	currentPath, err := normalizeCenterDeviceAPIBasePath(current.Path)
	if err != nil {
		return "", err
	}
	if next.Scheme != "https" || !strings.EqualFold(next.Hostname(), current.Hostname()) {
		return "", fmt.Errorf("the new center URL must use https and keep the host %s", current.Hostname())
	}
	host := current.Hostname()
	if next.Port() != "" {
		port, err := strconv.ParseUint(next.Port(), 10, 16)
		if err != nil {
			return "", fmt.Errorf("center URL port is invalid")
		}
		host = net.JoinHostPort(host, strconv.FormatUint(port, 10))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	for _, known := range []string{currentPath, "", centerProtectedDefaultGatewayAPIPath} {
		if next.Path == known {
			return (&url.URL{Scheme: "https", Host: host, Path: known}).String(), nil
		}
	}
	return "", fmt.Errorf("the new center URL must keep the path of the saved one, or have none or %s", centerProtectedDefaultGatewayAPIPath)
}

func normalizeCenterDeviceAPIBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return "", fmt.Errorf("center URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("center URL must be absolute")
	}
	if u.User != nil {
		return "", fmt.Errorf("center URL must not include credentials")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("center URL scheme must be http or https")
	}
	if u.Scheme == "http" && !centerURLAllowsHTTP(u) {
		return "", errCenterURLNeedsHTTPS
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("center URL must not include query or fragment")
	}
	basePath, err := normalizeCenterDeviceAPIBasePath(u.Path)
	if err != nil {
		return "", err
	}
	u.Path = basePath
	u.RawPath = ""
	return u.String(), nil
}

func normalizeCenterDeviceAPIBasePath(rawPath string) (string, error) {
	if strings.TrimSpace(rawPath) == "" || rawPath == "/" {
		return "", nil
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	for _, segment := range strings.Split(rawPath, "/") {
		if segment == "." || segment == ".." {
			return "", fmt.Errorf("center URL path must not contain dot segments")
		}
	}
	clean := path.Clean(rawPath)
	if clean == "." || clean == "/" {
		return "", nil
	}
	for _, endpoint := range []string{
		"/v1/enroll",
		"/v1/device-status",
		"/v1/device-config-snapshot",
		"/v1/rule-artifact-bundle",
		"/v1/runtime-artifact-download",
		"/v1/proxy-rules-bundle-download",
		"/v1/waf-rule-artifact-download",
		"/v1/waf-exclusions-download",
		edgeWAFBlocksUploadPath,
		edgeFPTunerResultUploadPath,
		"/v1/app-deploy-package-download",
		"/v1/app-deploy-baseline-upload",
		"/v1/daemon-log-archive-upload",
		"/v1/remote-ssh/signing-key",
		"/v1/remote-ssh/gateway-stream",
	} {
		if clean == endpoint {
			return "", nil
		}
		if strings.HasSuffix(clean, endpoint) {
			base := strings.TrimSuffix(clean, endpoint)
			if base == "" || base == "/" {
				return "", nil
			}
			return base, nil
		}
	}
	if clean == centerDeviceAPIPathPrefix {
		return "", nil
	}
	if strings.HasSuffix(clean, centerDeviceAPIPathPrefix) {
		base := strings.TrimSuffix(clean, centerDeviceAPIPathPrefix)
		if base == "" || base == "/" {
			return "", nil
		}
		return base, nil
	}
	return clean, nil
}

func centerDeviceAPIURL(centerBaseURL string, endpoint string) (string, error) {
	baseURL, err := normalizeCenterDeviceAPIBaseURL(centerBaseURL)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("center URL is not configured")
	}
	endpoint = strings.TrimSpace(endpoint)
	if !strings.HasPrefix(endpoint, centerDeviceAPIPathPrefix+"/") {
		return "", fmt.Errorf("center API endpoint is invalid")
	}
	basePath := strings.TrimRight(u.Path, "/")
	if basePath == "" {
		u.Path = endpoint
	} else {
		u.Path = basePath + endpoint
	}
	u.RawPath = ""
	return u.String(), nil
}

func centerDeviceConfigSnapshotURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/device-config-snapshot")
}

func centerRuleArtifactBundleURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/rule-artifact-bundle")
}

func centerRuntimeArtifactDownloadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/runtime-artifact-download")
}

func centerProxyRulesBundleDownloadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/proxy-rules-bundle-download")
}

func centerWAFRuleArtifactDownloadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/waf-rule-artifact-download")
}

func centerWAFExclusionsDownloadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/waf-exclusions-download")
}

func centerAppDeployPackageDownloadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/app-deploy-package-download")
}

func centerAppDeployBaselineUploadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/app-deploy-baseline-upload")
}

func centerDaemonLogArchiveUploadURL(centerBaseURL string) (string, error) {
	return centerDeviceAPIURL(centerBaseURL, "/v1/daemon-log-archive-upload")
}

type edgeConfigSnapshotRuleAsset struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	ETag      string `json:"etag"`
	Disabled  bool   `json:"disabled"`
	SizeBytes int    `json:"size_bytes"`
}

func buildEdgeRuleArtifactBundle() (edgeartifactbundle.Build, bool, error) {
	store := getLogsStatsStore()
	if store == nil {
		return edgeartifactbundle.Build{}, false, fmt.Errorf("config DB store is not initialized")
	}
	assets, _, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found || len(assets) == 0 {
		return edgeartifactbundle.Build{}, found, err
	}
	files := make([]edgeartifactbundle.RuleFile, 0, len(assets))
	for _, asset := range assets {
		files = append(files, edgeartifactbundle.RuleFile{
			Path:     asset.Path,
			Kind:     asset.Kind,
			ETag:     asset.ETag,
			Disabled: asset.Disabled,
			Body:     asset.Raw,
		})
	}
	bundle, err := edgeartifactbundle.BuildBundle(files, time.Now().UTC())
	if err != nil {
		return edgeartifactbundle.Build{}, true, err
	}
	return bundle, true, nil
}

func buildEdgeConfigSnapshot(identity edgeDeviceIdentityRecord) (edgeconfigsnapshot.Build, error) {
	builder := edgeconfigsnapshot.New(identity.DeviceID, identity.KeyID, buildinfo.Version, goruntime.Version())
	addGatewayConfigSnapshotDomains(builder, identity.RuleArtifactRevision)
	return builder.Build()
}

func addGatewayConfigSnapshotDomains(builder *edgeconfigsnapshot.Builder, ruleArtifactRevision string) {
	if builder == nil {
		return
	}

	if raw, etag, _, err := loadAppConfigStorage(false); err == nil {
		builder.AddRawDomain(appConfigDomain, etag, []byte(raw))
	} else {
		builder.AddDomainError(appConfigDomain, err)
	}

	proxyRaw, proxyETag, proxyCfg, _, _ := ProxyRulesSnapshot()
	if strings.TrimSpace(proxyRaw) == "" {
		proxyRaw = mustJSON(normalizeProxyRulesConfig(proxyCfg))
	}
	builder.AddRawDomain(proxyConfigDomain, proxyETag, []byte(proxyRaw))

	siteRaw, siteETag, _, _, _ := SiteConfigSnapshot()
	builder.AddRawDomain(siteConfigDomain, siteETag, []byte(siteRaw))

	tlsBindingRaw, tlsBindingETag, _, _, _ := TLSBindingConfigSnapshot()
	builder.AddRawDomain(tlsBindingConfigDomain, tlsBindingETag, []byte(tlsBindingRaw))

	vhostRaw, vhostETag, _, _ := VhostConfigSnapshot()
	builder.AddRawDomain(vhostConfigDomain, vhostETag, []byte(vhostRaw))

	phpRaw, phpETag, _, _ := PHPRuntimeInventorySnapshot()
	builder.AddRawDomain(phpRuntimeInventoryConfigDomain, phpETag, []byte(phpRaw))

	psgiRaw, psgiETag, _, _ := PSGIRuntimeInventorySnapshot()
	builder.AddRawDomain(psgiRuntimeInventoryConfigDomain, psgiETag, []byte(psgiRaw))

	taskRaw, taskETag, _, _, _ := ScheduledTaskConfigSnapshot()
	builder.AddRawDomain(scheduledTaskConfigDomain, taskETag, []byte(taskRaw))

	cacheRaw, cacheETag, cacheCfg, _ := ResponseCacheSnapshot()
	if strings.TrimSpace(cacheRaw) == "" {
		cacheRaw = mustJSON(cacheCfg)
	}
	builder.AddRawDomain(responseCacheConfigBlobKey, cacheETag, []byte(cacheRaw))

	if raw, etag, _, err := snapshotUpstreamRuntimeFile(proxyCfg); err == nil {
		builder.AddRawDomain(upstreamRuntimeConfigDomain, etag, []byte(raw))
	} else {
		builder.AddDomainError(upstreamRuntimeConfigDomain, err)
	}

	store := getLogsStatsStore()
	if store == nil {
		builder.AddWarning("config DB store is not initialized")
		return
	}
	for _, spec := range []policyJSONConfigSpec{
		{Domain: cacheConfigBlobKey},
		{Domain: bypassConfigBlobKey},
		{Domain: countryBlockConfigBlobKey},
		{Domain: rateLimitConfigBlobKey},
		{Domain: botDefenseConfigBlobKey},
		{Domain: semanticConfigBlobKey},
		{Domain: notificationConfigBlobKey},
		{Domain: ipReputationConfigBlobKey},
	} {
		raw, rec, found, err := store.loadActivePolicyJSONConfig(spec)
		if err != nil {
			builder.AddDomainError(spec.Domain, err)
			continue
		}
		if found {
			builder.AddRawDomain(spec.Domain, rec.ETag, raw)
		}
	}
	if names, rec, found, err := store.loadActiveCRSDisabledConfig(); err != nil {
		builder.AddDomainError(crsDisabledConfigDomain, err)
	} else if found {
		builder.AddValueDomain(crsDisabledConfigDomain, rec.ETag, map[string]any{"disabled_rules": names})
	}
	if rules, rec, found, err := store.loadActiveManagedOverrideRules(); err != nil {
		builder.AddDomainError(overrideRulesConfigDomain, err)
	} else if found {
		out := make([]map[string]any, 0, len(rules))
		for _, rule := range rules {
			out = append(out, map[string]any{
				"name": rule.Name,
				"etag": rule.ETag,
				"raw":  string(rule.Raw),
			})
		}
		builder.AddValueDomain(overrideRulesConfigDomain, rec.ETag, out)
	}
	if assets, rec, found, err := store.loadActiveWAFRuleAssets(); err != nil {
		builder.AddDomainError(wafRuleAssetsConfigDomain, err)
	} else if found {
		out := make([]edgeConfigSnapshotRuleAsset, 0, len(assets))
		for _, asset := range assets {
			out = append(out, edgeConfigSnapshotRuleAsset{
				Path:      asset.Path,
				Kind:      asset.Kind,
				ETag:      asset.ETag,
				Disabled:  asset.Disabled,
				SizeBytes: len(asset.Raw),
			})
		}
		builder.AddValueDomain(wafRuleAssetsConfigDomain, rec.ETag, map[string]any{
			"bundle_revision": strings.TrimSpace(ruleArtifactRevision),
			"assets":          out,
		})
	}
	if state, err := store.loadWAFExclusions(); err != nil {
		builder.AddDomainError(wafExclusionsConfigDomain, err)
	} else {
		builder.AddValueDomain(wafExclusionsConfigDomain, state.ETag, edgeWAFExclusionSnapshot(state.Document))
	}
	if cfg, rec, found, err := store.loadActiveRequestCountryGeoIPConfig(); err != nil {
		builder.AddDomainError(requestCountryGeoIPConfigDomain, err)
	} else if found {
		builder.AddValueDomain(requestCountryGeoIPConfigDomain, rec.ETag, map[string]any{
			"present":    cfg.Present,
			"size_bytes": cfg.SizeBytes,
			"summary": map[string]any{
				"edition_ids":               append([]string(nil), cfg.Summary.EditionIDs...),
				"supported_country_edition": cfg.Summary.SupportedCountryEdition,
				"has_account_id":            cfg.Summary.HasAccountID,
				"has_license_key":           cfg.Summary.HasLicenseKey,
			},
		})
	}
	if asset, rec, found, err := store.loadActiveRequestCountryMMDBAsset(); err != nil {
		builder.AddDomainError(requestCountryMMDBConfigDomain, err)
	} else if found {
		builder.AddValueDomain(requestCountryMMDBConfigDomain, rec.ETag, map[string]any{
			"present":      asset.Present,
			"size_bytes":   asset.SizeBytes,
			"content_hash": asset.ContentHash,
		})
	}
}

func loadEdgeDeviceIdentity(store *wafEventStore) (edgeDeviceIdentityRecord, bool, error) {
	if store == nil {
		return edgeDeviceIdentityRecord{}, false, nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return loadEdgeDeviceIdentityUnlocked(store)
}

func loadEdgeDeviceIdentityUnlocked(store *wafEventStore) (edgeDeviceIdentityRecord, bool, error) {
	var rec edgeDeviceIdentityRecord
	err := store.queryRow(`
SELECT device_id, key_id, private_key_pem, public_key_fingerprint_sha256, enrollment_status,
       center_url, center_product_id, center_status_checked_at_unix, center_status_error,
       config_snapshot_revision, config_snapshot_pushed_at_unix, config_snapshot_error,
       rule_artifact_revision, rule_artifact_pushed_at_unix, rule_artifact_error,
       last_enrollment_at_unix, last_enrollment_error, created_at_unix, updated_at_unix
  FROM edge_device_identities
 WHERE identity_id = ?`, edgeDeviceIdentityID).Scan(
		&rec.DeviceID,
		&rec.KeyID,
		&rec.PrivateKeyPEM,
		&rec.PublicKeyFingerprintSHA256,
		&rec.EnrollmentStatus,
		&rec.CenterURL,
		&rec.CenterProductID,
		&rec.CenterStatusCheckedAtUnix,
		&rec.CenterStatusError,
		&rec.ConfigSnapshotRevision,
		&rec.ConfigSnapshotPushedAtUnix,
		&rec.ConfigSnapshotError,
		&rec.RuleArtifactRevision,
		&rec.RuleArtifactPushedAtUnix,
		&rec.RuleArtifactError,
		&rec.LastEnrollmentAtUnix,
		&rec.LastEnrollmentError,
		&rec.CreatedAtUnix,
		&rec.UpdatedAtUnix,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return edgeDeviceIdentityRecord{}, false, nil
	}
	if err != nil {
		return edgeDeviceIdentityRecord{}, false, err
	}
	return rec, true, nil
}

func upsertEdgeDeviceIdentity(store *wafEventStore, rec edgeDeviceIdentityRecord) error {
	if store == nil {
		return errEdgeDeviceIdentityNotFound
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return upsertEdgeDeviceIdentityUnlocked(store, rec)
}

func upsertEdgeDeviceIdentityUnlocked(store *wafEventStore, rec edgeDeviceIdentityRecord) error {
	if store == nil {
		return errEdgeDeviceIdentityNotFound
	}
	defer store.edgeProxyIdentity.Store(nil)
	if rec.CreatedAtUnix <= 0 {
		rec.CreatedAtUnix = time.Now().UTC().Unix()
	}
	if rec.UpdatedAtUnix <= 0 {
		rec.UpdatedAtUnix = rec.CreatedAtUnix
	}
	if rec.EnrollmentStatus == "" {
		rec.EnrollmentStatus = edgeEnrollmentStatusLocal
	}
	result, err := store.exec(`
UPDATE edge_device_identities
   SET device_id = ?,
       key_id = ?,
       private_key_pem = ?,
       public_key_fingerprint_sha256 = ?,
       enrollment_status = ?,
       center_url = ?,
       center_product_id = ?,
       center_status_checked_at_unix = ?,
       center_status_error = ?,
       config_snapshot_revision = ?,
       config_snapshot_pushed_at_unix = ?,
       config_snapshot_error = ?,
       rule_artifact_revision = ?,
       rule_artifact_pushed_at_unix = ?,
       rule_artifact_error = ?,
       last_enrollment_at_unix = ?,
       last_enrollment_error = ?,
       updated_at_unix = ?
 WHERE identity_id = ?`,
		rec.DeviceID,
		rec.KeyID,
		rec.PrivateKeyPEM,
		rec.PublicKeyFingerprintSHA256,
		rec.EnrollmentStatus,
		rec.CenterURL,
		rec.CenterProductID,
		rec.CenterStatusCheckedAtUnix,
		rec.CenterStatusError,
		rec.ConfigSnapshotRevision,
		rec.ConfigSnapshotPushedAtUnix,
		rec.ConfigSnapshotError,
		rec.RuleArtifactRevision,
		rec.RuleArtifactPushedAtUnix,
		rec.RuleArtifactError,
		rec.LastEnrollmentAtUnix,
		rec.LastEnrollmentError,
		rec.UpdatedAtUnix,
		edgeDeviceIdentityID,
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected > 0 {
		return nil
	}
	_, err = store.exec(`
INSERT INTO edge_device_identities
    (identity_id, device_id, key_id, private_key_pem, public_key_fingerprint_sha256,
     enrollment_status, center_url, center_product_id, center_status_checked_at_unix, center_status_error,
     config_snapshot_revision, config_snapshot_pushed_at_unix, config_snapshot_error,
     rule_artifact_revision, rule_artifact_pushed_at_unix, rule_artifact_error,
     last_enrollment_at_unix, last_enrollment_error,
     created_at_unix, updated_at_unix)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		edgeDeviceIdentityID,
		rec.DeviceID,
		rec.KeyID,
		rec.PrivateKeyPEM,
		rec.PublicKeyFingerprintSHA256,
		rec.EnrollmentStatus,
		rec.CenterURL,
		rec.CenterProductID,
		rec.CenterStatusCheckedAtUnix,
		rec.CenterStatusError,
		rec.ConfigSnapshotRevision,
		rec.ConfigSnapshotPushedAtUnix,
		rec.ConfigSnapshotError,
		rec.RuleArtifactRevision,
		rec.RuleArtifactPushedAtUnix,
		rec.RuleArtifactError,
		rec.LastEnrollmentAtUnix,
		rec.LastEnrollmentError,
		rec.CreatedAtUnix,
		rec.UpdatedAtUnix,
	)
	return err
}

func newEdgeDeviceIdentity(requestedDeviceID string, requestedKeyID string) (edgeDeviceIdentityRecord, error) {
	deviceID := strings.TrimSpace(requestedDeviceID)
	if deviceID == "" {
		var err error
		deviceID, err = randomEdgeIdentifier("tky")
		if err != nil {
			return edgeDeviceIdentityRecord{}, err
		}
	}
	keyID := strings.TrimSpace(requestedKeyID)
	if keyID == "" {
		keyID = "default"
	}
	if !edgeDeviceIDPattern.MatchString(deviceID) {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("invalid device_id")
	}
	if !edgeKeyIDPattern.MatchString(keyID) {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("invalid key_id")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("generate device key: %w", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("marshal device private key: %w", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("marshal device public key: %w", err)
	}
	sum := sha256.Sum256(publicDER)
	now := time.Now().UTC().Unix()
	return edgeDeviceIdentityRecord{
		DeviceID:                   deviceID,
		KeyID:                      keyID,
		PrivateKeyPEM:              string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})),
		PublicKeyFingerprintSHA256: hex.EncodeToString(sum[:]),
		EnrollmentStatus:           "local",
		CreatedAtUnix:              now,
		UpdatedAtUnix:              now,
	}, nil
}

func verifyRequestedEdgeIdentity(identity edgeDeviceIdentityRecord, requestedDeviceID string, requestedKeyID string) error {
	deviceID := strings.TrimSpace(requestedDeviceID)
	if deviceID != "" && deviceID != identity.DeviceID {
		return fmt.Errorf("local device identity already exists with a different device_id")
	}
	keyID := strings.TrimSpace(requestedKeyID)
	if keyID != "" && keyID != identity.KeyID {
		return fmt.Errorf("local device identity already exists with a different key_id")
	}
	return nil
}

func edgeCanRequestEnrollment(status string) bool {
	switch normalizeEdgeStatus(status) {
	case "", edgeEnrollmentStatusArchived, edgeEnrollmentStatusFailed, edgeEnrollmentStatusLocal, edgeEnrollmentStatusProductShift, edgeEnrollmentStatusRevoked, edgeEnrollmentStatusUnconfigured:
		return true
	default:
		return false
	}
}

func edgeEnrollmentBlockedMessage(status string) string {
	switch normalizeEdgeStatus(status) {
	case edgeEnrollmentStatusApproved:
		return "device is already approved by Center"
	case edgeEnrollmentStatusPending:
		return "device enrollment is already pending in Center"
	default:
		return "device enrollment cannot be requested from the current status"
	}
}

func signedEdgeDeviceEnrollmentRequest(identity edgeDeviceIdentityRecord) (edgeDeviceEnrollmentWireRequest, error) {
	privateKey, publicKeyDER, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeDeviceEnrollmentWireRequest{}, err
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKeyDER})
	publicPEMB64 := base64.StdEncoding.EncodeToString(publicPEM)
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeDeviceEnrollmentWireRequest{}, err
	}
	req := edgeDeviceEnrollmentWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyPEMB64:            publicPEMB64,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
	}
	req.BodyHash = edgeEnrollmentBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeDeviceStatusRequest(identity edgeDeviceIdentityRecord) (edgeDeviceStatusWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeDeviceStatusWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeDeviceStatusWireRequest{}, err
	}
	req := edgeDeviceStatusWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		RuntimeRole:                "gateway",
		BuildVersion:               clampEdgeText(buildinfo.Version, 128),
		GoVersion:                  clampEdgeText(goruntime.Version(), 64),
	}
	platform := currentEdgeGatewayPlatformMetadata()
	req.OS = platform.OS
	req.Arch = platform.Arch
	req.KernelVersion = platform.KernelVersion
	req.DistroID = platform.DistroID
	req.DistroIDLike = platform.DistroIDLike
	req.DistroVersion = platform.DistroVersion
	req.RuntimeDeploymentSupported = true
	req.RuntimeInventory = currentEdgeRuntimeInventorySummary()
	req.AppDeployCandidates = currentEdgeAppDeployCandidates()
	req.ProxyRuleApplyStatus = edgeProxyRuleApplyStatusSnapshot()
	req.WAFRuleApplyStatus = edgeWAFRuleApplyStatusSnapshot()
	req.AppDeployApplyStatus = edgeAppDeployApplyStatusSnapshot()
	req.BodyHash = edgeDeviceStatusBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func currentEdgeRuntimeInventorySummary() []edgeDeviceRuntimeSummary {
	out := make([]edgeDeviceRuntimeSummary, 0, 8)
	_, _, phpInventory, _ := PHPRuntimeInventorySnapshot()
	phpTargetsByRuntime := edgePHPRuntimeGeneratedTargets()
	phpRunningByRuntime := edgePHPRuntimeRunningState()
	for _, runtime := range phpInventory.Runtimes {
		runtimeID := clampEdgeMetadataText(runtime.RuntimeID, 64)
		if runtimeID == "" {
			continue
		}
		targets := phpTargetsByRuntime[runtimeID]
		summary := edgeDeviceRuntimeSummary{
			RuntimeFamily:       "php-fpm",
			RuntimeID:           runtimeID,
			DisplayName:         clampEdgeMetadataText(runtime.DisplayName, 128),
			DetectedVersion:     clampEdgeMetadataText(runtime.DetectedVersion, 128),
			Source:              clampEdgeMetadataText(runtime.Source, 32),
			Available:           runtime.Available,
			AvailabilityMessage: clampEdgeMetadataText(runtime.AvailabilityMessage, 256),
			ModuleCount:         len(runtime.Modules),
			UsageReported:       true,
			AppCount:            len(targets),
			GeneratedTargets:    targets,
			ProcessRunning:      phpRunningByRuntime[runtimeID],
			ArtifactRevision:    normalizeEdgeHex64(runtime.ArtifactRevision),
			ArtifactHash:        normalizeEdgeHex64(runtime.SHA256),
		}
		if summary.ArtifactRevision != "" && summary.ArtifactHash != "" {
			summary.ApplyState = "installed"
		}
		out = append(out, summary)
	}
	_, _, psgiInventory, _ := PSGIRuntimeInventorySnapshot()
	psgiTargetsByRuntime := edgePSGIRuntimeGeneratedTargets()
	psgiRunningByRuntime := edgePSGIRuntimeRunningState()
	for _, runtime := range psgiInventory.Runtimes {
		runtimeID := clampEdgeMetadataText(runtime.RuntimeID, 64)
		if runtimeID == "" {
			continue
		}
		targets := psgiTargetsByRuntime[runtimeID]
		summary := edgeDeviceRuntimeSummary{
			RuntimeFamily:       "psgi",
			RuntimeID:           runtimeID,
			DisplayName:         clampEdgeMetadataText(runtime.DisplayName, 128),
			DetectedVersion:     clampEdgeMetadataText(runtime.DetectedVersion, 128),
			Source:              clampEdgeMetadataText(runtime.Source, 32),
			Available:           runtime.Available,
			AvailabilityMessage: clampEdgeMetadataText(runtime.AvailabilityMessage, 256),
			ModuleCount:         len(runtime.Modules),
			UsageReported:       true,
			AppCount:            len(targets),
			GeneratedTargets:    targets,
			ProcessRunning:      psgiRunningByRuntime[runtimeID],
			ArtifactRevision:    normalizeEdgeHex64(runtime.ArtifactRevision),
			ArtifactHash:        normalizeEdgeHex64(runtime.SHA256),
		}
		if summary.ArtifactRevision != "" && summary.ArtifactHash != "" {
			summary.ApplyState = "installed"
		}
		out = append(out, summary)
	}
	applyStatuses := edgeRuntimeApplyStatusSnapshot()
	seen := make(map[string]struct{}, len(out))
	for i := range out {
		key := edgeRuntimeAssignmentKey(out[i].RuntimeFamily, out[i].RuntimeID)
		seen[key] = struct{}{}
		if status, ok := applyStatuses[key]; ok {
			out[i].ApplyState = clampEdgeMetadataText(status.ApplyState, 32)
			out[i].ApplyError = clampEdgeMetadataText(status.ApplyError, 256)
			out[i].ArtifactRevision = normalizeEdgeHex64(status.ArtifactRevision)
			if status.ArtifactHash != "" {
				out[i].ArtifactHash = normalizeEdgeHex64(status.ArtifactHash)
			}
		}
	}
	for key, status := range applyStatuses {
		if _, ok := seen[key]; ok || strings.TrimSpace(status.ApplyState) == "" {
			continue
		}
		out = append(out, edgeDeviceRuntimeSummary{
			RuntimeFamily:    status.RuntimeFamily,
			RuntimeID:        status.RuntimeID,
			Source:           "center",
			Available:        false,
			UsageReported:    true,
			ArtifactRevision: normalizeEdgeHex64(status.ArtifactRevision),
			ArtifactHash:     normalizeEdgeHex64(status.ArtifactHash),
			ApplyState:       clampEdgeMetadataText(status.ApplyState, 32),
			ApplyError:       clampEdgeMetadataText(status.ApplyError, 256),
		})
	}
	sortEdgeRuntimeSummaries(out)
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func edgePHPRuntimeGeneratedTargets() map[string][]string {
	out := map[string][]string{}
	for _, mat := range PHPRuntimeMaterializationSnapshot() {
		runtimeID := clampEdgeMetadataText(mat.RuntimeID, 64)
		if runtimeID == "" {
			continue
		}
		targets := append([]string(nil), mat.GeneratedTarget...)
		for i := range targets {
			targets[i] = clampEdgeMetadataText(targets[i], 128)
		}
		targets = uniqueSortedNonEmptyStrings(targets, 64)
		out[runtimeID] = targets
	}
	return out
}

func edgePHPRuntimeRunningState() map[string]bool {
	out := map[string]bool{}
	for _, proc := range PHPRuntimeProcessSnapshot() {
		runtimeID := clampEdgeMetadataText(proc.RuntimeID, 64)
		if runtimeID == "" {
			continue
		}
		out[runtimeID] = proc.Running
	}
	return out
}

func edgePSGIRuntimeGeneratedTargets() map[string][]string {
	out := map[string][]string{}
	for _, mat := range PSGIRuntimeMaterializationSnapshot() {
		runtimeID := clampEdgeMetadataText(mat.RuntimeID, 64)
		if runtimeID == "" {
			continue
		}
		target := clampEdgeMetadataText(mat.GeneratedTarget, 128)
		out[runtimeID] = append(out[runtimeID], target)
	}
	for runtimeID, targets := range out {
		out[runtimeID] = uniqueSortedNonEmptyStrings(targets, 64)
	}
	return out
}

func edgePSGIRuntimeRunningState() map[string]bool {
	out := map[string]bool{}
	for _, proc := range PSGIRuntimeProcessSnapshot() {
		runtimeID := clampEdgeMetadataText(proc.RuntimeID, 64)
		if runtimeID == "" {
			continue
		}
		out[runtimeID] = out[runtimeID] || proc.Running
	}
	return out
}

func runningEdgePSGIProcessIDs(runtimeID string) []string {
	runtimeID = clampEdgeMetadataText(runtimeID, 64)
	out := []string{}
	for _, proc := range PSGIRuntimeProcessSnapshot() {
		if !proc.Running || clampEdgeMetadataText(proc.RuntimeID, 64) != runtimeID {
			continue
		}
		processID := normalizeConfigToken(proc.ProcessID)
		if processID != "" {
			out = append(out, processID)
		}
	}
	sort.Strings(out)
	return out
}

func currentEdgeAppDeployCandidates() []edgeAppDeployCandidate {
	vhosts := currentVhostConfig().Vhosts
	out := make([]edgeAppDeployCandidate, 0, len(vhosts))
	for _, vhost := range vhosts {
		appID := edgeAppDeployAppIDForVhost(vhost)
		if appID == "" {
			continue
		}
		family := normalizeVhostMode(vhost.Mode)
		runtimeID := clampEdgeMetadataText(vhost.RuntimeID, 64)
		if ok, _ := edgeRuntimeAvailableForAppDeploy(family, runtimeID); !ok {
			continue
		}
		var roots []edgeAppDeployRoot
		switch family {
		case "php-fpm":
			roots = append(roots, edgePHPFPMAppDeployRoots(appID, vhost)...)
		case "psgi":
			if strings.TrimSpace(vhost.AppRoot) != "" {
				roots = append(roots, edgeAppDeployRoot{
					RootID:        "app_root",
					RuntimeField:  "app_root",
					SourcePath:    edgeAppDeploySafeSourcePathForApp(vhost.AppRoot, appID),
					PackagePrefix: "app",
					TargetSubpath: "app",
					Required:      true,
				})
			}
			if strings.TrimSpace(vhost.DocumentRoot) != "" {
				roots = append(roots, edgeAppDeployRoot{
					RootID:        "document_root",
					RuntimeField:  "document_root",
					SourcePath:    edgeAppDeploySafeSourcePathForApp(vhost.DocumentRoot, appID),
					PackagePrefix: "static",
					TargetSubpath: "static",
					Required:      true,
				})
			}
		case "daemon":
			if strings.TrimSpace(vhost.AppRoot) != "" {
				roots = append(roots, edgeAppDeployRoot{
					RootID:         "app_root",
					RuntimeField:   "app_root",
					SourcePath:     edgeAppDeploySafeSourcePathForApp(vhost.AppRoot, appID),
					PackagePrefix:  "app",
					TargetSubpath:  "app",
					RuntimeSubpath: "app",
					Required:       true,
				})
			}
		default:
			continue
		}
		if len(roots) == 0 {
			continue
		}
		out = append(out, edgeAppDeployCandidate{
			AppID:         appID,
			RuntimeFamily: family,
			RuntimeID:     runtimeID,
			Roots:         roots,
			Managed:       edgeVhostAppDeployManaged(appID, vhost, roots),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AppID < out[j].AppID
	})
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func edgeRuntimeAvailableForAppDeploy(family string, runtimeID string) (bool, string) {
	family = strings.ToLower(strings.TrimSpace(family))
	runtimeID = clampEdgeMetadataText(runtimeID, 64)
	switch family {
	case "php-fpm":
		if runtimeID == "" {
			return false, "Runtime Apps binding runtime_id is empty"
		}
		for _, runtime := range currentPHPRuntimeInventoryConfig().Runtimes {
			if strings.TrimSpace(runtime.RuntimeID) != runtimeID {
				continue
			}
			if !runtime.Available {
				return false, "php-fpm runtime " + runtimeID + " is unavailable" + runtimeAvailabilitySuffix(runtime.AvailabilityMessage)
			}
			return true, ""
		}
		return false, "php-fpm runtime " + runtimeID + " is not installed"
	case "psgi":
		if runtimeID == "" {
			return false, "Runtime Apps binding runtime_id is empty"
		}
		for _, runtime := range currentPSGIRuntimeInventoryConfig().Runtimes {
			if strings.TrimSpace(runtime.RuntimeID) != runtimeID {
				continue
			}
			if !runtime.Available {
				return false, "psgi runtime " + runtimeID + " is unavailable" + runtimeAvailabilitySuffix(runtime.AvailabilityMessage)
			}
			return true, ""
		}
		return false, "psgi runtime " + runtimeID + " is not installed"
	case "daemon":
		return true, ""
	default:
		return false, "Runtime Apps binding family is unsupported"
	}
}

func edgePHPFPMAppDeployRoots(appID string, vhost VhostConfig) []edgeAppDeployRoot {
	docRoot := strings.TrimSpace(vhost.DocumentRoot)
	if docRoot == "" {
		return nil
	}
	cleaned := path.Clean(strings.ReplaceAll(docRoot, "\\", "/"))
	if strings.EqualFold(path.Base(cleaned), "public") {
		sourcePath := edgeAppDeploySafeSourcePathForApp(path.Dir(cleaned), appID)
		if sourcePath != "." && sourcePath != "" {
			return []edgeAppDeployRoot{{
				RootID:         "source_root",
				RuntimeField:   "document_root",
				SourcePath:     sourcePath,
				PackagePrefix:  "",
				TargetSubpath:  "",
				RuntimeSubpath: "public",
				Required:       true,
			}}
		}
	}
	return []edgeAppDeployRoot{{
		RootID:         "document_root",
		RuntimeField:   "document_root",
		SourcePath:     edgeAppDeploySafeSourcePathForApp(docRoot, appID),
		PackagePrefix:  "public",
		TargetSubpath:  "public",
		RuntimeSubpath: "public",
		Required:       true,
	}}
}

func edgeAppDeploySafeSourcePath(value string) string {
	cleaned, ok := cleanEdgeAppDeployLocalPath(value)
	if !ok {
		return ""
	}
	return cleaned
}

func edgeAppDeploySafeSourcePathForApp(value string, appID string) string {
	cleaned := edgeAppDeploySafeSourcePath(value)
	if cleaned == "" || !edgeAppDeploySourcePathAllowedForApp(cleaned, appID) {
		return ""
	}
	return cleaned
}

func edgeAppDeployAppIDForVhost(vhost VhostConfig) string {
	for _, candidate := range []string{vhost.GeneratedTarget, vhost.Name, vhost.LinkedUpstreamName} {
		if id := normalizeEdgeAppDeployID(candidate); id != "" {
			return id
		}
	}
	return ""
}

func edgeVhostAppDeployManaged(appID string, vhost VhostConfig, roots []edgeAppDeployRoot) bool {
	if appID == "" || len(roots) == 0 {
		return false
	}
	managedRoot, err := filepath.Abs(filepath.Join("data", "app-deployments", appID))
	if err != nil {
		return false
	}
	currentAbs := filepath.Join(managedRoot, "current")
	for _, root := range roots {
		runtimePath := edgeRuntimePathForDeployRoot(vhost, root.RuntimeField)
		if runtimePath == "" {
			return false
		}
		targetAbs, err := filepath.Abs(filepath.Clean(runtimePath))
		if err != nil {
			return false
		}
		expected := filepath.Join(currentAbs, filepath.FromSlash(edgeAppDeployRuntimeSubpath(root)))
		if filepath.Clean(targetAbs) != filepath.Clean(expected) {
			return false
		}
	}
	return true
}

func sortEdgeRuntimeSummaries(items []edgeDeviceRuntimeSummary) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].RuntimeFamily != items[j].RuntimeFamily {
			return items[i].RuntimeFamily < items[j].RuntimeFamily
		}
		return items[i].RuntimeID < items[j].RuntimeID
	})
}

func uniqueSortedNonEmptyStrings(items []string, limit int) []string {
	if len(items) == 0 || limit <= 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func edgeRuntimeAssignmentKey(runtimeFamily, runtimeID string) string {
	return strings.TrimSpace(runtimeFamily) + "\x00" + strings.TrimSpace(runtimeID)
}

func edgeRuntimeApplyStatusSnapshot() map[string]edgeRuntimeApplyStatus {
	edgeRuntimeApplyStatusMu.RLock()
	defer edgeRuntimeApplyStatusMu.RUnlock()
	out := make(map[string]edgeRuntimeApplyStatus, len(edgeRuntimeApplyStatuses))
	for key, status := range edgeRuntimeApplyStatuses {
		out[key] = status
	}
	return out
}

func setEdgeRuntimeApplyStatus(status edgeRuntimeApplyStatus) {
	status.RuntimeFamily, status.RuntimeID, _ = normalizeEdgeRuntimeAssignmentIdentity(status.RuntimeFamily, status.RuntimeID)
	if status.RuntimeFamily == "" || status.RuntimeID == "" {
		return
	}
	status.ArtifactRevision = normalizeEdgeHex64(status.ArtifactRevision)
	status.ArtifactHash = normalizeEdgeHex64(status.ArtifactHash)
	status.ApplyState = clampEdgeMetadataText(status.ApplyState, 32)
	status.ApplyError = clampEdgeMetadataText(status.ApplyError, 256)
	edgeRuntimeApplyStatusMu.Lock()
	edgeRuntimeApplyStatuses[edgeRuntimeAssignmentKey(status.RuntimeFamily, status.RuntimeID)] = status
	edgeRuntimeApplyStatusMu.Unlock()
}

func edgeProxyRuleApplyStatusSnapshot() *edgeProxyRuleApplyStatus {
	edgeProxyRuleApplyStatusMu.RLock()
	defer edgeProxyRuleApplyStatusMu.RUnlock()
	if edgeProxyRuleApplyStatusCurrent == nil {
		return nil
	}
	out := *edgeProxyRuleApplyStatusCurrent
	return &out
}

func setEdgeProxyRuleApplyStatus(status edgeProxyRuleApplyStatus) {
	status.DesiredBundleRevision = normalizeEdgeHex64(status.DesiredBundleRevision)
	status.LocalProxyETag = clampEdgeMetadataText(status.LocalProxyETag, 128)
	status.ApplyState = clampEdgeMetadataText(status.ApplyState, 32)
	status.ApplyError = clampEdgeMetadataText(status.ApplyError, 256)
	if status.DesiredBundleRevision == "" && status.LocalProxyETag == "" && status.ApplyState == "" && status.ApplyError == "" {
		return
	}
	edgeProxyRuleApplyStatusMu.Lock()
	edgeProxyRuleApplyStatusCurrent = &status
	edgeProxyRuleApplyStatusMu.Unlock()
}

func edgeWAFRuleApplyStatusSnapshot() *edgeWAFRuleApplyStatus {
	edgeWAFRuleApplyStatusMu.RLock()
	defer edgeWAFRuleApplyStatusMu.RUnlock()
	if edgeWAFRuleApplyStatusCurrent == nil {
		return nil
	}
	out := *edgeWAFRuleApplyStatusCurrent
	return &out
}

func setEdgeWAFRuleApplyStatus(status edgeWAFRuleApplyStatus) {
	status.DesiredBundleRevision = normalizeEdgeHex64(status.DesiredBundleRevision)
	status.LocalBundleRevision = normalizeEdgeHex64(status.LocalBundleRevision)
	status.ApplyState = clampEdgeMetadataText(status.ApplyState, 32)
	status.ApplyError = clampEdgeMetadataText(status.ApplyError, 256)
	if status.DesiredBundleRevision == "" && status.LocalBundleRevision == "" && status.ApplyState == "" && status.ApplyError == "" {
		return
	}
	edgeWAFRuleApplyStatusMu.Lock()
	edgeWAFRuleApplyStatusCurrent = &status
	edgeWAFRuleApplyStatusMu.Unlock()
}

func edgeAppDeployApplyStatusSnapshot() []edgeAppDeployApplyStatus {
	persisted := currentEdgeAppDeployStateStatuses()
	edgeAppDeployApplyStatusMu.RLock()
	defer edgeAppDeployApplyStatusMu.RUnlock()
	out := make([]edgeAppDeployApplyStatus, 0, len(edgeAppDeployApplyStatuses)+len(persisted))
	seen := make(map[string]struct{}, len(edgeAppDeployApplyStatuses))
	for _, status := range edgeAppDeployApplyStatuses {
		out = append(out, status)
		seen[status.AppID] = struct{}{}
	}
	for _, status := range persisted {
		if _, ok := seen[status.AppID]; ok {
			continue
		}
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AppID < out[j].AppID
	})
	return out
}

func setEdgeAppDeployApplyStatus(status edgeAppDeployApplyStatus) {
	status.AppID = normalizeEdgeAppDeployID(status.AppID)
	status.DesiredPackageRevision = normalizeEdgeHex64(status.DesiredPackageRevision)
	status.LocalPackageRevision = normalizeEdgeHex64(status.LocalPackageRevision)
	status.LocalPackageHash = normalizeEdgeHex64(status.LocalPackageHash)
	status.ApplyState = clampEdgeMetadataText(status.ApplyState, 32)
	status.ApplyError = clampEdgeDeployText(status.ApplyError, 2048)
	status.OutputTail = clampEdgeDeployText(status.OutputTail, appdeploybundle.MaxScriptOutputBytes)
	if status.AppID == "" || status.ApplyState == "" {
		return
	}
	edgeAppDeployApplyStatusMu.Lock()
	edgeAppDeployApplyStatuses[status.AppID] = status
	edgeAppDeployApplyStatusMu.Unlock()
}

func pruneCompletedEdgeProxyRuleApplyStatus(assignment *edgeProxyRuleDeviceAssignment) {
	if assignment != nil {
		return
	}
	edgeProxyRuleApplyStatusMu.Lock()
	defer edgeProxyRuleApplyStatusMu.Unlock()
	if edgeProxyRuleApplyStatusCurrent == nil {
		return
	}
	switch edgeProxyRuleApplyStatusCurrent.ApplyState {
	case "applied", "failed", "blocked":
		edgeProxyRuleApplyStatusCurrent = nil
	}
}

func pruneCompletedEdgeWAFRuleApplyStatus(assignment *edgeWAFRuleDeviceAssignment) {
	if assignment != nil {
		return
	}
	edgeWAFRuleApplyStatusMu.Lock()
	defer edgeWAFRuleApplyStatusMu.Unlock()
	if edgeWAFRuleApplyStatusCurrent == nil {
		return
	}
	switch edgeWAFRuleApplyStatusCurrent.ApplyState {
	case "applied", "failed", "blocked":
		edgeWAFRuleApplyStatusCurrent = nil
	}
}

func pruneCompletedEdgeAppDeployApplyStatuses(assignment *edgeAppDeployDeviceAssignment) {
	if assignment != nil {
		return
	}
	edgeAppDeployApplyStatusMu.Lock()
	for key, status := range edgeAppDeployApplyStatuses {
		switch status.ApplyState {
		case "applied", "failed", "failed_after_switch", "blocked":
			delete(edgeAppDeployApplyStatuses, key)
		}
	}
	edgeAppDeployApplyStatusMu.Unlock()
}

func pruneCompletedEdgeRuntimeApplyStatuses(assignments []edgeRuntimeDeviceAssignment) {
	desired := make(map[string]struct{}, len(assignments))
	for _, assignment := range assignments {
		family, runtimeID, err := normalizeEdgeRuntimeAssignmentIdentity(assignment.RuntimeFamily, assignment.RuntimeID)
		if err != nil {
			continue
		}
		desired[edgeRuntimeAssignmentKey(family, runtimeID)] = struct{}{}
	}
	edgeRuntimeApplyStatusMu.Lock()
	for key, status := range edgeRuntimeApplyStatuses {
		if status.ApplyState != "removed" {
			continue
		}
		if _, ok := desired[key]; !ok {
			delete(edgeRuntimeApplyStatuses, key)
		}
	}
	edgeRuntimeApplyStatusMu.Unlock()
}

func beginEdgeProxyRuleAssignmentOp() bool {
	edgeProxyRuleAssignmentMu.Lock()
	defer edgeProxyRuleAssignmentMu.Unlock()
	if edgeProxyRuleAssignmentActive {
		return false
	}
	edgeProxyRuleAssignmentActive = true
	return true
}

func endEdgeProxyRuleAssignmentOp() {
	edgeProxyRuleAssignmentMu.Lock()
	edgeProxyRuleAssignmentActive = false
	edgeProxyRuleAssignmentMu.Unlock()
}

func beginEdgeWAFRuleAssignmentOp() bool {
	edgeWAFRuleAssignmentMu.Lock()
	defer edgeWAFRuleAssignmentMu.Unlock()
	if edgeWAFRuleAssignmentActive {
		return false
	}
	edgeWAFRuleAssignmentActive = true
	return true
}

func endEdgeWAFRuleAssignmentOp() {
	edgeWAFRuleAssignmentMu.Lock()
	edgeWAFRuleAssignmentActive = false
	edgeWAFRuleAssignmentMu.Unlock()
}

func beginEdgeRuntimeAssignmentOp(runtimeFamily, runtimeID string) bool {
	key := edgeRuntimeAssignmentKey(runtimeFamily, runtimeID)
	edgeRuntimeAssignmentMu.Lock()
	defer edgeRuntimeAssignmentMu.Unlock()
	if _, ok := edgeRuntimeAssignmentActive[key]; ok {
		return false
	}
	edgeRuntimeAssignmentActive[key] = struct{}{}
	return true
}

func endEdgeRuntimeAssignmentOp(runtimeFamily, runtimeID string) {
	key := edgeRuntimeAssignmentKey(runtimeFamily, runtimeID)
	edgeRuntimeAssignmentMu.Lock()
	delete(edgeRuntimeAssignmentActive, key)
	edgeRuntimeAssignmentMu.Unlock()
}

func beginEdgeAppDeployAssignmentOp(appID string) bool {
	appID = normalizeEdgeAppDeployID(appID)
	if appID == "" {
		return false
	}
	edgeAppDeployAssignmentMu.Lock()
	defer edgeAppDeployAssignmentMu.Unlock()
	if _, ok := edgeAppDeployAssignmentActive[appID]; ok {
		return false
	}
	edgeAppDeployAssignmentActive[appID] = struct{}{}
	return true
}

func endEdgeAppDeployAssignmentOp(appID string) {
	appID = normalizeEdgeAppDeployID(appID)
	edgeAppDeployAssignmentMu.Lock()
	delete(edgeAppDeployAssignmentActive, appID)
	edgeAppDeployAssignmentMu.Unlock()
}

func applyEdgeProxyRuleAssignment(ctx context.Context, identity edgeDeviceIdentityRecord, assignment *edgeProxyRuleDeviceAssignment) {
	if assignment == nil {
		return
	}
	normalized, ok := normalizeEdgeProxyRuleAssignment(*assignment)
	if !ok {
		return
	}
	if !beginEdgeProxyRuleAssignmentOp() {
		return
	}
	defer endEdgeProxyRuleAssignmentOp()

	status := edgeProxyRuleApplyStatus{
		DesiredBundleRevision: normalized.BundleRevision,
		ApplyState:            "applying",
	}
	setEdgeProxyRuleApplyStatus(status)

	_, currentETag, _, _, _ := ProxyRulesSnapshot()
	if normalized.SourceProxyETag == "" {
		status.ApplyState = "blocked"
		status.LocalProxyETag = currentETag
		status.ApplyError = "proxy rules assignment is missing base etag"
		setEdgeProxyRuleApplyStatus(status)
		return
	}
	if !edgeProxyRuleAssignmentBaseMatches(currentETag, normalized.SourceProxyETag) {
		status.ApplyState = "blocked"
		status.LocalProxyETag = currentETag
		status.ApplyError = "local proxy rules changed after assignment"
		setEdgeProxyRuleApplyStatus(status)
		return
	}

	raw, err := downloadEdgeProxyRuleBundle(ctx, identity, normalized)
	if err != nil {
		status.ApplyState = "failed"
		status.LocalProxyETag = currentETag
		status.ApplyError = edgeconfigsnapshot.RedactURLsInText(err.Error())
		setEdgeProxyRuleApplyStatus(status)
		return
	}
	if err := checkProxyRulesNotRedacted(raw); err != nil {
		status.ApplyState = "failed"
		status.LocalProxyETag = currentETag
		status.ApplyError = edgeconfigsnapshot.RedactURLsInText(err.Error())
		setEdgeProxyRuleApplyStatus(status)
		return
	}
	nextETag, _, err := applyProxyRulesRaw(currentETag, string(raw), "center:"+identity.DeviceID)
	if err != nil {
		var conflict proxyRulesConflictError
		if asProxyRulesConflict(err, &conflict) {
			status.ApplyState = "blocked"
			status.LocalProxyETag = conflict.CurrentETag
			status.ApplyError = "local proxy rules changed during assignment"
			setEdgeProxyRuleApplyStatus(status)
			return
		}
		status.ApplyState = "failed"
		status.LocalProxyETag = currentETag
		status.ApplyError = edgeconfigsnapshot.RedactURLsInText(err.Error())
		setEdgeProxyRuleApplyStatus(status)
		return
	}
	status.ApplyState = "applied"
	status.LocalProxyETag = nextETag
	status.ApplyError = ""
	setEdgeProxyRuleApplyStatus(status)
}

func edgeProxyRuleAssignmentBaseMatches(currentETag, sourceETag string) bool {
	currentETag = strings.TrimSpace(currentETag)
	sourceETag = strings.TrimSpace(sourceETag)
	if currentETag == "" || sourceETag == "" {
		return false
	}
	return currentETag == sourceETag || configVersionETagSameContent(currentETag, sourceETag)
}

func normalizeEdgeProxyRuleAssignment(in edgeProxyRuleDeviceAssignment) (edgeProxyRuleDeviceAssignment, bool) {
	out := edgeProxyRuleDeviceAssignment{
		BundleRevision:  normalizeEdgeHex64(in.BundleRevision),
		PayloadHash:     normalizeEdgeHex64(in.PayloadHash),
		PayloadETag:     clampEdgeMetadataText(in.PayloadETag, 128),
		SourceProxyETag: clampEdgeMetadataText(in.SourceProxyETag, 128),
		SizeBytes:       in.SizeBytes,
		AssignedAtUnix:  in.AssignedAtUnix,
	}
	if out.BundleRevision == "" || out.PayloadHash == "" || out.PayloadETag == "" {
		return edgeProxyRuleDeviceAssignment{}, false
	}
	if out.SizeBytes < 0 || out.SizeBytes > edgeProxyRuleBundleMaxBytes {
		return edgeProxyRuleDeviceAssignment{}, false
	}
	return out, true
}

func downloadEdgeProxyRuleBundle(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeProxyRuleDeviceAssignment) ([]byte, error) {
	downloadURL, err := centerProxyRulesBundleDownloadURL(identity.CenterURL)
	if err != nil {
		return nil, err
	}
	wireReq, err := signedEdgeProxyRulesBundleDownloadRequest(identity, assignment)
	if err != nil {
		return nil, err
	}
	maxBytes := assignment.SizeBytes
	if maxBytes <= 0 {
		maxBytes = edgeProxyRuleBundleMaxBytes
	}
	centerHTTPStatus, body, err := sendEdgeProxyRulesBundleDownload(ctx, downloadURL, wireReq, maxBytes)
	if err != nil {
		return nil, err
	}
	if centerHTTPStatus < 200 || centerHTTPStatus >= 300 {
		return nil, fmt.Errorf("%s", centerHTTPErrorMessage("center proxy rules bundle download failed", centerHTTPStatus, body))
	}
	if len(body) == 0 || len(body) > edgeProxyRuleBundleMaxBytes {
		return nil, fmt.Errorf("proxy rules bundle size is invalid")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != assignment.PayloadHash {
		return nil, fmt.Errorf("proxy rules bundle hash mismatch")
	}
	if etag := bypassconf.ComputeETag(body); etag != assignment.PayloadETag {
		return nil, fmt.Errorf("proxy rules bundle etag mismatch")
	}
	return body, nil
}

func applyEdgeWAFRuleAssignment(ctx context.Context, identity *edgeDeviceIdentityRecord, assignment *edgeWAFRuleDeviceAssignment) {
	if identity == nil || assignment == nil {
		return
	}
	normalized, ok := normalizeEdgeWAFRuleAssignment(*assignment)
	if !ok {
		return
	}
	if !beginEdgeWAFRuleAssignmentOp() {
		return
	}
	defer endEdgeWAFRuleAssignmentOp()

	status := edgeWAFRuleApplyStatus{
		DesiredBundleRevision: normalized.BundleRevision,
		ApplyState:            "applying",
	}
	setEdgeWAFRuleApplyStatus(status)

	currentRevision, err := currentEdgeWAFRuleBundleRevision()
	if err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeWAFRuleApplyStatus(status)
		return
	}
	status.LocalBundleRevision = currentRevision
	if normalized.BaseBundleRevision != "" && currentRevision != normalized.BaseBundleRevision {
		status.ApplyState = "blocked"
		status.ApplyError = "local WAF rules changed after assignment"
		setEdgeWAFRuleApplyStatus(status)
		return
	}

	artifact, err := downloadEdgeWAFRuleArtifact(ctx, *identity, normalized)
	if err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeWAFRuleApplyStatus(status)
		return
	}
	if err := applyEdgeWAFRuleArtifactBundle(artifact, "center:"+identity.DeviceID); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeWAFRuleApplyStatus(status)
		return
	}
	now := time.Now().UTC().Unix()
	identity.RuleArtifactRevision = artifact.Revision
	identity.RuleArtifactPushedAtUnix = now
	identity.RuleArtifactError = ""
	status.LocalBundleRevision = artifact.Revision
	status.ApplyState = "applied"
	status.ApplyError = ""
	setEdgeWAFRuleApplyStatus(status)
}

func currentEdgeWAFRuleBundleRevision() (string, error) {
	bundle, found, err := buildEdgeRuleArtifactBundle()
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("current WAF rule assets are not initialized")
	}
	return bundle.Revision, nil
}

func normalizeEdgeWAFRuleAssignment(in edgeWAFRuleDeviceAssignment) (edgeWAFRuleDeviceAssignment, bool) {
	out := edgeWAFRuleDeviceAssignment{
		BundleRevision:     normalizeEdgeHex64(in.BundleRevision),
		BaseBundleRevision: normalizeEdgeHex64(in.BaseBundleRevision),
		CompressedSize:     in.CompressedSize,
		UncompressedSize:   in.UncompressedSize,
		FileCount:          in.FileCount,
		AssignedAtUnix:     in.AssignedAtUnix,
	}
	if out.BundleRevision == "" {
		return edgeWAFRuleDeviceAssignment{}, false
	}
	if out.CompressedSize <= 0 || out.CompressedSize > edgeartifactbundle.MaxCompressedBytes ||
		out.UncompressedSize <= 0 || out.UncompressedSize > edgeartifactbundle.MaxUncompressedBytes ||
		out.FileCount <= 0 || out.FileCount > edgeartifactbundle.MaxFiles {
		return edgeWAFRuleDeviceAssignment{}, false
	}
	return out, true
}

func downloadEdgeWAFRuleArtifact(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeWAFRuleDeviceAssignment) (edgeartifactbundle.Parsed, error) {
	downloadURL, err := centerWAFRuleArtifactDownloadURL(identity.CenterURL)
	if err != nil {
		return edgeartifactbundle.Parsed{}, err
	}
	wireReq, err := signedEdgeWAFRuleArtifactDownloadRequest(identity, assignment)
	if err != nil {
		return edgeartifactbundle.Parsed{}, err
	}
	httpStatus, body, err := sendEdgeWAFRuleArtifactDownload(ctx, downloadURL, wireReq, assignment.CompressedSize)
	if err != nil {
		return edgeartifactbundle.Parsed{}, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return edgeartifactbundle.Parsed{}, fmt.Errorf("%s", centerHTTPErrorMessage("center WAF rule artifact download failed", httpStatus, body))
	}
	if int64(len(body)) != assignment.CompressedSize {
		return edgeartifactbundle.Parsed{}, fmt.Errorf("WAF rule artifact compressed size mismatch")
	}
	parsed, err := edgeartifactbundle.Parse(body)
	if err != nil {
		return edgeartifactbundle.Parsed{}, err
	}
	if parsed.Revision != assignment.BundleRevision ||
		parsed.CompressedSize != assignment.CompressedSize ||
		parsed.UncompressedSize != assignment.UncompressedSize ||
		parsed.FileCount != assignment.FileCount {
		return edgeartifactbundle.Parsed{}, fmt.Errorf("WAF rule artifact metadata mismatch")
	}
	return parsed, nil
}

func applyEdgeWAFRuleArtifactBundle(parsed edgeartifactbundle.Parsed, actor string) error {
	if parsed.Revision == "" || len(parsed.Files) == 0 {
		return fmt.Errorf("WAF rule artifact is empty")
	}
	store := getLogsStatsStore()
	if store == nil {
		return fmt.Errorf("config DB store is not initialized")
	}
	currentAssets, currentRec, found, err := store.loadActiveWAFRuleAssets()
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("current WAF rule assets are not initialized")
	}
	next := make([]wafRuleAssetVersion, 0, len(parsed.Files))
	for _, file := range parsed.Files {
		next = append(next, wafRuleAssetVersion{
			Path:     file.Path,
			Kind:     file.Kind,
			Raw:      append([]byte(nil), file.Body...),
			ETag:     file.ETag,
			Disabled: file.Disabled,
		})
	}
	normalizedNext := normalizeWAFRuleAssets(next)
	if len(normalizedNext) != len(next) {
		return fmt.Errorf("WAF rule artifact contains unsupported asset paths")
	}
	nextRec, _, err := store.writeWAFRuleAssetsVersion(
		currentRec.ETag,
		normalizedNext,
		configVersionSourceApply,
		actor,
		"center WAF rule artifact assignment",
		0,
	)
	if err != nil {
		if errors.Is(err, errConfigVersionConflict) {
			return fmt.Errorf("local WAF rules changed during assignment")
		}
		return err
	}
	if err := reloadWAFRuleAssetsAfterCenterApply(normalizedNext); err != nil {
		_, _, rollbackErr := store.writeWAFRuleAssetsVersion(
			nextRec.ETag,
			currentAssets,
			configVersionSourceRollback,
			actor,
			"rollback failed center WAF rule artifact assignment",
			currentRec.VersionID,
		)
		_ = waf.ReloadBaseWAF()
		if rollbackErr != nil {
			return fmt.Errorf("reload WAF after assignment: %w; rollback failed: %v", err, rollbackErr)
		}
		return fmt.Errorf("reload WAF after assignment: %w", err)
	}
	return nil
}

func reloadWAFRuleAssetsAfterCenterApply(assets []wafRuleAssetVersion) error {
	if err := waf.ReloadBaseWAF(); err != nil {
		return err
	}
	for _, asset := range normalizeWAFRuleAssets(assets) {
		if asset.Kind == wafRuleAssetKindBypassExtra {
			waf.InvalidateOverrideWAF(asset.Path)
		}
	}
	return nil
}

const (
	edgeWAFExclusionRetryInterval    = 10 * time.Minute
	edgeWAFExclusionSnapshotMaxBytes = 256 * 1024
)

type edgeWAFExclusionFailure struct {
	Revision string `json:"revision"`
	Message  string `json:"message"`
	at       time.Time
}

var (
	edgeWAFExclusionFailureMu   sync.Mutex
	edgeWAFExclusionLastFailure *edgeWAFExclusionFailure
)

func setEdgeWAFExclusionFailure(failure *edgeWAFExclusionFailure) {
	edgeWAFExclusionFailureMu.Lock()
	edgeWAFExclusionLastFailure = failure
	edgeWAFExclusionFailureMu.Unlock()
}

func currentEdgeWAFExclusionFailure() *edgeWAFExclusionFailure {
	edgeWAFExclusionFailureMu.Lock()
	defer edgeWAFExclusionFailureMu.Unlock()
	return edgeWAFExclusionLastFailure
}

// applyEdgeWAFExclusionSet makes the exclusions of Center those that Center wants. It
// reports the result with the configuration snapshot.
func applyEdgeWAFExclusionSet(ctx context.Context, identity edgeDeviceIdentityRecord, set *edgeWAFExclusionSet) {
	if set == nil {
		return
	}
	revision := normalizeEdgeHex64(set.Revision)
	if revision == "" || set.SizeBytes <= 0 || set.SizeBytes > wafexclusion.MaxCenterSetBytes {
		return
	}
	failure := currentEdgeWAFExclusionFailure()
	if failure != nil && failure.Revision == revision && time.Since(failure.at) < edgeWAFExclusionRetryInterval {
		return
	}
	switch err := updateEdgeWAFExclusions(ctx, identity, revision, *set); {
	case err == nil:
		setEdgeWAFExclusionFailure(nil)
	case errors.Is(err, errConfigVersionConflict), errors.Is(err, errEdgeWAFExclusionSetChanged):
		// Another change came in between. The next status brings the current revision.
	default:
		log.Printf("[EDGE][WAF_EXCLUSIONS][WARN] the exclusions of Center were not applied: %v", err)
		setEdgeWAFExclusionFailure(&edgeWAFExclusionFailure{Revision: revision, Message: clampEdgeText(err.Error(), 1024), at: time.Now()})
		appendFPTunerAudit(nil, "fp_tuner_center_exclusions_error", map[string]any{
			"actor": "center:" + identity.DeviceID, "center_revision": revision, "count": set.Count, "error": clampEdgeText(err.Error(), 1024),
		})
	}
}

var errEdgeWAFExclusionSetChanged = errors.New("the exclusions of Center changed during the download")

func updateEdgeWAFExclusions(ctx context.Context, identity edgeDeviceIdentityRecord, revision string, set edgeWAFExclusionSet) error {
	store := getLogsStatsStore()
	current, err := store.loadWAFExclusions()
	if err != nil {
		return err
	}
	if current.Document.CenterRevision == revision || set.Count == 0 && !current.Document.HasCenter() {
		return nil
	}
	raw, err := downloadEdgeWAFExclusionSet(ctx, identity, revision, set.SizeBytes)
	if err != nil {
		return err
	}
	exclusions, err := wafexclusion.ParseCenterSet(raw)
	if err != nil {
		return err
	}
	next, err := current.Document.ReplaceCenter(revision, exclusions)
	if err != nil {
		return err
	}
	if err := waf.ValidateWithExclusions(wafExclusionRules(next)); err != nil {
		return err
	}
	actor := "center:" + identity.DeviceID
	if _, err := store.saveWAFExclusions(current, next, configVersionSourceApply, actor, "center WAF exclusions"); err != nil {
		return err
	}
	appendFPTunerAudit(nil, "fp_tuner_center_exclusions", map[string]any{"actor": actor, "center_revision": revision, "count": len(exclusions)})
	return nil
}

func downloadEdgeWAFExclusionSet(ctx context.Context, identity edgeDeviceIdentityRecord, revision string, sizeBytes int64) ([]byte, error) {
	downloadURL, err := centerWAFExclusionsDownloadURL(identity.CenterURL)
	if err != nil {
		return nil, err
	}
	// The request is that of a WAF rule artifact, with the revision of the set.
	wireReq, err := signedEdgeWAFRuleArtifactDownloadRequest(identity, edgeWAFRuleDeviceAssignment{BundleRevision: revision})
	if err != nil {
		return nil, err
	}
	httpStatus, body, err := sendEdgeWAFRuleArtifactDownload(ctx, downloadURL, wireReq, sizeBytes)
	if err != nil {
		return nil, err
	}
	if httpStatus == http.StatusConflict {
		return nil, errEdgeWAFExclusionSetChanged
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return nil, fmt.Errorf("%s", centerHTTPErrorMessage("center WAF exclusions download failed", httpStatus, body))
	}
	if int64(len(body)) != sizeBytes || wafexclusion.CenterSetRevision(body) != revision {
		return nil, fmt.Errorf("the exclusions of Center do not match their revision")
	}
	return body, nil
}

// edgeWAFExclusionSnapshot leaves out who applied an exclusion and why. A long list is
// left out too, because Center refuses a snapshot that is too large.
func edgeWAFExclusionSnapshot(doc wafexclusion.Document) map[string]any {
	exclusions := make([]wafexclusion.Exclusion, 0, len(doc.Exclusions))
	centerCount := 0
	for _, exclusion := range doc.Exclusions {
		if exclusion.Origin == wafexclusion.OriginCenter {
			centerCount++
		}
		exclusion.CreatedBy, exclusion.ProposalID, exclusion.Provider, exclusion.Model, exclusion.Reason = "", "", "", "", ""
		exclusions = append(exclusions, exclusion)
	}
	out := map[string]any{
		"center_revision": doc.CenterRevision,
		"count":           len(exclusions),
		"center_count":    centerCount,
		"exclusions":      exclusions,
	}
	if failure := currentEdgeWAFExclusionFailure(); failure != nil {
		out["center_error"] = failure
	}
	if raw, err := json.Marshal(exclusions); err != nil || len(raw) > edgeWAFExclusionSnapshotMaxBytes {
		out["exclusions"], out["omitted"] = []wafexclusion.Exclusion{}, true
	}
	return out
}

const (
	edgeWAFBlocksUploadPath     = "/v1/waf-blocks-upload"
	edgeFPTunerResultUploadPath = "/v1/fp-tuner-result-upload"
	edgeWAFBlocksUploadInterval = 5 * time.Minute
)

// edgeWAFBlocksUpload is guarded by edgeDeviceCenterRefreshMu.
var edgeWAFBlocksUpload struct {
	center    string
	lastAt    time.Time
	lastError string
}

// pushEdgeWAFBlocks makes the report of the WAF blocks in Center the current one: every
// few minutes when it changed, and at once when an operator of Center asks for it. A
// Gateway that is set to send none puts an empty report in place of one that Center has.
func pushEdgeWAFBlocks(ctx context.Context, identity edgeDeviceIdentityRecord, status *edgeWAFBlocksStatus) {
	if status == nil {
		return // a Center of an earlier version
	}
	if center := identity.CenterURL + " " + identity.DeviceID; center != edgeWAFBlocksUpload.center {
		edgeWAFBlocksUpload.center, edgeWAFBlocksUpload.lastAt = center, time.Time{}
	}
	wanted := status.Requested || status.Revision != ""
	if config.FPTunerCenterEnabled {
		wanted = status.Requested || time.Since(edgeWAFBlocksUpload.lastAt) >= edgeWAFBlocksUploadInterval
	}
	if !wanted {
		return
	}
	edgeWAFBlocksUpload.lastAt = time.Now()
	message := ""
	if err := uploadEdgeWAFBlocks(ctx, identity, *status); err != nil {
		message = err.Error()
	}
	if message != "" && message != edgeWAFBlocksUpload.lastError {
		log.Printf("[EDGE][WAF_BLOCKS][WARN] the WAF blocks were not sent to Center: %s", message)
	}
	edgeWAFBlocksUpload.lastError = message
}

func uploadEdgeWAFBlocks(ctx context.Context, identity edgeDeviceIdentityRecord, status edgeWAFBlocksStatus) error {
	report := wafblocks.Disabled()
	if config.FPTunerCenterEnabled {
		var err error
		if report, err = fpTunerBlockReport(); err != nil {
			return err
		}
	}
	raw, revision, err := report.Marshal()
	if err != nil {
		return err
	}
	if revision == status.Revision && !status.Requested {
		return nil
	}
	return uploadEdgePackedText(ctx, identity, edgeWAFBlocksUploadPath, raw)
}

// runEdgeFPTunerTask works on what an operator of Center started or approved, and sends the
// result. Center repeats the task until it has it.
func runEdgeFPTunerTask(ctx context.Context, identity edgeDeviceIdentityRecord, task *wafblocks.Task) {
	if task == nil || !config.FPTunerCenterEnabled {
		return
	}
	if err := task.Validate(); err != nil {
		log.Printf("[EDGE][FP_TUNER][WARN] a task of Center was ignored: %v", err)
		return
	}
	result, ready := runFPTunerCenterTask(*task)
	if !ready {
		return
	}
	raw, err := result.Marshal()
	if err != nil {
		log.Printf("[EDGE][FP_TUNER][ERROR] the result of a task is not valid: %v", err)
		failed := wafblocks.Result{TaskID: task.ID, Action: task.Action, Outcome: wafblocks.OutcomeFailed, Error: fpTunerInternalErrorForCenter}
		if raw, err = failed.Marshal(); err != nil {
			return
		}
	}
	if err := uploadEdgePackedText(ctx, identity, edgeFPTunerResultUploadPath, raw); err != nil {
		log.Printf("[EDGE][FP_TUNER][WARN] the result of a task was not sent to Center: %v", err)
	}
}

func uploadEdgePackedText(ctx context.Context, identity edgeDeviceIdentityRecord, endpoint string, raw []byte) error {
	upload, err := wafblocks.EncodeUpload(raw)
	if err != nil {
		return err
	}
	uploadURL, err := centerDeviceAPIURL(identity.CenterURL, endpoint)
	if err != nil {
		return err
	}
	httpStatus, body, err := sendEdgePackedText(ctx, identity, uploadURL, endpoint, upload)
	if err != nil {
		return err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return fmt.Errorf("%s", centerHTTPErrorMessage("center upload failed", httpStatus, body))
	}
	return nil
}

type edgeAppDeployBinding struct {
	AppID           string
	RuntimeFamily   string
	RuntimeID       string
	ProcessID       string
	Command         string
	ManagedRoot     string
	Roots           []edgeAppDeployBoundRoot
	PersistentPaths []string
}

type edgeAppDeployBoundRoot struct {
	Root         edgeAppDeployRoot
	RuntimePath  string
	SourcePath   string
	ExpectedPath string
}

type edgeAppDeployStateFile struct {
	SchemaVersion   int    `json:"schema_version"`
	AppID           string `json:"app_id"`
	PackageRevision string `json:"package_revision"`
	PackageHash     string `json:"package_hash"`
	AppliedAtUnix   int64  `json:"applied_at_unix"`
}

type edgeDownloadedAppDeployPackage struct {
	PackageRevision string
	PackageHash     string
	Compressed      []byte
	Parsed          appdeploybundle.Parsed
}

func applyEdgeAppDeployAssignment(ctx context.Context, identity edgeDeviceIdentityRecord, assignment *edgeAppDeployDeviceAssignment) {
	if assignment == nil {
		return
	}
	normalized, ok := normalizeEdgeAppDeployAssignment(*assignment)
	if !ok {
		return
	}
	if !beginEdgeAppDeployAssignmentOp(normalized.AppID) {
		return
	}
	defer endEdgeAppDeployAssignmentOp(normalized.AppID)

	desiredRevision := normalized.PackageRevision
	if normalized.Operation == "adopt" {
		desiredRevision = normalized.ProfileRevision
	}
	status := edgeAppDeployApplyStatus{
		AppID:                  normalized.AppID,
		DesiredPackageRevision: desiredRevision,
		ApplyState:             "applying",
	}
	setEdgeAppDeployApplyStatus(status)

	binding, err := edgeAppDeployBindingForAssignment(normalized)
	if err == nil {
		err = checkEdgeAppDeployRuntimeBinding(binding)
	}
	if err == nil {
		err = checkEdgeAppDeployScriptUser(normalized.PreSwitchScript, normalized.PostSwitchScript)
	}
	if err != nil {
		status.ApplyState = "blocked"
		status.ApplyError = err.Error()
		setEdgeAppDeployApplyStatus(status)
		return
	}

	if normalized.Operation == "adopt" {
		downloaded, output, err := uploadEdgeAppDeployBaseline(ctx, identity, normalized, binding)
		status.OutputTail = output
		if err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeAppDeployApplyStatus(status)
			return
		}
		releaseDir, installOutput, err := installEdgeAppDeployPackage(ctx, binding, normalized, downloaded)
		status.OutputTail = edgeMergeOutputTail(output, installOutput)
		if err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeAppDeployApplyStatus(status)
			return
		}
		if err := switchEdgeAppDeployCurrent(binding.ManagedRoot, downloaded.PackageRevision); err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeAppDeployApplyStatus(status)
			return
		}
		if err := updateEdgeAppDeployRuntimeBinding(binding, "center:"+identity.DeviceID); err != nil {
			status.ApplyState = "failed_after_switch"
			status.ApplyError = err.Error()
			status.LocalPackageRevision = downloaded.PackageRevision
			status.LocalPackageHash = downloaded.PackageHash
			setEdgeAppDeployApplyStatus(status)
			return
		}
		postOutput, err := runEdgeAppDeployScript(ctx, normalized.PostSwitchScript, releaseDir, normalized.ScriptTimeoutSec, binding, downloaded.PackageRevision, downloaded.Parsed)
		status.OutputTail = edgeMergeOutputTail(status.OutputTail, postOutput)
		if err != nil {
			status.ApplyState = "failed_after_switch"
			status.ApplyError = err.Error()
			status.LocalPackageRevision = downloaded.PackageRevision
			status.LocalPackageHash = downloaded.PackageHash
			setEdgeAppDeployApplyStatus(status)
			return
		}
		if err := restartEdgeAppDeployRuntime(binding, normalized.RestartBehavior); err != nil {
			status.ApplyState = "failed_after_switch"
			status.ApplyError = err.Error()
			status.LocalPackageRevision = downloaded.PackageRevision
			status.LocalPackageHash = downloaded.PackageHash
			setEdgeAppDeployApplyStatus(status)
			return
		}
		if err := writeEdgeAppDeployState(binding.ManagedRoot, edgeAppDeployStateFile{
			SchemaVersion:   1,
			AppID:           binding.AppID,
			PackageRevision: downloaded.PackageRevision,
			PackageHash:     downloaded.PackageHash,
			AppliedAtUnix:   time.Now().UTC().Unix(),
		}); err != nil {
			status.ApplyState = "failed_after_switch"
			status.ApplyError = err.Error()
			status.LocalPackageRevision = downloaded.PackageRevision
			status.LocalPackageHash = downloaded.PackageHash
			setEdgeAppDeployApplyStatus(status)
			return
		}
		status.ApplyState = "applied"
		status.ApplyError = ""
		status.LocalPackageRevision = downloaded.PackageRevision
		status.LocalPackageHash = downloaded.PackageHash
		setEdgeAppDeployApplyStatus(status)
		return
	}

	downloaded, err := downloadEdgeAppDeployPackage(ctx, identity, normalized, binding)
	if err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeAppDeployApplyStatus(status)
		return
	}
	status.LocalPackageRevision = currentEdgeAppDeployRevision(binding.ManagedRoot)
	setEdgeAppDeployApplyStatus(status)

	releaseDir, output, err := installEdgeAppDeployPackage(ctx, binding, normalized, downloaded)
	status.OutputTail = output
	if err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeAppDeployApplyStatus(status)
		return
	}
	if err := switchEdgeAppDeployCurrent(binding.ManagedRoot, downloaded.PackageRevision); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		status.OutputTail = output
		setEdgeAppDeployApplyStatus(status)
		return
	}
	if err := updateEdgeAppDeployRuntimeBinding(binding, "center:"+identity.DeviceID); err != nil {
		status.ApplyState = "failed_after_switch"
		status.ApplyError = err.Error()
		status.LocalPackageRevision = downloaded.PackageRevision
		status.LocalPackageHash = downloaded.PackageHash
		setEdgeAppDeployApplyStatus(status)
		return
	}
	postOutput, err := runEdgeAppDeployScript(ctx, normalized.PostSwitchScript, releaseDir, normalized.ScriptTimeoutSec, binding, downloaded.PackageRevision, downloaded.Parsed)
	status.OutputTail = edgeMergeOutputTail(output, postOutput)
	if err != nil {
		status.ApplyState = "failed_after_switch"
		status.ApplyError = err.Error()
		status.LocalPackageRevision = downloaded.PackageRevision
		status.LocalPackageHash = downloaded.PackageHash
		setEdgeAppDeployApplyStatus(status)
		return
	}
	if err := restartEdgeAppDeployRuntime(binding, normalized.RestartBehavior); err != nil {
		status.ApplyState = "failed_after_switch"
		status.ApplyError = err.Error()
		status.LocalPackageRevision = downloaded.PackageRevision
		status.LocalPackageHash = downloaded.PackageHash
		setEdgeAppDeployApplyStatus(status)
		return
	}
	if err := writeEdgeAppDeployState(binding.ManagedRoot, edgeAppDeployStateFile{
		SchemaVersion:   1,
		AppID:           binding.AppID,
		PackageRevision: downloaded.PackageRevision,
		PackageHash:     downloaded.PackageHash,
		AppliedAtUnix:   time.Now().UTC().Unix(),
	}); err != nil {
		status.ApplyState = "failed_after_switch"
		status.ApplyError = err.Error()
		status.LocalPackageRevision = downloaded.PackageRevision
		status.LocalPackageHash = downloaded.PackageHash
		setEdgeAppDeployApplyStatus(status)
		return
	}
	status.ApplyState = "applied"
	status.ApplyError = ""
	status.LocalPackageRevision = downloaded.PackageRevision
	status.LocalPackageHash = downloaded.PackageHash
	setEdgeAppDeployApplyStatus(status)
}

func normalizeEdgeAppDeployAssignment(in edgeAppDeployDeviceAssignment) (edgeAppDeployDeviceAssignment, bool) {
	out := edgeAppDeployDeviceAssignment{
		RequestID:           in.RequestID,
		AppID:               normalizeEdgeAppDeployID(in.AppID),
		Operation:           strings.ToLower(strings.TrimSpace(in.Operation)),
		PackageRevision:     normalizeEdgeHex64(in.PackageRevision),
		PackageHash:         normalizeEdgeHex64(in.PackageHash),
		BasePackageRevision: normalizeEdgeHex64(in.BasePackageRevision),
		ProfileRevision:     normalizeEdgeHex64(in.ProfileRevision),
		RuntimeFamily:       strings.ToLower(strings.TrimSpace(in.RuntimeFamily)),
		RuntimeID:           clampEdgeMetadataText(in.RuntimeID, 64),
		CompressedSize:      in.CompressedSize,
		UncompressedSize:    in.UncompressedSize,
		FileCount:           in.FileCount,
		RestartBehavior:     strings.ToLower(strings.TrimSpace(in.RestartBehavior)),
		ScriptTimeoutSec:    in.ScriptTimeoutSec,
		PreSwitchScript:     clampEdgeText(strings.TrimRight(in.PreSwitchScript, "\r\n\t "), appdeploybundle.MaxScriptBytes),
		PostSwitchScript:    clampEdgeText(strings.TrimRight(in.PostSwitchScript, "\r\n\t "), appdeploybundle.MaxScriptBytes),
		AssignedAtUnix:      in.AssignedAtUnix,
	}
	for _, root := range in.Roots {
		normalizedRoot, ok := normalizeEdgeAppDeployRoot(root)
		if !ok {
			return edgeAppDeployDeviceAssignment{}, false
		}
		out.Roots = append(out.Roots, normalizedRoot)
	}
	if out.Operation == "" {
		out.Operation = "deploy"
	}
	if out.RestartBehavior == "" {
		out.RestartBehavior = "restart-runtime"
	}
	if out.ScriptTimeoutSec <= 0 {
		out.ScriptTimeoutSec = 60
	}
	if out.ScriptTimeoutSec > 900 {
		out.ScriptTimeoutSec = 900
	}
	switch out.Operation {
	case "deploy", "rollback", "adopt":
	default:
		return edgeAppDeployDeviceAssignment{}, false
	}
	switch out.RestartBehavior {
	case "none", "reload-runtime", "restart-runtime":
	default:
		return edgeAppDeployDeviceAssignment{}, false
	}
	if out.AppID == "" || len(out.Roots) == 0 {
		return edgeAppDeployDeviceAssignment{}, false
	}
	if out.Operation != "adopt" {
		if out.PackageRevision == "" || out.PackageHash == "" {
			return edgeAppDeployDeviceAssignment{}, false
		}
		if out.CompressedSize <= 0 || out.CompressedSize > appdeploybundle.MaxCompressedBytes ||
			out.UncompressedSize <= 0 || out.UncompressedSize > appdeploybundle.MaxUncompressedBytes ||
			out.FileCount <= 0 || out.FileCount > appdeploybundle.MaxFiles {
			return edgeAppDeployDeviceAssignment{}, false
		}
	} else if out.ProfileRevision == "" {
		return edgeAppDeployDeviceAssignment{}, false
	}
	return out, true
}

func normalizeEdgeAppDeployRoot(in edgeAppDeployRoot) (edgeAppDeployRoot, bool) {
	rootID := normalizeEdgeAppDeployID(in.RootID)
	field := strings.ToLower(strings.TrimSpace(in.RuntimeField))
	sourcePath, ok := cleanEdgeAppDeployLocalPath(in.SourcePath)
	if !ok {
		return edgeAppDeployRoot{}, false
	}
	prefix, ok := cleanEdgeAppDeployRelativePath(in.PackagePrefix)
	if !ok {
		return edgeAppDeployRoot{}, false
	}
	target, ok := cleanEdgeAppDeployRelativePath(in.TargetSubpath)
	if !ok {
		return edgeAppDeployRoot{}, false
	}
	runtimeSubpath, ok := cleanEdgeAppDeployRelativePath(in.RuntimeSubpath)
	if !ok {
		return edgeAppDeployRoot{}, false
	}
	if runtimeSubpath == "" {
		runtimeSubpath = target
	}
	switch field {
	case "document_root", "app_root":
	default:
		return edgeAppDeployRoot{}, false
	}
	if rootID == "" {
		return edgeAppDeployRoot{}, false
	}
	return edgeAppDeployRoot{
		RootID:         rootID,
		RuntimeField:   field,
		SourcePath:     sourcePath,
		PackagePrefix:  prefix,
		TargetSubpath:  target,
		RuntimeSubpath: runtimeSubpath,
		Required:       in.Required,
	}, true
}

func cleanEdgeAppDeployLocalPath(value string) (string, bool) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "" {
		return "", true
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "\x00") {
		return "", false
	}
	cleaned := path.Clean(value)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	cleaned = strings.Trim(cleaned, "/")
	if !edgeAppDeploySourcePathAllowed(cleaned) {
		return "", false
	}
	return cleaned, true
}

func edgeAppDeploySourcePathAllowed(value string) bool {
	value = strings.Trim(value, "/")
	return strings.HasPrefix(value, "data/runtime-sites/") && len(value) > len("data/runtime-sites/")
}

func edgeAppDeploySourcePathAllowedForApp(value string, appID string) bool {
	value = strings.Trim(value, "/")
	appID = normalizeEdgeAppDeployID(appID)
	if appID == "" {
		return false
	}
	root := "data/runtime-sites/" + appID
	return value == root || strings.HasPrefix(value, root+"/")
}

func cleanEdgeAppDeployRelativePath(value string) (string, bool) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "" {
		return "", true
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "\x00") {
		return "", false
	}
	cleaned := path.Clean(value)
	if cleaned == "." {
		return "", true
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return strings.Trim(cleaned, "/"), true
}

func edgeAppDeployBindingForAssignment(assignment edgeAppDeployDeviceAssignment) (edgeAppDeployBinding, error) {
	appID := normalizeEdgeAppDeployID(assignment.AppID)
	if appID == "" {
		return edgeAppDeployBinding{}, fmt.Errorf("app deploy assignment has invalid app id")
	}
	for _, vhost := range currentVhostConfig().Vhosts {
		if !edgeVhostMatchesAppID(vhost, appID) {
			continue
		}
		family := normalizeVhostMode(vhost.Mode)
		if assignment.RuntimeFamily != "" && assignment.RuntimeFamily != family {
			return edgeAppDeployBinding{}, fmt.Errorf("Runtime Apps binding family does not match assignment")
		}
		runtimeID := strings.TrimSpace(vhost.RuntimeID)
		if assignment.RuntimeID != "" && runtimeID != "" && assignment.RuntimeID != runtimeID {
			return edgeAppDeployBinding{}, fmt.Errorf("Runtime Apps binding runtime_id does not match assignment")
		}
		if ok, message := edgeRuntimeAvailableForAppDeploy(family, runtimeID); !ok {
			return edgeAppDeployBinding{}, fmt.Errorf("Runtime Apps binding runtime is unavailable: %s", message)
		}
		root, boundRoots, err := edgeAppDeployBindingRoots(appID, vhost, assignment)
		if err != nil {
			return edgeAppDeployBinding{}, err
		}
		processID := strings.TrimSpace(vhost.GeneratedTarget)
		if processID == "" {
			processID = strings.TrimSpace(vhost.Name)
		}
		return edgeAppDeployBinding{
			AppID:           appID,
			RuntimeFamily:   family,
			RuntimeID:       runtimeID,
			ProcessID:       processID,
			Command:         strings.TrimSpace(vhost.Command),
			ManagedRoot:     root,
			Roots:           boundRoots,
			PersistentPaths: append([]string(nil), vhost.PersistentPaths...),
		}, nil
	}
	return edgeAppDeployBinding{}, fmt.Errorf("Runtime Apps binding for app_id %q was not found", appID)
}

func edgeVhostMatchesAppID(vhost VhostConfig, appID string) bool {
	appID = normalizeEdgeAppDeployID(appID)
	if appID == "" {
		return false
	}
	return strings.TrimSpace(vhost.Name) == appID || strings.TrimSpace(vhost.GeneratedTarget) == appID || strings.TrimSpace(vhost.LinkedUpstreamName) == appID
}

func edgeAppDeployBindingRoots(appID string, vhost VhostConfig, assignment edgeAppDeployDeviceAssignment) (string, []edgeAppDeployBoundRoot, error) {
	managedRoot, err := filepath.Abs(filepath.Join("data", "app-deployments", appID))
	if err != nil {
		return "", nil, err
	}
	bound := make([]edgeAppDeployBoundRoot, 0, len(assignment.Roots))
	seen := map[string]struct{}{}
	for _, root := range assignment.Roots {
		if _, exists := seen[root.RootID]; exists {
			return "", nil, fmt.Errorf("app deploy assignment contains duplicate root")
		}
		seen[root.RootID] = struct{}{}
		runtimePath := edgeRuntimePathForDeployRoot(vhost, root.RuntimeField)
		if runtimePath == "" {
			return "", nil, fmt.Errorf("Runtime Apps binding has no %s deploy target path", root.RuntimeField)
		}
		targetAbs, err := filepath.Abs(filepath.Clean(runtimePath))
		if err != nil {
			return "", nil, err
		}
		sourcePath := strings.TrimSpace(root.SourcePath)
		if sourcePath == "" && assignment.Operation == "adopt" {
			sourcePath = edgeAppDeploySafeSourcePathForApp(runtimePath, appID)
		}
		if sourcePath == "" && assignment.Operation == "adopt" {
			return "", nil, fmt.Errorf("app deploy adoption source_path must be under data/runtime-sites/%s", appID)
		}
		var sourceAbs string
		if sourcePath != "" {
			if !edgeAppDeploySourcePathAllowedForApp(sourcePath, appID) {
				return "", nil, fmt.Errorf("app deploy adoption source_path must be under data/runtime-sites/%s", appID)
			}
			sourceAbs, err = filepath.Abs(filepath.Clean(sourcePath))
			if err != nil {
				return "", nil, err
			}
		}
		expectedRuntimePath := edgeAppDeployManagedRuntimePath(appID, root)
		expectedAbs, err := filepath.Abs(filepath.Clean(expectedRuntimePath))
		if err != nil {
			return "", nil, err
		}
		if assignment.Operation != "adopt" && filepath.Clean(targetAbs) != filepath.Clean(expectedAbs) {
			if sourceAbs == "" || filepath.Clean(targetAbs) != filepath.Clean(sourceAbs) {
				return "", nil, fmt.Errorf("Runtime Apps %s must point to %s", root.RuntimeField, expectedRuntimePath)
			}
		}
		bound = append(bound, edgeAppDeployBoundRoot{
			Root:         root,
			RuntimePath:  targetAbs,
			SourcePath:   sourceAbs,
			ExpectedPath: expectedAbs,
		})
	}
	return managedRoot, bound, nil
}

func edgeAppDeployManagedRuntimePath(appID string, root edgeAppDeployRoot) string {
	parts := []string{"data", "app-deployments", appID, "current"}
	if subpath := edgeAppDeployRuntimeSubpath(root); subpath != "" {
		parts = append(parts, filepath.FromSlash(subpath))
	}
	return filepath.ToSlash(filepath.Join(parts...))
}

func edgeAppDeployRuntimeSubpath(root edgeAppDeployRoot) string {
	if strings.TrimSpace(root.RuntimeSubpath) != "" {
		return root.RuntimeSubpath
	}
	return root.TargetSubpath
}

func edgeRuntimePathForDeployRoot(vhost VhostConfig, runtimeField string) string {
	switch strings.ToLower(strings.TrimSpace(runtimeField)) {
	case "document_root":
		return strings.TrimSpace(vhost.DocumentRoot)
	case "app_root":
		return strings.TrimSpace(vhost.AppRoot)
	default:
		return ""
	}
}

func updateEdgeAppDeployRuntimeBinding(binding edgeAppDeployBinding, actor string) error {
	etag, cfg, updated, err := edgeAppDeployRuntimeBindingConfig(binding)
	if err != nil || !updated {
		return err
	}
	_, _, err = applyVhostConfigRaw(etag, mustJSON(cfg), actor)
	return err
}

// checkEdgeAppDeployRuntimeBinding refuses, before anything is switched, a
// binding update that the save after the switch would refuse for the names of
// the apps. A configuration saved by an earlier version can have names that
// differ only in case, and the deploy would otherwise end after the switch.
func checkEdgeAppDeployRuntimeBinding(binding edgeAppDeployBinding) error {
	_, cfg, updated, err := edgeAppDeployRuntimeBindingConfig(binding)
	if err != nil || !updated {
		return err
	}
	return validateVhostProcessNames(cfg)
}

// edgeAppDeployRuntimeBindingConfig returns the Runtime Apps configuration
// with the app pointed at its managed paths, its etag, and whether that
// changes the configuration.
func edgeAppDeployRuntimeBindingConfig(binding edgeAppDeployBinding) (string, VhostConfigFile, bool, error) {
	_, etag, cfg, _ := VhostConfigSnapshot()
	if len(cfg.Vhosts) == 0 {
		return "", VhostConfigFile{}, false, fmt.Errorf("Runtime Apps config has no bindings")
	}
	updated := false
	for i := range cfg.Vhosts {
		if !edgeVhostMatchesAppID(cfg.Vhosts[i], binding.AppID) {
			continue
		}
		for _, root := range binding.Roots {
			nextPath := edgeAppDeployManagedRuntimePath(binding.AppID, root.Root)
			switch strings.ToLower(strings.TrimSpace(root.Root.RuntimeField)) {
			case "document_root":
				if cfg.Vhosts[i].DocumentRoot != nextPath {
					cfg.Vhosts[i].DocumentRoot = nextPath
					updated = true
				}
			case "app_root":
				if cfg.Vhosts[i].AppRoot != nextPath {
					cfg.Vhosts[i].AppRoot = nextPath
					updated = true
				}
			default:
				return "", VhostConfigFile{}, false, fmt.Errorf("Runtime Apps binding has unsupported deploy field")
			}
		}
		return etag, cfg, updated, nil
	}
	return "", VhostConfigFile{}, false, fmt.Errorf("Runtime Apps binding for app_id %q was not found", binding.AppID)
}

func downloadEdgeAppDeployPackage(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeAppDeployDeviceAssignment, binding edgeAppDeployBinding) (edgeDownloadedAppDeployPackage, error) {
	downloadURL, err := centerAppDeployPackageDownloadURL(identity.CenterURL)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, err
	}
	wireReq, err := signedEdgeAppDeployPackageDownloadRequest(identity, assignment)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, err
	}
	httpStatus, body, err := sendEdgeAppDeployPackageDownload(ctx, downloadURL, wireReq, assignment.CompressedSize)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return edgeDownloadedAppDeployPackage{}, fmt.Errorf("%s", centerHTTPErrorMessage("center app deploy package download failed", httpStatus, body))
	}
	if int64(len(body)) != assignment.CompressedSize {
		return edgeDownloadedAppDeployPackage{}, fmt.Errorf("app deploy package compressed size mismatch")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != assignment.PackageHash {
		return edgeDownloadedAppDeployPackage{}, fmt.Errorf("app deploy package hash mismatch")
	}
	parsed, err := parseEdgeAppDeployPackageForRoots(body, binding.Roots)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, err
	}
	if parsed.PackageHash != assignment.PackageHash ||
		parsed.CompressedSize != assignment.CompressedSize || parsed.UncompressedSize != assignment.UncompressedSize ||
		parsed.FileCount != assignment.FileCount {
		return edgeDownloadedAppDeployPackage{}, fmt.Errorf("app deploy package metadata mismatch")
	}
	return edgeDownloadedAppDeployPackage{
		PackageRevision: assignment.PackageRevision,
		PackageHash:     assignment.PackageHash,
		Compressed:      append([]byte(nil), body...),
		Parsed:          parsed,
	}, nil
}

func uploadEdgeAppDeployBaseline(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeAppDeployDeviceAssignment, binding edgeAppDeployBinding) (edgeDownloadedAppDeployPackage, string, error) {
	uploadURL, err := centerAppDeployBaselineUploadURL(identity.CenterURL)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, "", err
	}
	body, parsed, err := buildEdgeAppDeployBaselineArchive(binding)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, "", err
	}
	wireReq, err := signedEdgeAppDeployBaselineUploadRequest(identity, assignment, parsed, body)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, "", err
	}
	httpStatus, respBody, err := sendEdgeAppDeployBaselineUpload(ctx, identity, uploadURL, wireReq)
	if err != nil {
		return edgeDownloadedAppDeployPackage{}, "", err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return edgeDownloadedAppDeployPackage{}, "", fmt.Errorf("%s", centerHTTPErrorMessage("center app deploy baseline upload failed", httpStatus, respBody))
	}
	var decoded edgeAppDeployBaselineUploadResponse
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		return edgeDownloadedAppDeployPackage{}, "", fmt.Errorf("decode center app deploy baseline response: %w", err)
	}
	revision := normalizeEdgeHex64(decoded.Package.PackageRevision)
	hash := normalizeEdgeHex64(decoded.Package.PackageHash)
	if revision == "" || hash == "" || hash != parsed.PackageHash {
		return edgeDownloadedAppDeployPackage{}, "", fmt.Errorf("center app deploy baseline response is invalid")
	}
	return edgeDownloadedAppDeployPackage{
		PackageRevision: revision,
		PackageHash:     hash,
		Compressed:      append([]byte(nil), body...),
		Parsed:          parsed,
	}, "", nil
}

func buildEdgeAppDeployBaselineArchive(binding edgeAppDeployBinding) ([]byte, appdeploybundle.Parsed, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var fileCount int
	var uncompressed int64
	seen := map[string]struct{}{}
	for _, root := range binding.Roots {
		sourceAbs, err := filepath.Abs(filepath.Clean(root.SourcePath))
		if err != nil {
			zw.Close()
			return nil, appdeploybundle.Parsed{}, err
		}
		st, err := os.Stat(sourceAbs)
		if err != nil {
			zw.Close()
			return nil, appdeploybundle.Parsed{}, err
		}
		if !st.IsDir() {
			zw.Close()
			return nil, appdeploybundle.Parsed{}, fmt.Errorf("app deploy adoption root is not a directory")
		}
		err = filepath.WalkDir(sourceAbs, func(current string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			name := entry.Name()
			if entry.IsDir() {
				if name == ".git" || name == ".hg" || name == ".svn" {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeType != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("app deploy adoption rejects non-regular file")
			}
			if info.Size() > appdeploybundle.MaxFileBytes {
				return fmt.Errorf("app deploy adoption file exceeds limit")
			}
			fileCount++
			if fileCount > appdeploybundle.MaxFiles {
				return fmt.Errorf("app deploy adoption exceeds file limit")
			}
			uncompressed += info.Size()
			if uncompressed > appdeploybundle.MaxUncompressedBytes {
				return fmt.Errorf("app deploy adoption exceeds uncompressed limit")
			}
			rel, err := filepath.Rel(sourceAbs, current)
			if err != nil {
				return err
			}
			archivePath := path.Join(root.Root.PackagePrefix, filepath.ToSlash(rel))
			if _, ok := appdeploybundle.CleanArchivePath(archivePath); !ok {
				return fmt.Errorf("app deploy adoption produced unsafe path")
			}
			if _, exists := seen[archivePath]; exists {
				return fmt.Errorf("app deploy adoption produced duplicate path")
			}
			seen[archivePath] = struct{}{}
			header, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			header.Name = archivePath
			header.Method = zip.Deflate
			w, err := zw.CreateHeader(header)
			if err != nil {
				return err
			}
			in, err := os.Open(current)
			if err != nil {
				return err
			}
			written, copyErr := io.Copy(w, io.LimitReader(in, appdeploybundle.MaxFileBytes+1))
			closeErr := in.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if written != info.Size() {
				return fmt.Errorf("app deploy adoption file size changed during archive")
			}
			return nil
		})
		if err != nil {
			zw.Close()
			return nil, appdeploybundle.Parsed{}, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, appdeploybundle.Parsed{}, err
	}
	if fileCount == 0 {
		return nil, appdeploybundle.Parsed{}, fmt.Errorf("app deploy adoption package is empty")
	}
	if buf.Len() > appdeploybundle.MaxCompressedBytes {
		return nil, appdeploybundle.Parsed{}, fmt.Errorf("app deploy adoption compressed package exceeds limit")
	}
	parsed, err := parseEdgeAppDeployPackageForRoots(buf.Bytes(), binding.Roots)
	if err != nil {
		return nil, appdeploybundle.Parsed{}, err
	}
	return buf.Bytes(), parsed, nil
}

func parseEdgeAppDeployPackageForRoots(raw []byte, roots []edgeAppDeployBoundRoot) (appdeploybundle.Parsed, error) {
	preserved, preserveErr := appdeploybundle.ParseZIPPreservePaths(raw)
	if preserveErr == nil && edgeParsedAppDeployPackageMatchesRoots(preserved, roots) {
		return preserved, nil
	}
	stripped, stripErr := appdeploybundle.ParseZIP(raw)
	if stripErr != nil {
		if preserveErr != nil {
			return appdeploybundle.Parsed{}, preserveErr
		}
		return appdeploybundle.Parsed{}, stripErr
	}
	if !edgeParsedAppDeployPackageMatchesRoots(stripped, roots) {
		return appdeploybundle.Parsed{}, fmt.Errorf("app deploy package does not match deployment roots")
	}
	return stripped, nil
}

func edgeParsedAppDeployPackageMatchesRoots(parsed appdeploybundle.Parsed, roots []edgeAppDeployBoundRoot) bool {
	if len(parsed.Files) == 0 || len(roots) == 0 {
		return false
	}
	countByRoot := map[string]int{}
	for _, file := range parsed.Files {
		root, _, ok := edgeAppDeployRootForArchivePath(roots, file.Path)
		if !ok {
			return false
		}
		countByRoot[root.Root.RootID]++
	}
	for _, root := range roots {
		if root.Root.Required && countByRoot[root.Root.RootID] == 0 {
			return false
		}
	}
	return true
}

func installEdgeAppDeployPackage(ctx context.Context, binding edgeAppDeployBinding, assignment edgeAppDeployDeviceAssignment, downloaded edgeDownloadedAppDeployPackage) (string, string, error) {
	rootAbs, err := filepath.Abs(filepath.Clean(binding.ManagedRoot))
	if err != nil {
		return "", "", err
	}
	releasesAbs := filepath.Join(rootAbs, "releases")
	if err := os.MkdirAll(releasesAbs, 0o755); err != nil {
		return "", "", err
	}
	releaseAbs := filepath.Join(releasesAbs, downloaded.PackageRevision)
	if !edgePathWithin(releasesAbs, releaseAbs) {
		return "", "", fmt.Errorf("app deploy release path escapes managed directory")
	}
	if st, err := os.Stat(releaseAbs); err == nil {
		if !st.IsDir() {
			return "", "", fmt.Errorf("app deploy release path is not a directory")
		}
		// An earlier version left it closed to the runtime user.
		if st.Mode().Perm()&0o055 != 0o055 {
			if err := chmodEdgeStageDirectory(releaseAbs); err != nil {
				return "", "", err
			}
		}
		return releaseAbs, "", nil
	} else if !os.IsNotExist(err) {
		return "", "", err
	}
	stageAbs, err := os.MkdirTemp(releasesAbs, "."+downloaded.PackageRevision[:12]+".stage-*")
	if err != nil {
		return "", "", err
	}
	stageMoved := false
	defer func() {
		if !stageMoved {
			_ = os.RemoveAll(stageAbs)
		}
	}()
	if err := extractEdgeAppDeployPackageToStage(downloaded.Parsed, stageAbs, binding.Roots); err != nil {
		return "", "", err
	}
	if err := linkEdgeAppDeployPersistentPaths(stageAbs, rootAbs, binding); err != nil {
		return "", "", err
	}
	scriptBinding := binding
	scriptBinding.ManagedRoot = rootAbs
	output, err := runEdgeAppDeployScript(ctx, assignment.PreSwitchScript, stageAbs, assignment.ScriptTimeoutSec, scriptBinding, downloaded.PackageRevision, downloaded.Parsed)
	if err != nil {
		return "", output, err
	}
	if err := prepareEdgeAppDeployPackageBeforeSwitch(stageAbs, binding); err != nil {
		return "", output, err
	}
	if err := chmodEdgeStageDirectory(stageAbs); err != nil {
		return "", output, err
	}
	if err := os.Rename(stageAbs, releaseAbs); err != nil {
		return "", output, err
	}
	stageMoved = true
	return releaseAbs, output, nil
}

// The runtime user needs to enter the published directory. A deploy script
// may have replaced the stage with a link.
func chmodEdgeStageDirectory(stageDir string) error {
	dir, err := os.OpenFile(stageDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Chmod(0o755)
}

func extractEdgeAppDeployPackageToStage(parsed appdeploybundle.Parsed, stageDir string, roots []edgeAppDeployBoundRoot) error {
	stageAbs, err := filepath.Abs(filepath.Clean(stageDir))
	if err != nil {
		return err
	}
	if len(parsed.Files) == 0 {
		return fmt.Errorf("app deploy package is empty")
	}
	rootByPrefix := make([]edgeAppDeployBoundRoot, 0, len(roots))
	for _, root := range roots {
		rootByPrefix = append(rootByPrefix, root)
	}
	for _, file := range parsed.Files {
		root, rel, ok := edgeAppDeployRootForArchivePath(rootByPrefix, file.Path)
		if !ok {
			return fmt.Errorf("app deploy package file %q is outside deployment roots", file.Path)
		}
		target := filepath.Join(stageAbs, filepath.FromSlash(root.Root.TargetSubpath), filepath.FromSlash(rel))
		if !edgePathWithin(stageAbs, target) {
			return fmt.Errorf("app deploy package path escapes install directory")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := edgeAppDeployExtractFileMode(file.Mode)
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		written, writeErr := out.Write(file.Body)
		closeErr := out.Close()
		if writeErr != nil {
			_ = os.Remove(target)
			return writeErr
		}
		if closeErr != nil {
			_ = os.Remove(target)
			return closeErr
		}
		if written != len(file.Body) {
			_ = os.Remove(target)
			return fmt.Errorf("app deploy package file size mismatch")
		}
	}
	return nil
}

func edgeAppDeployExtractFileMode(raw int64) os.FileMode {
	mode := os.FileMode(raw) & 0o777
	if mode == 0 {
		return 0o644
	}
	return mode &^ 0o022
}

func prepareEdgeAppDeployPackageBeforeSwitch(stageDir string, binding edgeAppDeployBinding) error {
	if binding.RuntimeFamily != "daemon" {
		return nil
	}
	return prepareEdgeAppDeployDaemonCommand(stageDir, binding)
}

func prepareEdgeAppDeployDaemonCommand(stageDir string, binding edgeAppDeployBinding) error {
	command, ok := cleanEdgeAppDeployRelativePath(binding.Command)
	if !ok || command == "" {
		return fmt.Errorf("daemon command is invalid")
	}
	stageAbs, err := filepath.Abs(filepath.Clean(stageDir))
	if err != nil {
		return err
	}
	var appRoot edgeAppDeployBoundRoot
	found := false
	for _, root := range binding.Roots {
		if strings.EqualFold(strings.TrimSpace(root.Root.RuntimeField), "app_root") {
			appRoot = root
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("daemon app deploy has no app_root deployment root")
	}
	appRootAbs := filepath.Join(stageAbs, filepath.FromSlash(appRoot.Root.TargetSubpath))
	if !edgePathWithin(stageAbs, appRootAbs) {
		return fmt.Errorf("daemon app_root escapes stage directory")
	}
	commandPath := filepath.Join(appRootAbs, filepath.FromSlash(command))
	if !edgePathWithin(appRootAbs, commandPath) {
		return fmt.Errorf("daemon command escapes app_root")
	}
	stageReal, err := filepath.EvalSymlinks(stageAbs)
	if err != nil {
		return err
	}
	rootReal, err := filepath.EvalSymlinks(appRootAbs)
	if err != nil {
		return fmt.Errorf("daemon app_root: %w", err)
	}
	if !edgePathWithin(stageReal, rootReal) {
		return fmt.Errorf("daemon app_root escapes stage directory")
	}
	cmdReal, err := filepath.EvalSymlinks(commandPath)
	if err != nil {
		return fmt.Errorf("daemon command %q: %w", binding.Command, err)
	}
	if !edgePathWithin(rootReal, cmdReal) {
		return fmt.Errorf("daemon command escapes app_root")
	}
	info, err := os.Stat(cmdReal)
	if err != nil {
		return fmt.Errorf("daemon command %q: %w", binding.Command, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("daemon command %q is not a regular file", binding.Command)
	}
	mode := info.Mode().Perm()
	if mode&0o111 != 0 {
		return nil
	}
	// Check and change the same file even if a link changes during deployment.
	root, err := os.OpenRoot(rootReal)
	if err != nil {
		return err
	}
	defer root.Close()
	rel, err := filepath.Rel(rootReal, cmdReal)
	if err != nil {
		return err
	}
	file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("daemon command %q: %w", binding.Command, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) || !edgeFileHasShebang(file) {
		return fmt.Errorf("daemon command %q is not executable", binding.Command)
	}
	nextMode := (mode &^ 0o022) | 0o111
	if err := file.Chmod(nextMode); err != nil {
		return fmt.Errorf("chmod daemon command %q: %w", binding.Command, err)
	}
	return nil
}

func edgeFileHasShebang(file *os.File) bool {
	var prefix [2]byte
	n, err := io.ReadFull(file, prefix[:])
	return err == nil && n == len(prefix) && prefix[0] == '#' && prefix[1] == '!'
}

func linkEdgeAppDeployPersistentPaths(stageDir string, managedRoot string, binding edgeAppDeployBinding) error {
	if binding.RuntimeFamily != "daemon" || len(binding.PersistentPaths) == 0 {
		return nil
	}
	stageAbs, err := filepath.Abs(filepath.Clean(stageDir))
	if err != nil {
		return err
	}
	managedAbs, err := filepath.Abs(filepath.Clean(managedRoot))
	if err != nil {
		return err
	}
	persistentRoot := filepath.Join(managedAbs, "persistent")
	if err := os.MkdirAll(persistentRoot, 0o755); err != nil {
		return err
	}
	appRoots := make([]edgeAppDeployBoundRoot, 0, len(binding.Roots))
	for _, root := range binding.Roots {
		if strings.EqualFold(strings.TrimSpace(root.Root.RuntimeField), "app_root") {
			appRoots = append(appRoots, root)
		}
	}
	if len(appRoots) == 0 {
		return fmt.Errorf("daemon app deploy has no app_root deployment root")
	}
	for _, persistentPath := range binding.PersistentPaths {
		rel, ok := cleanEdgeAppDeployRelativePath(persistentPath)
		if !ok || rel == "" {
			return fmt.Errorf("daemon persistent path %q is invalid", persistentPath)
		}
		persistentAbs := filepath.Join(persistentRoot, filepath.FromSlash(rel))
		if !edgePathWithin(persistentRoot, persistentAbs) {
			return fmt.Errorf("daemon persistent path escapes managed directory")
		}
		if err := os.MkdirAll(persistentAbs, 0o755); err != nil {
			return err
		}
		for _, root := range appRoots {
			linkAbs := filepath.Join(stageAbs, filepath.FromSlash(root.Root.TargetSubpath), filepath.FromSlash(rel))
			if !edgePathWithin(stageAbs, linkAbs) {
				return fmt.Errorf("daemon persistent link escapes stage directory")
			}
			if _, err := os.Lstat(linkAbs); err == nil {
				return fmt.Errorf("daemon persistent path %q must not be included in the app package", rel)
			} else if !os.IsNotExist(err) {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(linkAbs), 0o755); err != nil {
				return err
			}
			linkTarget, err := filepath.Rel(filepath.Dir(linkAbs), persistentAbs)
			if err != nil {
				return err
			}
			if err := os.Symlink(linkTarget, linkAbs); err != nil {
				return err
			}
		}
	}
	return nil
}

func edgeAppDeployRootForArchivePath(roots []edgeAppDeployBoundRoot, filePath string) (edgeAppDeployBoundRoot, string, bool) {
	filePath = strings.Trim(filePath, "/")
	for _, root := range roots {
		prefix := strings.Trim(root.Root.PackagePrefix, "/")
		if prefix == "" {
			return root, filePath, true
		}
		if strings.HasPrefix(filePath, prefix+"/") {
			return root, strings.TrimPrefix(filePath, prefix+"/"), true
		}
	}
	return edgeAppDeployBoundRoot{}, "", false
}

func switchEdgeAppDeployCurrent(root string, revision string) error {
	rootAbs, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return err
	}
	revision = normalizeEdgeHex64(revision)
	if revision == "" {
		return fmt.Errorf("app deploy revision is invalid")
	}
	releaseAbs := filepath.Join(rootAbs, "releases", revision)
	if st, err := os.Stat(releaseAbs); err != nil || !st.IsDir() {
		if err != nil {
			return err
		}
		return fmt.Errorf("app deploy release path is not a directory")
	}
	currentAbs := filepath.Join(rootAbs, "current")
	if st, err := os.Lstat(currentAbs); err == nil {
		if st.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("app deploy current path is not a managed symlink")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmpAbs := filepath.Join(rootAbs, ".current-"+strconv.FormatInt(time.Now().UTC().UnixNano(), 36))
	_ = os.Remove(tmpAbs)
	if err := os.Symlink(filepath.Join("releases", revision), tmpAbs); err != nil {
		return err
	}
	if err := os.Rename(tmpAbs, currentAbs); err != nil {
		_ = os.Remove(tmpAbs)
		return err
	}
	return nil
}

func writeEdgeAppDeployState(root string, state edgeAppDeployStateFile) error {
	rootAbs, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(rootAbs, "deploy-state.json"), append(raw, '\n'), 0o644)
}

func currentEdgeAppDeployRevision(root string) string {
	raw, err := os.ReadFile(filepath.Join(root, "deploy-state.json"))
	if err != nil {
		return ""
	}
	var state edgeAppDeployStateFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return ""
	}
	return normalizeEdgeHex64(state.PackageRevision)
}

func currentEdgeAppDeployStateStatuses() []edgeAppDeployApplyStatus {
	baseAbs, err := filepath.Abs(filepath.Join("data", "app-deployments"))
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(baseAbs)
	if err != nil {
		return nil
	}
	out := []edgeAppDeployApplyStatus{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		appID := normalizeEdgeAppDeployID(entry.Name())
		if appID == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(baseAbs, appID, "deploy-state.json"))
		if err != nil {
			continue
		}
		var state edgeAppDeployStateFile
		if err := json.Unmarshal(raw, &state); err != nil {
			continue
		}
		revision := normalizeEdgeHex64(state.PackageRevision)
		hash := normalizeEdgeHex64(state.PackageHash)
		if revision == "" || hash == "" {
			continue
		}
		out = append(out, edgeAppDeployApplyStatus{
			AppID:                appID,
			LocalPackageRevision: revision,
			LocalPackageHash:     hash,
			ApplyState:           "applied",
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AppID < out[j].AppID
	})
	return out
}

func restartEdgeAppDeployRuntime(binding edgeAppDeployBinding, behavior string) error {
	switch strings.TrimSpace(behavior) {
	case "", "none":
		return nil
	case "reload-runtime":
		switch binding.RuntimeFamily {
		case "php-fpm":
			if binding.RuntimeID == "" {
				return fmt.Errorf("php-fpm runtime_id is empty")
			}
			return ReloadPHPRuntimeProcess(binding.RuntimeID)
		case "psgi":
			if binding.ProcessID == "" {
				return fmt.Errorf("psgi process id is empty")
			}
			return ReloadPSGIProcess(binding.ProcessID)
		case "daemon":
			if binding.ProcessID == "" {
				return fmt.Errorf("daemon process id is empty")
			}
			return ReloadDaemonProcess(binding.ProcessID)
		default:
			return nil
		}
	case "restart-runtime":
		switch binding.RuntimeFamily {
		case "php-fpm":
			if binding.RuntimeID == "" {
				return fmt.Errorf("php-fpm runtime_id is empty")
			}
			if err := StopPHPRuntimeProcess(binding.RuntimeID); err != nil {
				return err
			}
			return StartPHPRuntimeProcess(binding.RuntimeID)
		case "psgi":
			if binding.ProcessID == "" {
				return fmt.Errorf("psgi process id is empty")
			}
			if err := StopPSGIProcess(binding.ProcessID); err != nil {
				return err
			}
			return StartPSGIProcess(binding.ProcessID)
		case "daemon":
			if binding.ProcessID == "" {
				return fmt.Errorf("daemon process id is empty")
			}
			if err := StopDaemonProcess(binding.ProcessID); err != nil {
				return err
			}
			return StartDaemonProcess(binding.ProcessID)
		default:
			return nil
		}
	default:
		return fmt.Errorf("unsupported app deploy restart behavior")
	}
}

// edgeAppDeployEUID is replaced in tests.
var edgeAppDeployEUID = os.Geteuid

// checkEdgeAppDeployScriptUser refuses scripts from the Center while the Gateway
// runs as root, as startEdgeRemoteSSHShell refuses a shell.
func checkEdgeAppDeployScriptUser(scripts ...string) error {
	if edgeAppDeployEUID() != 0 {
		return nil
	}
	for _, script := range scripts {
		if strings.TrimSpace(script) != "" {
			return fmt.Errorf("app deploy scripts do not run while the Gateway runs as root; run the Gateway as an unprivileged user or remove the scripts")
		}
	}
	return nil
}

func runEdgeAppDeployScript(ctx context.Context, script string, cwd string, timeoutSec int64, binding edgeAppDeployBinding, packageRevision string, parsed appdeploybundle.Parsed) (string, error) {
	script = strings.TrimSpace(script)
	if script == "" {
		return "", nil
	}
	if err := checkEdgeAppDeployScriptUser(script); err != nil {
		return "", err
	}
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	if timeoutSec > 900 {
		timeoutSec = 900
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		return "", fmt.Errorf("app deploy script shell is unavailable")
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "/bin/sh", "-eu", "-c", script)
	// The script gets its own process group so that a timeout stops the children
	// of the shell too, which otherwise keep the output open.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		return nil
	}
	cmd.WaitDelay = edgeAppDeployScriptWaitDelay
	cmd.Dir = cwd
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"TUKUYOMI_APP_ID=" + binding.AppID,
		"TUKUYOMI_PACKAGE_REVISION=" + packageRevision,
		"TUKUYOMI_PACKAGE_HASH=" + parsed.PackageHash,
		"TUKUYOMI_RELEASE_DIR=" + cwd,
		"TUKUYOMI_MANAGED_ROOT=" + binding.ManagedRoot,
	}
	tail := &edgeTailWriter{limit: appdeploybundle.MaxScriptOutputBytes}
	cmd.Stdout = tail
	cmd.Stderr = tail
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		// The script succeeded; only a child that it left behind keeps the output open.
		err = nil
	}
	// The deadline may pass while the output is read after the script ended. It is
	// a timeout only if it stopped the script.
	if err != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) &&
		(errors.Is(err, context.DeadlineExceeded) || cmd.ProcessState == nil || !cmd.ProcessState.Exited()) {
		return tail.String(), fmt.Errorf("app deploy script timed out")
	}
	if err != nil {
		return tail.String(), fmt.Errorf("app deploy script failed: %w", err)
	}
	return tail.String(), nil
}

type edgeTailWriter struct {
	buf   []byte
	limit int
}

func (w *edgeTailWriter) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		return len(p), nil
	}
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.limit {
		copy(w.buf, w.buf[len(w.buf)-w.limit:])
		w.buf = w.buf[:w.limit]
	}
	return len(p), nil
}

func (w *edgeTailWriter) String() string {
	if w == nil || len(w.buf) == 0 {
		return ""
	}
	return clampEdgeDeployText(string(w.buf), w.limit)
}

func edgeMergeOutputTail(parts ...string) string {
	out := strings.TrimSpace(strings.Join(parts, "\n"))
	return clampEdgeDeployText(out, appdeploybundle.MaxScriptOutputBytes)
}

func normalizeEdgeRuntimeAssignmentIdentity(runtimeFamily, runtimeID string) (string, string, error) {
	family := strings.TrimSpace(runtimeFamily)
	id := strings.TrimSpace(runtimeID)
	switch family {
	case "php-fpm":
		switch id {
		case "php83", "php84", "php85":
		default:
			return "", "", fmt.Errorf("unsupported runtime id")
		}
	case "psgi":
		switch id {
		case "perl536", "perl538", "perl540":
		default:
			return "", "", fmt.Errorf("unsupported runtime id")
		}
	default:
		return "", "", fmt.Errorf("unsupported runtime family")
	}
	return family, id, nil
}

func applyEdgeRuntimeAssignments(ctx context.Context, identity edgeDeviceIdentityRecord, assignments []edgeRuntimeDeviceAssignment) {
	if len(assignments) == 0 {
		return
	}
	items := append([]edgeRuntimeDeviceAssignment(nil), assignments...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].RuntimeFamily != items[j].RuntimeFamily {
			return items[i].RuntimeFamily < items[j].RuntimeFamily
		}
		return items[i].RuntimeID < items[j].RuntimeID
	})
	for _, assignment := range items {
		switch strings.TrimSpace(assignment.DesiredState) {
		case "installed":
			applyEdgeRuntimeInstall(ctx, identity, assignment)
		case "removed":
			applyEdgeRuntimeRemoval(assignment)
		default:
			continue
		}
	}
}

func applyEdgeRuntimeInstall(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeRuntimeDeviceAssignment) {
	family, runtimeID, err := normalizeEdgeRuntimeAssignmentIdentity(assignment.RuntimeFamily, assignment.RuntimeID)
	if err != nil {
		return
	}
	switch family {
	case "php-fpm":
		applyEdgePHPRuntimeInstall(ctx, identity, assignment, runtimeID)
	case "psgi":
		applyEdgePSGIRuntimeInstall(ctx, identity, assignment, runtimeID)
	default:
		setEdgeRuntimeApplyStatus(edgeRuntimeApplyStatus{
			RuntimeFamily:    family,
			RuntimeID:        runtimeID,
			ArtifactRevision: assignment.ArtifactRevision,
			ArtifactHash:     assignment.ArtifactHash,
			ApplyState:       "failed",
			ApplyError:       "runtime install is not supported for this runtime family",
		})
	}
}

func applyEdgePHPRuntimeInstall(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeRuntimeDeviceAssignment, runtimeID string) {
	family := "php-fpm"
	if !beginEdgeRuntimeAssignmentOp(family, runtimeID) {
		return
	}
	defer endEdgeRuntimeAssignmentOp(family, runtimeID)

	status := edgeRuntimeApplyStatus{
		RuntimeFamily:    family,
		RuntimeID:        runtimeID,
		ArtifactRevision: assignment.ArtifactRevision,
		ArtifactHash:     assignment.ArtifactHash,
		ApplyState:       "installing",
	}
	setEdgeRuntimeApplyStatus(status)

	artifact, err := downloadEdgeRuntimeArtifact(ctx, identity, assignment)
	if err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	wasRunning := edgePHPRuntimeRunningState()[runtimeID]
	stopped := false
	defer func() {
		if stopped && status.ApplyState == "failed" {
			_ = StartPHPRuntimeProcess(runtimeID)
		}
	}()
	if wasRunning {
		stopped = true
		status.ApplyState = "stopping"
		setEdgeRuntimeApplyStatus(status)
		if err := StopPHPRuntimeProcess(runtimeID); err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeRuntimeApplyStatus(status)
			return
		}
	}
	if err := installEdgePHPRuntimeArtifact(artifact.Compressed, artifact.Parsed, assignment); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if err := RefreshPHPRuntimeMaterialization(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if err := ReconcilePHPRuntimeSupervisor(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if wasRunning {
		stopped = false
		if err := StartPHPRuntimeProcess(runtimeID); err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeRuntimeApplyStatus(status)
			return
		}
	}
	status.ArtifactRevision = artifact.Parsed.Revision
	status.ArtifactHash = artifact.Parsed.ArtifactHash
	status.ApplyState = "installed"
	status.ApplyError = ""
	setEdgeRuntimeApplyStatus(status)
}

type edgeDownloadedRuntimeArtifact struct {
	Compressed []byte
	Parsed     runtimeartifactbundle.Parsed
}

func downloadEdgeRuntimeArtifact(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeRuntimeDeviceAssignment) (edgeDownloadedRuntimeArtifact, error) {
	assignment.ArtifactRevision = normalizeEdgeHex64(assignment.ArtifactRevision)
	assignment.ArtifactHash = normalizeEdgeHex64(assignment.ArtifactHash)
	if assignment.ArtifactRevision == "" || assignment.ArtifactHash == "" {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact assignment is missing revision or hash")
	}
	if assignment.CompressedSize <= 0 || assignment.CompressedSize > runtimeartifactbundle.MaxCompressedBytes ||
		assignment.UncompressedSize <= 0 || assignment.UncompressedSize > runtimeartifactbundle.MaxUncompressedBytes ||
		assignment.FileCount <= 0 || assignment.FileCount > runtimeartifactbundle.MaxFiles {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact assignment has invalid size metadata")
	}
	downloadURL, err := centerRuntimeArtifactDownloadURL(identity.CenterURL)
	if err != nil {
		return edgeDownloadedRuntimeArtifact{}, err
	}
	wireReq, err := signedEdgeRuntimeArtifactDownloadRequest(identity, assignment)
	if err != nil {
		return edgeDownloadedRuntimeArtifact{}, err
	}
	httpStatus, body, err := sendEdgeRuntimeArtifactDownload(ctx, downloadURL, wireReq, assignment.CompressedSize)
	if err != nil {
		return edgeDownloadedRuntimeArtifact{}, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("%s", centerHTTPErrorMessage("center runtime artifact download failed", httpStatus, body))
	}
	if int64(len(body)) != assignment.CompressedSize {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact compressed size mismatch")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != assignment.ArtifactHash {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact hash mismatch")
	}
	parsed, err := runtimeartifactbundle.Parse(body)
	if err != nil {
		return edgeDownloadedRuntimeArtifact{}, err
	}
	if parsed.Revision != assignment.ArtifactRevision || parsed.ArtifactHash != assignment.ArtifactHash ||
		parsed.CompressedSize != assignment.CompressedSize || parsed.UncompressedSize != assignment.UncompressedSize ||
		parsed.FileCount != assignment.FileCount {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact metadata mismatch")
	}
	if parsed.Manifest.RuntimeFamily != assignment.RuntimeFamily || parsed.Manifest.RuntimeID != assignment.RuntimeID {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact identity mismatch")
	}
	if !edgeRuntimeArtifactTargetMatchesGateway(parsed.Manifest.Target) {
		return edgeDownloadedRuntimeArtifact{}, fmt.Errorf("runtime artifact target does not match this Gateway platform")
	}
	return edgeDownloadedRuntimeArtifact{
		Compressed: append([]byte(nil), body...),
		Parsed:     parsed,
	}, nil
}

func edgeRuntimeArtifactTargetMatchesGateway(target runtimeartifactbundle.TargetKey) bool {
	platform := currentEdgeGatewayPlatformMetadata()
	if target.OS == "" || target.Arch == "" || target.DistroID == "" || target.DistroVersion == "" {
		return false
	}
	if platform.OS == "" || platform.Arch == "" || platform.DistroID == "" || platform.DistroVersion == "" {
		return false
	}
	if target.OS != platform.OS || target.Arch != platform.Arch || target.DistroID != platform.DistroID || target.DistroVersion != platform.DistroVersion {
		return false
	}
	return target.DistroIDLike == "" || target.DistroIDLike == platform.DistroIDLike
}

func installEdgePHPRuntimeArtifact(compressed []byte, parsed runtimeartifactbundle.Parsed, assignment edgeRuntimeDeviceAssignment) error {
	if parsed.Manifest.RuntimeFamily != "php-fpm" {
		return fmt.Errorf("runtime artifact family is not php-fpm")
	}
	if !edgeRuntimeArtifactTargetMatchesGateway(parsed.Manifest.Target) {
		return fmt.Errorf("runtime artifact target does not match this Gateway platform")
	}
	_, runtimeID, err := normalizeEdgeRuntimeAssignmentIdentity(parsed.Manifest.RuntimeFamily, parsed.Manifest.RuntimeID)
	if err != nil {
		return err
	}
	if runtimeID != assignment.RuntimeID {
		return fmt.Errorf("runtime artifact id mismatch")
	}
	baseDir := filepath.Join(phpRuntimeRootDirFromInventoryPath(currentPHPRuntimeInventoryPath()), "binaries")
	baseAbs, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(baseAbs, 0o755); err != nil {
		return err
	}
	manifestTargetDir := filepath.Join(baseDir, runtimeID)
	stageDir, err := os.MkdirTemp(baseAbs, "."+runtimeID+".install-*")
	if err != nil {
		return err
	}
	stageMoved := false
	defer func() {
		if !stageMoved {
			_ = os.RemoveAll(stageDir)
		}
	}()
	if err := extractEdgeRuntimeArtifactToStage(compressed, parsed, stageDir); err != nil {
		return err
	}
	if err := writeInstalledPHPRuntimeManifest(stageDir, manifestTargetDir, parsed); err != nil {
		return err
	}
	if err := validateStagedPHPRuntimeArtifact(stageDir); err != nil {
		return err
	}
	if err := replaceEdgeManagedRuntimeDir(baseAbs, "php-fpm", runtimeID, stageDir); err != nil {
		return err
	}
	stageMoved = true
	return nil
}

func applyEdgePSGIRuntimeInstall(ctx context.Context, identity edgeDeviceIdentityRecord, assignment edgeRuntimeDeviceAssignment, runtimeID string) {
	family := "psgi"
	if !beginEdgeRuntimeAssignmentOp(family, runtimeID) {
		return
	}
	defer endEdgeRuntimeAssignmentOp(family, runtimeID)

	status := edgeRuntimeApplyStatus{
		RuntimeFamily:    family,
		RuntimeID:        runtimeID,
		ArtifactRevision: assignment.ArtifactRevision,
		ArtifactHash:     assignment.ArtifactHash,
		ApplyState:       "installing",
	}
	setEdgeRuntimeApplyStatus(status)

	artifact, err := downloadEdgeRuntimeArtifact(ctx, identity, assignment)
	if err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	runningProcesses := runningEdgePSGIProcessIDs(runtimeID)
	stopped := false
	defer func() {
		if stopped && status.ApplyState == "failed" {
			for _, processID := range runningProcesses {
				_ = StartPSGIProcess(processID)
			}
		}
	}()
	if len(runningProcesses) > 0 {
		stopped = true
		status.ApplyState = "stopping"
		setEdgeRuntimeApplyStatus(status)
		for _, processID := range runningProcesses {
			if err := StopPSGIProcess(processID); err != nil {
				status.ApplyState = "failed"
				status.ApplyError = err.Error()
				setEdgeRuntimeApplyStatus(status)
				return
			}
		}
	}
	if err := installEdgePSGIRuntimeArtifact(artifact.Compressed, artifact.Parsed, assignment); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if err := RefreshPSGIRuntimeMaterialization(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if err := ReconcilePSGIRuntimeSupervisor(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	stopped = false
	// Start every process that ran before, then report the first error: one that
	// does not start must not leave the others stopped.
	var startErr error
	for _, processID := range runningProcesses {
		if err := StartPSGIProcess(processID); err != nil && startErr == nil {
			startErr = err
		}
	}
	if startErr != nil {
		status.ApplyState = "failed"
		status.ApplyError = startErr.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	status.ArtifactRevision = artifact.Parsed.Revision
	status.ArtifactHash = artifact.Parsed.ArtifactHash
	status.ApplyState = "installed"
	status.ApplyError = ""
	setEdgeRuntimeApplyStatus(status)
}

func installEdgePSGIRuntimeArtifact(compressed []byte, parsed runtimeartifactbundle.Parsed, assignment edgeRuntimeDeviceAssignment) error {
	if parsed.Manifest.RuntimeFamily != "psgi" {
		return fmt.Errorf("runtime artifact family is not psgi")
	}
	if !edgeRuntimeArtifactTargetMatchesGateway(parsed.Manifest.Target) {
		return fmt.Errorf("runtime artifact target does not match this Gateway platform")
	}
	_, runtimeID, err := normalizeEdgeRuntimeAssignmentIdentity(parsed.Manifest.RuntimeFamily, parsed.Manifest.RuntimeID)
	if err != nil {
		return err
	}
	if runtimeID != assignment.RuntimeID {
		return fmt.Errorf("runtime artifact id mismatch")
	}
	baseDir := filepath.Join(psgiRuntimeRootDirFromInventoryPath(currentPSGIRuntimeInventoryPath()), "binaries")
	baseAbs, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(baseAbs, 0o755); err != nil {
		return err
	}
	manifestTargetDir := filepath.Join(baseDir, runtimeID)
	stageDir, err := os.MkdirTemp(baseAbs, "."+runtimeID+".install-*")
	if err != nil {
		return err
	}
	stageMoved := false
	defer func() {
		if !stageMoved {
			_ = os.RemoveAll(stageDir)
		}
	}()
	if err := extractEdgeRuntimeArtifactToStage(compressed, parsed, stageDir); err != nil {
		return err
	}
	if err := writeInstalledPSGIRuntimeManifest(stageDir, manifestTargetDir, parsed); err != nil {
		return err
	}
	if err := validateStagedPSGIRuntimeArtifact(stageDir); err != nil {
		return err
	}
	if err := replaceEdgeManagedRuntimeDir(baseAbs, "psgi", runtimeID, stageDir); err != nil {
		return err
	}
	stageMoved = true
	return nil
}

func extractEdgeRuntimeArtifactToStage(compressed []byte, parsed runtimeartifactbundle.Parsed, stageDir string) error {
	stageAbs, err := filepath.Abs(filepath.Clean(stageDir))
	if err != nil {
		return err
	}
	allowed := make(map[string]runtimeartifactbundle.FileManifest, len(parsed.Manifest.Files))
	for _, file := range parsed.Manifest.Files {
		allowed[file.ArchivePath] = file
	}
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("open runtime artifact gzip: %w", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	written := map[string]struct{}{}
	type pendingRuntimeHardlink struct {
		name   string
		target string
	}
	var hardlinks []pendingRuntimeHardlink
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read runtime artifact tar: %w", err)
		}
		if hdr == nil || hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA && hdr.Typeflag != tar.TypeLink {
			return fmt.Errorf("runtime artifact contains non-regular entry %q", hdr.Name)
		}
		name, err := cleanEdgeRuntimeArchivePath(hdr.Name)
		if err != nil {
			return err
		}
		if name == "manifest.json" || name == "runtime.json" {
			continue
		}
		manifestFile, ok := allowed[name]
		if !ok {
			return fmt.Errorf("runtime artifact contains unexpected archive path %q", name)
		}
		if _, exists := written[name]; exists {
			return fmt.Errorf("runtime artifact contains duplicate archive path %q", name)
		}
		written[name] = struct{}{}
		if hdr.Typeflag == tar.TypeLink {
			linkTarget, err := cleanEdgeRuntimeArchivePath(hdr.Linkname)
			if err != nil {
				return err
			}
			if manifestFile.LinkTarget == "" || manifestFile.LinkTarget != linkTarget {
				return fmt.Errorf("runtime artifact hardlink target mismatch for %q", name)
			}
			hardlinks = append(hardlinks, pendingRuntimeHardlink{name: name, target: linkTarget})
			continue
		}
		if manifestFile.LinkTarget != "" {
			return fmt.Errorf("runtime artifact expected hardlink for %q", name)
		}
		target := filepath.Join(stageAbs, filepath.FromSlash(name))
		if !edgePathWithin(stageAbs, target) {
			return fmt.Errorf("runtime artifact path escapes install directory")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := writeEdgeRuntimeArtifactFile(target, tr, manifestFile.SizeBytes, manifestFile.Mode); err != nil {
			return err
		}
	}
	for _, link := range hardlinks {
		target := filepath.Join(stageAbs, filepath.FromSlash(link.name))
		source := filepath.Join(stageAbs, filepath.FromSlash(link.target))
		if !edgePathWithin(stageAbs, target) || !edgePathWithin(stageAbs, source) {
			return fmt.Errorf("runtime artifact path escapes install directory")
		}
		if _, exists := written[link.target]; !exists {
			return fmt.Errorf("runtime artifact hardlink target %q was not installed", link.target)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.Link(source, target); err != nil {
			return fmt.Errorf("create runtime artifact hardlink %q: %w", link.name, err)
		}
	}
	for _, file := range parsed.Manifest.Files {
		if file.ArchivePath == "runtime.json" {
			continue
		}
		if _, ok := written[file.ArchivePath]; !ok {
			return fmt.Errorf("runtime artifact file %q was not installed", file.ArchivePath)
		}
	}
	return nil
}

func validateStagedPHPRuntimeArtifact(stageDir string) error {
	binaryPath := filepath.Join(stageDir, "php-fpm")
	if ok, message := validatePHPRuntimeBinaryPath(binaryPath); !ok {
		return fmt.Errorf("installed runtime is not available: %s", message)
	}
	if _, err := readPHPRuntimeModuleManifest(binaryPath); err != nil {
		return fmt.Errorf("installed runtime is not available: %s", err.Error())
	}
	return nil
}

func validateStagedPSGIRuntimeArtifact(stageDir string) error {
	perlPath := filepath.Join(stageDir, "perl")
	starmanPath := filepath.Join(stageDir, "starman")
	if ok, message := validatePHPRuntimeBinaryPath(perlPath); !ok {
		return fmt.Errorf("installed runtime is not available: perl: %s", message)
	}
	if ok, message := validatePHPRuntimeBinaryPath(starmanPath); !ok {
		return fmt.Errorf("installed runtime is not available: starman: %s", message)
	}
	if _, err := readPSGIRuntimeModuleManifest(perlPath); err != nil {
		return fmt.Errorf("installed runtime is not available: %s", err.Error())
	}
	return nil
}

func writeInstalledPHPRuntimeManifest(stageDir string, targetDir string, parsed runtimeartifactbundle.Parsed) error {
	binaryPath := filepath.ToSlash(filepath.Join(targetDir, "php-fpm"))
	cliBinaryPath := filepath.ToSlash(filepath.Join(targetDir, "php"))
	manifest := phpRuntimeArtifactManifest{
		RuntimeID:        parsed.Manifest.RuntimeID,
		DisplayName:      parsed.Manifest.DisplayName,
		DetectedVersion:  parsed.Manifest.DetectedVersion,
		BinaryPath:       binaryPath,
		CLIBinaryPath:    cliBinaryPath,
		Source:           "center",
		ArtifactRevision: parsed.Revision,
		SHA256:           parsed.ArtifactHash,
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stageDir, "runtime.json"), append(raw, '\n'), 0o644)
}

func writeInstalledPSGIRuntimeManifest(stageDir string, targetDir string, parsed runtimeartifactbundle.Parsed) error {
	perlPath := filepath.ToSlash(filepath.Join(targetDir, "perl"))
	starmanPath := filepath.ToSlash(filepath.Join(targetDir, "starman"))
	manifest := psgiRuntimeArtifactManifest{
		RuntimeID:        parsed.Manifest.RuntimeID,
		DisplayName:      parsed.Manifest.DisplayName,
		DetectedVersion:  parsed.Manifest.DetectedVersion,
		PerlPath:         perlPath,
		StarmanPath:      starmanPath,
		Source:           "center",
		ArtifactRevision: parsed.Revision,
		SHA256:           parsed.ArtifactHash,
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(stageDir, "runtime.json"), append(raw, '\n'), 0o644)
}

func writeEdgeRuntimeArtifactFile(target string, reader io.Reader, size int64, mode int64) error {
	if size < 0 || size > runtimeartifactbundle.MaxUncompressedBytes {
		return fmt.Errorf("runtime artifact file has invalid size")
	}
	if mode <= 0 {
		mode = 0o644
	}
	file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(mode)&0o777)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(file, io.LimitReader(reader, size+1))
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(target)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(target)
		return closeErr
	}
	if written != size {
		_ = os.Remove(target)
		return fmt.Errorf("runtime artifact file size mismatch")
	}
	return nil
}

func replaceEdgeManagedRuntimeDir(baseAbs string, runtimeFamily string, runtimeID string, stageDir string) error {
	_, id, err := normalizeEdgeRuntimeAssignmentIdentity(runtimeFamily, runtimeID)
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(filepath.Join(baseAbs, id))
	if err != nil {
		return err
	}
	if !edgePathWithin(baseAbs, targetAbs) {
		return fmt.Errorf("runtime path escapes managed directory")
	}
	stageAbs, err := filepath.Abs(filepath.Clean(stageDir))
	if err != nil {
		return err
	}
	if !edgePathWithin(baseAbs, stageAbs) {
		return fmt.Errorf("runtime stage path escapes managed directory")
	}
	if err := chmodEdgeStageDirectory(stageAbs); err != nil {
		return err
	}
	backupAbs := filepath.Join(baseAbs, "."+id+".backup-"+strconv.FormatInt(time.Now().UTC().UnixNano(), 36))
	backupMoved := false
	if _, err := os.Stat(targetAbs); err == nil {
		if err := os.Rename(targetAbs, backupAbs); err != nil {
			return err
		}
		backupMoved = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(stageAbs, targetAbs); err != nil {
		if backupMoved {
			_ = os.Rename(backupAbs, targetAbs)
		}
		return err
	}
	if backupMoved {
		_ = os.RemoveAll(backupAbs)
	}
	return nil
}

func cleanEdgeRuntimeArchivePath(raw string) (string, error) {
	raw = strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if raw == "" || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("runtime artifact contains unsafe archive path")
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return "", fmt.Errorf("runtime artifact contains unsafe archive path")
	}
	return cleaned, nil
}

func edgePathWithin(root string, candidate string) bool {
	rootAbs, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(filepath.Clean(candidate))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, candidateAbs)
	if err != nil {
		return false
	}
	return rel == "." || (rel != "" && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func applyEdgeRuntimeRemoval(assignment edgeRuntimeDeviceAssignment) {
	family, runtimeID, err := normalizeEdgeRuntimeAssignmentIdentity(assignment.RuntimeFamily, assignment.RuntimeID)
	if err != nil {
		return
	}
	switch family {
	case "php-fpm":
		applyEdgePHPRuntimeRemoval(assignment, runtimeID)
	case "psgi":
		applyEdgePSGIRuntimeRemoval(assignment, runtimeID)
	}
}

func applyEdgePHPRuntimeRemoval(assignment edgeRuntimeDeviceAssignment, runtimeID string) {
	family := "php-fpm"
	if !beginEdgeRuntimeAssignmentOp(family, runtimeID) {
		return
	}
	defer endEdgeRuntimeAssignmentOp(family, runtimeID)

	status := edgeRuntimeApplyStatus{
		RuntimeFamily:    family,
		RuntimeID:        runtimeID,
		ArtifactRevision: assignment.ArtifactRevision,
		ArtifactHash:     assignment.ArtifactHash,
		ApplyState:       "removing",
	}
	setEdgeRuntimeApplyStatus(status)

	refs := currentEdgePHPRuntimeReferences(runtimeID)
	if len(refs) > 0 {
		status.ApplyState = "blocked"
		status.ApplyError = "runtime is referenced by Runtime Apps: " + strings.Join(refs, ", ")
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if edgePHPRuntimeRunningState()[runtimeID] {
		status.ApplyState = "blocked"
		status.ApplyError = "runtime process is still running"
		setEdgeRuntimeApplyStatus(status)
		return
	}

	rootDir := phpRuntimeRootDirFromInventoryPath(currentPHPRuntimeInventoryPath())
	for _, base := range []string{
		filepath.Join(rootDir, "runtime"),
		filepath.Join(rootDir, "binaries"),
	} {
		if err := removeEdgeManagedRuntimeDir(base, family, runtimeID); err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeRuntimeApplyStatus(status)
			return
		}
	}
	if err := RefreshPHPRuntimeMaterialization(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if err := ReconcilePHPRuntimeSupervisor(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	status.ApplyState = "removed"
	status.ApplyError = ""
	setEdgeRuntimeApplyStatus(status)
}

func applyEdgePSGIRuntimeRemoval(assignment edgeRuntimeDeviceAssignment, runtimeID string) {
	family := "psgi"
	if !beginEdgeRuntimeAssignmentOp(family, runtimeID) {
		return
	}
	defer endEdgeRuntimeAssignmentOp(family, runtimeID)

	status := edgeRuntimeApplyStatus{
		RuntimeFamily:    family,
		RuntimeID:        runtimeID,
		ArtifactRevision: assignment.ArtifactRevision,
		ArtifactHash:     assignment.ArtifactHash,
		ApplyState:       "removing",
	}
	setEdgeRuntimeApplyStatus(status)

	refs := currentEdgePSGIRuntimeReferences(runtimeID)
	if len(refs) > 0 {
		status.ApplyState = "blocked"
		status.ApplyError = "runtime is referenced by Runtime Apps: " + strings.Join(refs, ", ")
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if edgePSGIRuntimeRunningState()[runtimeID] {
		status.ApplyState = "blocked"
		status.ApplyError = "runtime process is still running"
		setEdgeRuntimeApplyStatus(status)
		return
	}

	rootDir := psgiRuntimeRootDirFromInventoryPath(currentPSGIRuntimeInventoryPath())
	for _, base := range []string{
		filepath.Join(rootDir, "runtime"),
		filepath.Join(rootDir, "binaries"),
	} {
		if err := removeEdgeManagedRuntimeDir(base, family, runtimeID); err != nil {
			status.ApplyState = "failed"
			status.ApplyError = err.Error()
			setEdgeRuntimeApplyStatus(status)
			return
		}
	}
	if err := RefreshPSGIRuntimeMaterialization(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	if err := ReconcilePSGIRuntimeSupervisor(); err != nil {
		status.ApplyState = "failed"
		status.ApplyError = err.Error()
		setEdgeRuntimeApplyStatus(status)
		return
	}
	status.ApplyState = "removed"
	status.ApplyError = ""
	setEdgeRuntimeApplyStatus(status)
}

func currentEdgePHPRuntimeReferences(runtimeID string) []string {
	runtimeID = strings.TrimSpace(runtimeID)
	if runtimeID == "" {
		return nil
	}
	refs := []string{}
	for _, vhost := range currentVhostConfig().Vhosts {
		if normalizeVhostMode(vhost.Mode) != "php-fpm" || strings.TrimSpace(vhost.RuntimeID) != runtimeID {
			continue
		}
		name := strings.TrimSpace(vhost.GeneratedTarget)
		if name == "" {
			name = strings.TrimSpace(vhost.Name)
		}
		if name == "" {
			name = runtimeID
		}
		refs = append(refs, name)
	}
	return uniqueSortedNonEmptyStrings(refs, 32)
}

func currentEdgePSGIRuntimeReferences(runtimeID string) []string {
	runtimeID = strings.TrimSpace(runtimeID)
	if runtimeID == "" {
		return nil
	}
	refs := []string{}
	for _, vhost := range currentVhostConfig().Vhosts {
		if normalizeVhostMode(vhost.Mode) != "psgi" || strings.TrimSpace(vhost.RuntimeID) != runtimeID {
			continue
		}
		name := strings.TrimSpace(vhost.GeneratedTarget)
		if name == "" {
			name = strings.TrimSpace(vhost.Name)
		}
		if name == "" {
			name = runtimeID
		}
		refs = append(refs, name)
	}
	return uniqueSortedNonEmptyStrings(refs, 32)
}

func removeEdgeManagedRuntimeDir(baseDir, runtimeFamily, runtimeID string) error {
	_, id, err := normalizeEdgeRuntimeAssignmentIdentity(runtimeFamily, runtimeID)
	if err != nil {
		return err
	}
	baseAbs, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(filepath.Join(baseAbs, id))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(baseAbs, targetAbs)
	if err != nil {
		return err
	}
	if rel == "." || rel == "" || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." || filepath.IsAbs(rel) {
		return fmt.Errorf("runtime path escapes managed directory")
	}
	return os.RemoveAll(targetAbs)
}

func currentEdgeGatewayPlatformMetadata() edgeGatewayPlatformMetadata {
	platform := edgeGatewayPlatformMetadata{
		OS:   clampEdgeMetadataText(goruntime.GOOS, 32),
		Arch: clampEdgeMetadataText(goruntime.GOARCH, 32),
	}
	if platform.OS != "linux" {
		return platform
	}
	platform.KernelVersion = readEdgePlatformTextFile("/proc/sys/kernel/osrelease", 128)
	osRelease := readEdgeOSRelease()
	platform.DistroID = clampEdgeMetadataText(osRelease["ID"], 64)
	platform.DistroIDLike = clampEdgeMetadataText(osRelease["ID_LIKE"], 128)
	platform.DistroVersion = clampEdgeMetadataText(osRelease["VERSION_ID"], 64)
	return platform
}

func readEdgePlatformTextFile(path string, limit int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return clampEdgeMetadataText(string(raw), limit)
}

func readEdgeOSRelease() map[string]string {
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		raw, err := os.ReadFile(path)
		if err == nil {
			return parseEdgeOSRelease(raw)
		}
	}
	return map[string]string{}
}

func parseEdgeOSRelease(raw []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		switch key {
		case "ID", "ID_LIKE", "VERSION_ID":
		default:
			continue
		}
		value = strings.TrimSpace(value)
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
		out[key] = value
	}
	return out
}

func signedEdgeDeviceConfigSnapshotRequest(identity edgeDeviceIdentityRecord, snapshot edgeconfigsnapshot.Build) (edgeDeviceConfigSnapshotWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeDeviceConfigSnapshotWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeDeviceConfigSnapshotWireRequest{}, err
	}
	req := edgeDeviceConfigSnapshotWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		ConfigRevision:             snapshot.Revision,
		PayloadHash:                snapshot.PayloadHash,
		Snapshot:                   append(json.RawMessage(nil), snapshot.PayloadRaw...),
	}
	req.BodyHash = edgeDeviceConfigSnapshotBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeRuleArtifactBundleRequest(identity edgeDeviceIdentityRecord, bundle edgeartifactbundle.Build) (edgeRuleArtifactBundleWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeRuleArtifactBundleWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeRuleArtifactBundleWireRequest{}, err
	}
	req := edgeRuleArtifactBundleWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		BundleRevision:             bundle.Revision,
		BundleHash:                 bundle.BundleHash,
		CompressedSize:             bundle.CompressedSize,
		UncompressedSize:           bundle.UncompressedSize,
		FileCount:                  bundle.FileCount,
		BundleB64:                  base64.StdEncoding.EncodeToString(bundle.Compressed),
	}
	req.BodyHash = edgeRuleArtifactBundleBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeRuntimeArtifactDownloadRequest(identity edgeDeviceIdentityRecord, assignment edgeRuntimeDeviceAssignment) (edgeRuntimeArtifactDownloadWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeRuntimeArtifactDownloadWireRequest{}, err
	}
	family, runtimeID, err := normalizeEdgeRuntimeAssignmentIdentity(assignment.RuntimeFamily, assignment.RuntimeID)
	if err != nil {
		return edgeRuntimeArtifactDownloadWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeRuntimeArtifactDownloadWireRequest{}, err
	}
	req := edgeRuntimeArtifactDownloadWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		RuntimeFamily:              family,
		RuntimeID:                  runtimeID,
		ArtifactRevision:           normalizeEdgeHex64(assignment.ArtifactRevision),
		ArtifactHash:               normalizeEdgeHex64(assignment.ArtifactHash),
	}
	if req.ArtifactRevision == "" || req.ArtifactHash == "" {
		return edgeRuntimeArtifactDownloadWireRequest{}, fmt.Errorf("runtime artifact assignment is missing revision or hash")
	}
	req.BodyHash = edgeRuntimeArtifactDownloadBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeProxyRulesBundleDownloadRequest(identity edgeDeviceIdentityRecord, assignment edgeProxyRuleDeviceAssignment) (edgeProxyRulesBundleDownloadWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeProxyRulesBundleDownloadWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeProxyRulesBundleDownloadWireRequest{}, err
	}
	req := edgeProxyRulesBundleDownloadWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		BundleRevision:             normalizeEdgeHex64(assignment.BundleRevision),
		PayloadHash:                normalizeEdgeHex64(assignment.PayloadHash),
	}
	if req.BundleRevision == "" || req.PayloadHash == "" {
		return edgeProxyRulesBundleDownloadWireRequest{}, fmt.Errorf("proxy rules assignment is missing revision or hash")
	}
	req.BodyHash = edgeProxyRulesBundleDownloadBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeWAFRuleArtifactDownloadRequest(identity edgeDeviceIdentityRecord, assignment edgeWAFRuleDeviceAssignment) (edgeWAFRuleArtifactDownloadWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeWAFRuleArtifactDownloadWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeWAFRuleArtifactDownloadWireRequest{}, err
	}
	req := edgeWAFRuleArtifactDownloadWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		BundleRevision:             normalizeEdgeHex64(assignment.BundleRevision),
	}
	if req.BundleRevision == "" {
		return edgeWAFRuleArtifactDownloadWireRequest{}, fmt.Errorf("WAF rule assignment is missing revision")
	}
	req.BodyHash = edgeWAFRuleArtifactDownloadBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeAppDeployPackageDownloadRequest(identity edgeDeviceIdentityRecord, assignment edgeAppDeployDeviceAssignment) (edgeAppDeployPackageDownloadWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeAppDeployPackageDownloadWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeAppDeployPackageDownloadWireRequest{}, err
	}
	req := edgeAppDeployPackageDownloadWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		AppID:                      normalizeEdgeAppDeployID(assignment.AppID),
		PackageRevision:            normalizeEdgeHex64(assignment.PackageRevision),
		PackageHash:                normalizeEdgeHex64(assignment.PackageHash),
	}
	if req.AppID == "" || req.PackageRevision == "" || req.PackageHash == "" {
		return edgeAppDeployPackageDownloadWireRequest{}, fmt.Errorf("app deploy assignment is missing package identity")
	}
	req.BodyHash = edgeAppDeployPackageDownloadBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeAppDeployBaselineUploadRequest(identity edgeDeviceIdentityRecord, assignment edgeAppDeployDeviceAssignment, parsed appdeploybundle.Parsed, body []byte) (edgeAppDeployBaselineUploadWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeAppDeployBaselineUploadWireRequest{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeAppDeployBaselineUploadWireRequest{}, err
	}
	req := edgeAppDeployBaselineUploadWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		AppID:                      normalizeEdgeAppDeployID(assignment.AppID),
		RuntimeFamily:              strings.ToLower(strings.TrimSpace(assignment.RuntimeFamily)),
		RuntimeID:                  clampEdgeMetadataText(assignment.RuntimeID, 64),
		ProfileRevision:            normalizeEdgeHex64(assignment.ProfileRevision),
		Roots:                      append([]edgeAppDeployRoot(nil), assignment.Roots...),
		PackageHash:                parsed.PackageHash,
		CompressedSize:             parsed.CompressedSize,
		UncompressedSize:           parsed.UncompressedSize,
		FileCount:                  parsed.FileCount,
		PackageB64:                 base64.StdEncoding.EncodeToString(body),
	}
	if req.AppID == "" || req.RuntimeFamily == "" || req.ProfileRevision == "" || req.PackageHash == "" {
		return edgeAppDeployBaselineUploadWireRequest{}, fmt.Errorf("app deploy adoption assignment is incomplete")
	}
	req.BodyHash = edgeAppDeployBaselineUploadBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func signedEdgeDaemonLogArchiveUploadRequest(identity edgeDeviceIdentityRecord, archive daemonruntime.LogArchive, body []byte) (edgeDaemonLogArchiveUploadWireRequest, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return edgeDaemonLogArchiveUploadWireRequest{}, err
	}
	if len(body) == 0 || int64(len(body)) != archive.CompressedSize || int64(len(body)) > edgeDaemonLogArchiveMaxBytes {
		return edgeDaemonLogArchiveUploadWireRequest{}, fmt.Errorf("daemon log archive size mismatch")
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	if hash != archive.SHA256 {
		return edgeDaemonLogArchiveUploadWireRequest{}, fmt.Errorf("daemon log archive hash mismatch")
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return edgeDaemonLogArchiveUploadWireRequest{}, err
	}
	req := edgeDaemonLogArchiveUploadWireRequest{
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		Timestamp:                  timestamp,
		Nonce:                      nonce,
		AppID:                      normalizeEdgeAppDeployID(archive.AppID),
		ProcessID:                  normalizeEdgeAppDeployID(archive.ProcessID),
		LogFile:                    clampEdgeMetadataText(archive.LogFile, 512),
		ArchiveName:                clampEdgeMetadataText(archive.ArchiveName, 255),
		ArchiveHash:                hash,
		CompressedSize:             int64(len(body)),
		UncompressedSize:           archive.UncompressedSize,
		RotatedAtUnix:              archive.RotatedAtUnix,
		ArchiveB64:                 base64.StdEncoding.EncodeToString(body),
	}
	if req.AppID == "" || req.ArchiveHash == "" || req.UncompressedSize <= 0 || req.RotatedAtUnix <= 0 {
		return edgeDaemonLogArchiveUploadWireRequest{}, fmt.Errorf("daemon log archive metadata is incomplete")
	}
	req.BodyHash = edgeDaemonLogArchiveUploadBodyHash(req)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(req.DeviceID, req.KeyID, req.Timestamp, req.Nonce, req.BodyHash)))
	req.SignatureB64 = base64.StdEncoding.EncodeToString(signature)
	return req, nil
}

func parseEdgeDevicePrivateKey(raw string) (ed25519.PrivateKey, []byte, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, nil, fmt.Errorf("invalid local device private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse local device private key: %w", err)
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("local device private key must be Ed25519")
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("local device public key must be Ed25519")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal local device public key: %w", err)
	}
	return privateKey, publicDER, nil
}

func edgeCenterTLSConfig() centertls.Config {
	return centertls.Config{
		CABundleFile: config.RemoteSSHGatewayCenterTLSCABundleFile,
		ServerName:   config.RemoteSSHGatewayCenterTLSServerName,
	}
}

func edgeCenterHTTPClient() (*http.Client, error) {
	client, err := centertls.HTTPClient(edgeCenterTLSConfig())
	if err != nil {
		return nil, err
	}
	client.CheckRedirect = checkEdgeCenterRedirect
	return client, nil
}

func edgeCenterHTTPClientForAppConfig(cfg config.AppConfigFile) (*http.Client, error) {
	client, err := centertls.HTTPClient(centertls.Config{
		CABundleFile: cfg.RemoteSSH.Gateway.CenterTLSCABundleFile,
		ServerName:   cfg.RemoteSSH.Gateway.CenterTLSServerName,
	})
	if err != nil {
		return nil, err
	}
	client.CheckRedirect = checkEdgeCenterRedirect
	return client, nil
}

// checkEdgeCenterRedirect lets a request to Center follow a redirect to the same
// origin, or from http to https on the same host: a Center that is configured
// with an http URL and answers on https. The request carries a signature, and
// often a body, which must not reach another host. A redirect that turns a POST
// into a GET (301, 302, 303) would send the request without its body, so it is
// refused as well.
func checkEdgeCenterRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errTooManyRedirects
	}
	origin := via[0].URL
	upgrade := strings.EqualFold(origin.Scheme, "http") && strings.EqualFold(req.URL.Scheme, "https") && strings.EqualFold(origin.Hostname(), req.URL.Hostname())
	if !upgrade {
		if err := checkSameOriginRedirect(req, via); err != nil {
			return fmt.Errorf("center redirected to another host or scheme; set the Center URL to the address that it redirects to: %w", err)
		}
	}
	if prev := via[len(via)-1]; prev.Method != req.Method {
		status := 0
		if req.Response != nil {
			status = req.Response.StatusCode
		}
		return fmt.Errorf("center redirected a %s request with status %d; set the Center URL to the address that it redirects to", prev.Method, status)
	}
	return nil
}

func ensureRemoteSSHGatewayCenterSigningKey(ctx context.Context, cfg *config.AppConfigFile) error {
	if cfg == nil || !cfg.RemoteSSH.Gateway.Enabled || !cfg.RemoteSSH.Gateway.EmbeddedServer.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.RemoteSSH.Gateway.CenterSigningPublicKey) != "" {
		return nil
	}
	identity, err := approvedEdgeDeviceIdentityForRemoteSSHCenterSigningKey()
	if err != nil {
		return err
	}
	key, err := fetchEdgeRemoteSSHCenterSigningPublicKeyForIdentity(ctx, identity, *cfg)
	if err != nil {
		return fmt.Errorf("remote ssh gateway could not fetch Center signing key: %w", err)
	}
	cfg.RemoteSSH.Gateway.CenterSigningPublicKey = key
	return nil
}

func approvedEdgeDeviceIdentityForRemoteSSHCenterSigningKey() (edgeDeviceIdentityRecord, error) {
	store := getLogsStatsStore()
	if store == nil {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("runtime DB store is not initialized")
	}
	identity, found, err := loadEdgeDeviceIdentity(store)
	if err != nil {
		return edgeDeviceIdentityRecord{}, err
	}
	if !found {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("Center enrollment is required before enabling Remote SSH on Gateway")
	}
	if normalizeEdgeStatus(identity.EnrollmentStatus) != edgeEnrollmentStatusApproved {
		return edgeDeviceIdentityRecord{}, fmt.Errorf("Center enrollment must be approved before enabling Remote SSH on Gateway")
	}
	return identity, nil
}

func fetchEdgeRemoteSSHCenterSigningPublicKeyForIdentity(ctx context.Context, identity edgeDeviceIdentityRecord, cfg config.AppConfigFile) (string, error) {
	if normalizeEdgeStatus(identity.EnrollmentStatus) != edgeEnrollmentStatusApproved {
		return "", fmt.Errorf("Center enrollment must be approved before enabling Remote SSH on Gateway")
	}
	signingKeyURL, err := centerRemoteSSHSigningKeyURL(identity.CenterURL)
	if err != nil {
		return "", err
	}
	client, err := edgeCenterHTTPClientForAppConfig(cfg)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, signingKeyURL, nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4*1024))
	if err != nil {
		return "", err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if res.StatusCode == http.StatusConflict || res.StatusCode == http.StatusNotFound {
			return "", errEdgeRemoteSSHCenterSigningKeyUnavailable
		}
		return "", fmt.Errorf("%s", centerHTTPErrorMessage("center remote ssh signing key fetch failed", res.StatusCode, body))
	}
	var payload edgeRemoteSSHCenterSigningKeyResponse
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return "", fmt.Errorf("center remote ssh signing key response is invalid JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("center remote ssh signing key response is invalid JSON")
	}
	if strings.TrimSpace(payload.Algorithm) != "ed25519" {
		return "", fmt.Errorf("center remote ssh signing key algorithm is unsupported")
	}
	publicKey := strings.TrimSpace(payload.PublicKey)
	if _, err := parseEdgeRemoteSSHCenterSigningPublicKey(publicKey); err != nil {
		return "", err
	}
	return publicKey, nil
}

func importRemoteSSHGatewayCenterSigningKeyFromApprovedCenter(ctx context.Context, identity edgeDeviceIdentityRecord) {
	if strings.TrimSpace(config.RemoteSSHGatewayCenterSigningPublicKey) != "" {
		return
	}
	if _, err := persistRemoteSSHGatewayCenterSigningKeyFromApprovedCenter(ctx, identity, false, "center:"+identity.DeviceID); err != nil {
		if errors.Is(err, errEdgeRemoteSSHCenterSigningKeyUnavailable) {
			return
		}
		log.Printf("[REMOTE_SSH][WARN] Center signing key import skipped: %v", err)
	}
}

func persistRemoteSSHGatewayCenterSigningKeyFromApprovedCenter(ctx context.Context, identity edgeDeviceIdentityRecord, force bool, actor string) (string, error) {
	if normalizeEdgeStatus(identity.EnrollmentStatus) != edgeEnrollmentStatusApproved {
		return "", nil
	}
	raw, etag, cfg, err := loadSettingsAppConfig()
	if err != nil {
		return "", err
	}
	if existing := strings.TrimSpace(cfg.RemoteSSH.Gateway.CenterSigningPublicKey); existing != "" && !force {
		config.RemoteSSHGatewayCenterSigningPublicKey = existing
		return existing, nil
	}
	key, err := fetchEdgeRemoteSSHCenterSigningPublicKeyForIdentity(ctx, identity, cfg)
	if err != nil {
		return "", err
	}
	cfg.RemoteSSH.Gateway.CenterSigningPublicKey = key
	normalized, err := config.NormalizeAndValidateAppConfigFile(cfg)
	if err != nil {
		return "", err
	}
	nextRaw, err := marshalAppConfigBlob(normalized)
	if err != nil {
		return "", err
	}
	if nextRaw != raw {
		if _, err := persistSettingsAppConfig(normalized, etag, actor); err != nil {
			return "", err
		}
	}
	config.RemoteSSHGatewayCenterSigningPublicKey = key
	action := "imported"
	if force {
		action = "refreshed"
	}
	log.Printf("[REMOTE_SSH] %s Center signing key from approved Center enrollment", action)
	return key, nil
}

func sendEdgeDeviceEnrollment(ctx context.Context, enrollURL string, token string, wireReq edgeDeviceEnrollmentWireRequest) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enrollURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Enrollment-Token", token)
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	client.CheckRedirect = checkSameOriginRedirect
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, 8*1024))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeDeviceStatus(ctx context.Context, statusURL string, wireReq edgeDeviceStatusWireRequest) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, statusURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, appdeploybundle.MaxStatusResponseBytes+1))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	if int64(len(resBody)) > appdeploybundle.MaxStatusResponseBytes {
		return res.StatusCode, nil, fmt.Errorf("%w (%d bytes)", errEdgeCenterStatusResponseTooLarge, appdeploybundle.MaxStatusResponseBytes)
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeDeviceConfigSnapshot(ctx context.Context, identity edgeDeviceIdentityRecord, snapshotURL string, wireReq edgeDeviceConfigSnapshotWireRequest) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, snapshotURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	headers, err := signedEdgeDeviceUploadHeaders(identity, "/v1/device-config-snapshot", body)
	if err != nil {
		return 0, nil, err
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, 8*1024))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeRuleArtifactBundle(ctx context.Context, identity edgeDeviceIdentityRecord, bundleURL string, wireReq edgeRuleArtifactBundleWireRequest) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, bundleURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	headers, err := signedEdgeDeviceUploadHeaders(identity, "/v1/rule-artifact-bundle", body)
	if err != nil {
		return 0, nil, err
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, 8*1024))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeRuntimeArtifactDownload(ctx context.Context, downloadURL string, wireReq edgeRuntimeArtifactDownloadWireRequest, maxBytes int64) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	if maxBytes <= 0 || maxBytes > runtimeartifactbundle.MaxCompressedBytes {
		maxBytes = runtimeartifactbundle.MaxCompressedBytes
	}
	ctx, cancel := context.WithTimeout(ctx, edgeRuntimeArtifactTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downloadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	if int64(len(resBody)) > maxBytes {
		return res.StatusCode, nil, fmt.Errorf("runtime artifact download exceeds %d bytes", maxBytes)
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeProxyRulesBundleDownload(ctx context.Context, downloadURL string, wireReq edgeProxyRulesBundleDownloadWireRequest, maxBytes int64) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	if maxBytes <= 0 || maxBytes > edgeProxyRuleBundleMaxBytes {
		maxBytes = edgeProxyRuleBundleMaxBytes
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downloadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	if int64(len(resBody)) > maxBytes {
		return res.StatusCode, nil, fmt.Errorf("proxy rules bundle download exceeds %d bytes", maxBytes)
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeWAFRuleArtifactDownload(ctx context.Context, downloadURL string, wireReq edgeWAFRuleArtifactDownloadWireRequest, maxBytes int64) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	if maxBytes <= 0 || maxBytes > edgeWAFRuleArtifactMaxBytes {
		maxBytes = edgeWAFRuleArtifactMaxBytes
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downloadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	if int64(len(resBody)) > maxBytes {
		return res.StatusCode, nil, fmt.Errorf("WAF rule artifact download exceeds %d bytes", maxBytes)
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeAppDeployPackageDownload(ctx context.Context, downloadURL string, wireReq edgeAppDeployPackageDownloadWireRequest, maxBytes int64) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	if maxBytes <= 0 || maxBytes > appdeploybundle.MaxCompressedBytes {
		maxBytes = appdeploybundle.MaxCompressedBytes
	}
	ctx, cancel := context.WithTimeout(ctx, edgeAppDeployPackageTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downloadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	if int64(len(resBody)) > maxBytes {
		return res.StatusCode, nil, fmt.Errorf("app deploy package download exceeds %d bytes", maxBytes)
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeAppDeployBaselineUpload(ctx context.Context, identity edgeDeviceIdentityRecord, uploadURL string, wireReq edgeAppDeployBaselineUploadWireRequest) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	if len(body) > appdeploybundle.MaxCompressedBytes*2+64*1024 {
		return 0, nil, fmt.Errorf("app deploy baseline upload payload exceeds limit")
	}
	ctx, cancel := context.WithTimeout(ctx, edgeAppDeployPackageTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	headers, err := signedEdgeDeviceUploadHeaders(identity, "/v1/app-deploy-baseline-upload", body)
	if err != nil {
		return 0, nil, err
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, 1024*1024))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	return res.StatusCode, resBody, nil
}

func sendEdgeDaemonLogArchiveUpload(ctx context.Context, identity edgeDeviceIdentityRecord, uploadURL string, wireReq edgeDaemonLogArchiveUploadWireRequest) (int, []byte, error) {
	body, err := json.Marshal(wireReq)
	if err != nil {
		return 0, nil, err
	}
	if len(body) > edgeDaemonLogArchiveMaxUploadBodyBytes {
		return 0, nil, fmt.Errorf("daemon log archive upload payload exceeds limit")
	}
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	headers, err := signedEdgeDeviceUploadHeaders(identity, "/v1/daemon-log-archive-upload", body)
	if err != nil {
		return 0, nil, err
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, 1024*1024))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	return res.StatusCode, resBody, nil
}

func sendEdgePackedText(ctx context.Context, identity edgeDeviceIdentityRecord, uploadURL, endpoint string, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, edgeEnrollmentHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	headers, err := signedEdgeDeviceUploadHeaders(identity, endpoint, body)
	if err != nil {
		return 0, nil, err
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	client, err := edgeCenterHTTPClient()
	if err != nil {
		return 0, nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	resBody, readErr := io.ReadAll(io.LimitReader(res.Body, 8*1024))
	if readErr != nil {
		return res.StatusCode, nil, readErr
	}
	return res.StatusCode, resBody, nil
}

func pushEdgeRuleArtifactBundleIfChanged(ctx context.Context, identity *edgeDeviceIdentityRecord) bool {
	return pushEdgeRuleArtifactBundle(ctx, identity, false)
}

func pushEdgeRuleArtifactBundle(ctx context.Context, identity *edgeDeviceIdentityRecord, force bool) bool {
	if identity == nil {
		return true
	}
	bundle, found, err := buildEdgeRuleArtifactBundle()
	if err != nil {
		identity.RuleArtifactError = clampEdgeText(err.Error(), 2048)
		return false
	}
	if !found {
		identity.RuleArtifactError = ""
		return true
	}
	if !force && bundle.Revision == strings.TrimSpace(identity.RuleArtifactRevision) {
		identity.RuleArtifactError = ""
		return true
	}
	if !beginEdgeRuleArtifactUpload(bundle.Revision) {
		return false
	}
	defer finishEdgeRuleArtifactUpload(bundle.Revision)

	bundleURL, err := centerRuleArtifactBundleURL(identity.CenterURL)
	if err != nil {
		identity.RuleArtifactError = clampEdgeText(err.Error(), 2048)
		return false
	}
	wireReq, err := signedEdgeRuleArtifactBundleRequest(*identity, bundle)
	if err != nil {
		identity.RuleArtifactError = clampEdgeText(err.Error(), 2048)
		return false
	}
	centerHTTPStatus, centerBody, err := sendEdgeRuleArtifactBundle(ctx, *identity, bundleURL, wireReq)
	if err != nil {
		identity.RuleArtifactError = clampEdgeText(err.Error(), 2048)
		return false
	}
	if centerHTTPStatus < 200 || centerHTTPStatus >= 300 {
		identity.RuleArtifactError = clampEdgeText(centerHTTPErrorMessage("center rule artifact upload failed", centerHTTPStatus, centerBody), 2048)
		return false
	}
	var payload edgeRuleArtifactBundleResponse
	if err := json.Unmarshal(centerBody, &payload); err != nil {
		identity.RuleArtifactError = "center rule artifact response is invalid JSON"
		return false
	}
	if payload.BundleRevision != bundle.Revision {
		identity.RuleArtifactError = "center rule artifact response revision mismatch"
		return false
	}
	identity.RuleArtifactRevision = bundle.Revision
	identity.RuleArtifactPushedAtUnix = time.Now().UTC().Unix()
	if payload.ReceivedAtUnix > 0 {
		identity.RuleArtifactPushedAtUnix = payload.ReceivedAtUnix
	}
	identity.RuleArtifactError = ""
	return true
}

func beginEdgeRuleArtifactUpload(revision string) bool {
	revision = strings.TrimSpace(revision)
	if revision == "" {
		return false
	}
	edgeRuleArtifactUploadMu.Lock()
	defer edgeRuleArtifactUploadMu.Unlock()
	if edgeRuleArtifactUploadRevision != "" {
		return false
	}
	edgeRuleArtifactUploadRevision = revision
	return true
}

func finishEdgeRuleArtifactUpload(revision string) {
	revision = strings.TrimSpace(revision)
	edgeRuleArtifactUploadMu.Lock()
	defer edgeRuleArtifactUploadMu.Unlock()
	if edgeRuleArtifactUploadRevision == revision {
		edgeRuleArtifactUploadRevision = ""
	}
}

func pushEdgeConfigSnapshotIfChanged(ctx context.Context, identity *edgeDeviceIdentityRecord) {
	pushEdgeConfigSnapshot(ctx, identity, false)
}

func pushEdgeConfigSnapshot(ctx context.Context, identity *edgeDeviceIdentityRecord, force bool) {
	if identity == nil {
		return
	}
	snapshot, err := buildEdgeConfigSnapshot(*identity)
	if err != nil {
		identity.ConfigSnapshotError = clampEdgeText(err.Error(), 2048)
		return
	}
	if !force && snapshot.Revision == strings.TrimSpace(identity.ConfigSnapshotRevision) {
		identity.ConfigSnapshotError = ""
		return
	}
	snapshotURL, err := centerDeviceConfigSnapshotURL(identity.CenterURL)
	if err != nil {
		identity.ConfigSnapshotError = clampEdgeText(err.Error(), 2048)
		return
	}
	wireReq, err := signedEdgeDeviceConfigSnapshotRequest(*identity, snapshot)
	if err != nil {
		identity.ConfigSnapshotError = clampEdgeText(err.Error(), 2048)
		return
	}
	centerHTTPStatus, centerBody, err := sendEdgeDeviceConfigSnapshot(ctx, *identity, snapshotURL, wireReq)
	if err != nil {
		identity.ConfigSnapshotError = clampEdgeText(err.Error(), 2048)
		return
	}
	if centerHTTPStatus < 200 || centerHTTPStatus >= 300 {
		identity.ConfigSnapshotError = clampEdgeText(centerHTTPErrorMessage("center config snapshot upload failed", centerHTTPStatus, centerBody), 2048)
		return
	}
	var payload edgeDeviceConfigSnapshotResponse
	if err := json.Unmarshal(centerBody, &payload); err != nil {
		identity.ConfigSnapshotError = "center config snapshot response is invalid JSON"
		return
	}
	if payload.ConfigRevision != snapshot.Revision {
		identity.ConfigSnapshotError = "center config snapshot response revision mismatch"
		return
	}
	identity.ConfigSnapshotRevision = snapshot.Revision
	identity.ConfigSnapshotPushedAtUnix = time.Now().UTC().Unix()
	if payload.ReceivedAtUnix > 0 {
		identity.ConfigSnapshotPushedAtUnix = payload.ReceivedAtUnix
	}
	identity.ConfigSnapshotError = ""
}

func pushEdgeDaemonLogArchives(ctx context.Context, identity *edgeDeviceIdentityRecord) {
	if identity == nil || strings.TrimSpace(identity.CenterURL) == "" || strings.TrimSpace(identity.PrivateKeyPEM) == "" {
		return
	}
	archives, err := daemonruntime.PendingLogArchives(3)
	if err != nil {
		log.Printf("[EDGE][DAEMON_LOG][WARN] list pending daemon log archives: %v", err)
		return
	}
	if len(archives) == 0 {
		return
	}
	uploadURL, err := centerDaemonLogArchiveUploadURL(identity.CenterURL)
	if err != nil {
		log.Printf("[EDGE][DAEMON_LOG][WARN] build upload URL: %v", err)
		return
	}
	for _, archive := range archives {
		body, err := os.ReadFile(filepath.Clean(archive.Path))
		if err != nil {
			log.Printf("[EDGE][DAEMON_LOG][WARN] read archive %s: %v", archive.Path, err)
			continue
		}
		wireReq, err := signedEdgeDaemonLogArchiveUploadRequest(*identity, archive, body)
		if err != nil {
			log.Printf("[EDGE][DAEMON_LOG][WARN] sign archive %s: %v", archive.Path, err)
			continue
		}
		status, respBody, err := sendEdgeDaemonLogArchiveUpload(ctx, *identity, uploadURL, wireReq)
		if err != nil {
			log.Printf("[EDGE][DAEMON_LOG][WARN] upload archive %s: %v", archive.Path, err)
			return
		}
		if status < 200 || status >= 300 {
			log.Printf("[EDGE][DAEMON_LOG][WARN] %s", centerHTTPErrorMessage("center daemon log archive upload failed", status, respBody))
			return
		}
		if err := daemonruntime.RemoveLogArchive(archive.Path); err != nil && !os.IsNotExist(err) {
			log.Printf("[EDGE][DAEMON_LOG][WARN] remove uploaded archive %s: %v", archive.Path, err)
		}
	}
}

func centerEnrollmentErrorMessage(status int, body []byte) string {
	return centerHTTPErrorMessage("center enrollment failed", status, body)
}

func validCenterEnrollmentResponse(body []byte) bool {
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	return strings.TrimSpace(payload.Status) != ""
}

func shouldTryCenterDeviceAPIBaseFallback(status int, body []byte, err error) bool {
	if err != nil {
		// The Center that answered is the right one, only its response is too large.
		return !errors.Is(err, errEdgeCenterStatusResponseTooLarge)
	}
	switch status {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusTooManyRequests:
		return true
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	return trimmed[0] != '{' && trimmed[0] != '['
}

func centerHTTPErrorMessage(operation string, status int, body []byte) string {
	operation = strings.TrimSpace(operation)
	if operation == "" {
		operation = "center request failed"
	}
	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		if strings.TrimSpace(payload.Error) != "" {
			return fmt.Sprintf("%s: HTTP %d: %s", operation, status, strings.TrimSpace(payload.Error))
		}
		if strings.TrimSpace(payload.Message) != "" {
			return fmt.Sprintf("%s: HTTP %d: %s", operation, status, strings.TrimSpace(payload.Message))
		}
	}
	text := strings.TrimSpace(string(body))
	if text != "" {
		return fmt.Sprintf("%s: HTTP %d: %s", operation, status, clampEdgeText(text, 512))
	}
	return fmt.Sprintf("%s: HTTP %d", operation, status)
}

func edgeDeviceStatusFromIdentity(identity edgeDeviceIdentityRecord) edgeDeviceAuthStatusResponse {
	status := edgeDeviceAuthStatusResponse{
		StoreAvailable:             true,
		EdgeEnabled:                config.EdgeEnabled,
		DeviceAuthEnabled:          config.EdgeDeviceAuthEnabled,
		RequireDeviceApproval:      config.EdgeRequireDeviceApproval,
		IdentityConfigured:         true,
		DeviceID:                   identity.DeviceID,
		KeyID:                      identity.KeyID,
		PublicKeyFingerprintSHA256: identity.PublicKeyFingerprintSHA256,
		EnrollmentStatus:           identity.EnrollmentStatus,
		CenterURL:                  identity.CenterURL,
		CenterURLRefused:           centerURLRefused(identity.CenterURL),
		CenterProductID:            identity.CenterProductID,
		CenterStatusCheckedAtUnix:  identity.CenterStatusCheckedAtUnix,
		CenterStatusError:          identity.CenterStatusError,
		ConfigSnapshotRevision:     identity.ConfigSnapshotRevision,
		ConfigSnapshotPushedAtUnix: identity.ConfigSnapshotPushedAtUnix,
		ConfigSnapshotError:        identity.ConfigSnapshotError,
		RuleArtifactRevision:       identity.RuleArtifactRevision,
		RuleArtifactPushedAtUnix:   identity.RuleArtifactPushedAtUnix,
		RuleArtifactError:          identity.RuleArtifactError,
		LastEnrollmentAtUnix:       identity.LastEnrollmentAtUnix,
		LastEnrollmentError:        identity.LastEnrollmentError,
	}
	applyEdgeProxyGateStatus(&status)
	return status
}

func edgeEnrollmentBodyHash(req edgeDeviceEnrollmentWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyPEMB64 + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce,
	))
	return hex.EncodeToString(sum[:])
}

func edgeDeviceStatusBodyHash(req edgeDeviceStatusWireRequest) string {
	body := req.DeviceID + "\n" +
		req.KeyID + "\n" +
		req.PublicKeyFingerprintSHA256 + "\n" +
		req.Timestamp + "\n" +
		req.Nonce + "\n" +
		req.RuntimeRole + "\n" +
		req.BuildVersion + "\n" +
		req.GoVersion + "\n" +
		req.OS + "\n" +
		req.Arch + "\n" +
		req.KernelVersion + "\n" +
		req.DistroID + "\n" +
		req.DistroIDLike + "\n" +
		req.DistroVersion + "\n" +
		strconv.FormatBool(req.RuntimeDeploymentSupported) + "\n" +
		edgeRuntimeInventoryCanonical(req.RuntimeInventory)
	if len(req.AppDeployCandidates) > 0 {
		body += "\n" + edgeAppDeployCandidatesCanonical(req.AppDeployCandidates)
	}
	if req.ProxyRuleApplyStatus != nil {
		body += "\n" + edgeProxyRuleApplyStatusCanonical(*req.ProxyRuleApplyStatus)
	}
	if req.WAFRuleApplyStatus != nil {
		body += "\n" + edgeWAFRuleApplyStatusCanonical(*req.WAFRuleApplyStatus)
	}
	if len(req.AppDeployApplyStatus) > 0 {
		body += "\n" + edgeAppDeployApplyStatusesCanonical(req.AppDeployApplyStatus)
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func edgeRuntimeInventoryCanonical(items []edgeDeviceRuntimeSummary) string {
	if len(items) == 0 {
		return "0"
	}
	sorted := append([]edgeDeviceRuntimeSummary(nil), items...)
	sortEdgeRuntimeSummaries(sorted)
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(sorted)))
	for _, item := range sorted {
		b.WriteByte('\n')
		b.WriteString(item.RuntimeFamily)
		b.WriteByte('\t')
		b.WriteString(item.RuntimeID)
		b.WriteByte('\t')
		b.WriteString(item.DisplayName)
		b.WriteByte('\t')
		b.WriteString(item.DetectedVersion)
		b.WriteByte('\t')
		b.WriteString(item.Source)
		b.WriteByte('\t')
		b.WriteString(strconv.FormatBool(item.Available))
		b.WriteByte('\t')
		b.WriteString(item.AvailabilityMessage)
		b.WriteByte('\t')
		b.WriteString(strconv.Itoa(item.ModuleCount))
		b.WriteByte('\t')
		b.WriteString(strconv.FormatBool(item.UsageReported))
		b.WriteByte('\t')
		b.WriteString(strconv.Itoa(item.AppCount))
		b.WriteByte('\t')
		b.WriteString(strings.Join(uniqueSortedNonEmptyStrings(item.GeneratedTargets, 64), ","))
		b.WriteByte('\t')
		b.WriteString(strconv.FormatBool(item.ProcessRunning))
		b.WriteByte('\t')
		b.WriteString(item.ArtifactRevision)
		b.WriteByte('\t')
		b.WriteString(item.ArtifactHash)
		b.WriteByte('\t')
		b.WriteString(item.ApplyState)
		b.WriteByte('\t')
		b.WriteString(item.ApplyError)
	}
	return b.String()
}

func edgeProxyRuleApplyStatusCanonical(status edgeProxyRuleApplyStatus) string {
	return status.DesiredBundleRevision + "\n" +
		status.LocalProxyETag + "\n" +
		status.ApplyState + "\n" +
		status.ApplyError
}

func edgeWAFRuleApplyStatusCanonical(status edgeWAFRuleApplyStatus) string {
	return status.DesiredBundleRevision + "\n" +
		status.LocalBundleRevision + "\n" +
		status.ApplyState + "\n" +
		status.ApplyError
}

func edgeAppDeployApplyStatusesCanonical(items []edgeAppDeployApplyStatus) string {
	if len(items) == 0 {
		return "0"
	}
	sorted := append([]edgeAppDeployApplyStatus(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].AppID < sorted[j].AppID
	})
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(sorted)))
	for _, item := range sorted {
		b.WriteByte('\n')
		b.WriteString(item.AppID)
		b.WriteByte('\t')
		b.WriteString(item.DesiredPackageRevision)
		b.WriteByte('\t')
		b.WriteString(item.LocalPackageRevision)
		b.WriteByte('\t')
		b.WriteString(item.LocalPackageHash)
		b.WriteByte('\t')
		b.WriteString(item.ApplyState)
		b.WriteByte('\t')
		b.WriteString(item.ApplyError)
		b.WriteByte('\t')
		b.WriteString(item.OutputTail)
	}
	return b.String()
}

func edgeAppDeployCandidatesCanonical(items []edgeAppDeployCandidate) string {
	if len(items) == 0 {
		return "0"
	}
	sorted := append([]edgeAppDeployCandidate(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].AppID < sorted[j].AppID
	})
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(sorted)))
	for _, item := range sorted {
		b.WriteByte('\n')
		b.WriteString(item.AppID)
		b.WriteByte('\t')
		b.WriteString(item.RuntimeFamily)
		b.WriteByte('\t')
		b.WriteString(item.RuntimeID)
		b.WriteByte('\t')
		b.WriteString(strconv.FormatBool(item.Managed))
		b.WriteByte('\t')
		b.WriteString(edgeAppDeployRootsCanonical(item.Roots))
	}
	return b.String()
}

func edgeAppDeployRootsCanonical(items []edgeAppDeployRoot) string {
	if len(items) == 0 {
		return "0"
	}
	sorted := append([]edgeAppDeployRoot(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RootID < sorted[j].RootID
	})
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(sorted)))
	for _, item := range sorted {
		b.WriteByte('\n')
		b.WriteString(item.RootID)
		b.WriteByte('\t')
		b.WriteString(item.RuntimeField)
		b.WriteByte('\t')
		b.WriteString(item.SourcePath)
		b.WriteByte('\t')
		b.WriteString(item.PackagePrefix)
		b.WriteByte('\t')
		b.WriteString(item.TargetSubpath)
		b.WriteByte('\t')
		b.WriteString(edgeAppDeployRuntimeSubpath(item))
		b.WriteByte('\t')
		b.WriteString(strconv.FormatBool(item.Required))
	}
	return b.String()
}

func edgeDeviceConfigSnapshotBodyHash(req edgeDeviceConfigSnapshotWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.ConfigRevision + "\n" +
			req.PayloadHash,
	))
	return hex.EncodeToString(sum[:])
}

func edgeRuleArtifactBundleBodyHash(req edgeRuleArtifactBundleWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.BundleRevision + "\n" +
			req.BundleHash + "\n" +
			fmt.Sprintf("%d", req.CompressedSize) + "\n" +
			fmt.Sprintf("%d", req.UncompressedSize) + "\n" +
			fmt.Sprintf("%d", req.FileCount),
	))
	return hex.EncodeToString(sum[:])
}

func edgeRuntimeArtifactDownloadBodyHash(req edgeRuntimeArtifactDownloadWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.RuntimeFamily + "\n" +
			req.RuntimeID + "\n" +
			req.ArtifactRevision + "\n" +
			req.ArtifactHash,
	))
	return hex.EncodeToString(sum[:])
}

func edgeProxyRulesBundleDownloadBodyHash(req edgeProxyRulesBundleDownloadWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.BundleRevision + "\n" +
			req.PayloadHash,
	))
	return hex.EncodeToString(sum[:])
}

func edgeWAFRuleArtifactDownloadBodyHash(req edgeWAFRuleArtifactDownloadWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.BundleRevision,
	))
	return hex.EncodeToString(sum[:])
}

func edgeAppDeployPackageDownloadBodyHash(req edgeAppDeployPackageDownloadWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.AppID + "\n" +
			req.PackageRevision + "\n" +
			req.PackageHash,
	))
	return hex.EncodeToString(sum[:])
}

func edgeAppDeployBaselineUploadBodyHash(req edgeAppDeployBaselineUploadWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.AppID + "\n" +
			req.RuntimeFamily + "\n" +
			req.RuntimeID + "\n" +
			req.ProfileRevision + "\n" +
			edgeAppDeployRootsCanonical(req.Roots) + "\n" +
			req.PackageHash + "\n" +
			strconv.FormatInt(req.CompressedSize, 10) + "\n" +
			strconv.FormatInt(req.UncompressedSize, 10) + "\n" +
			strconv.Itoa(req.FileCount),
	))
	return hex.EncodeToString(sum[:])
}

func edgeDaemonLogArchiveUploadBodyHash(req edgeDaemonLogArchiveUploadWireRequest) string {
	sum := sha256.Sum256([]byte(
		req.DeviceID + "\n" +
			req.KeyID + "\n" +
			req.PublicKeyFingerprintSHA256 + "\n" +
			req.Timestamp + "\n" +
			req.Nonce + "\n" +
			req.AppID + "\n" +
			req.ProcessID + "\n" +
			req.LogFile + "\n" +
			req.ArchiveName + "\n" +
			req.ArchiveHash + "\n" +
			strconv.FormatInt(req.CompressedSize, 10) + "\n" +
			strconv.FormatInt(req.UncompressedSize, 10) + "\n" +
			strconv.FormatInt(req.RotatedAtUnix, 10),
	))
	return hex.EncodeToString(sum[:])
}

func edgeEnrollmentSignedMessage(deviceID, keyID, timestamp, nonce, bodyHash string) string {
	return deviceID + "\n" + keyID + "\n" + timestamp + "\n" + nonce + "\n" + bodyHash
}

func randomEdgeIdentifier(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(raw[:]), nil
}

func applyEdgeProxyGateStatus(status *edgeDeviceAuthStatusResponse) {
	if status == nil {
		return
	}
	status.RequireDeviceApproval = config.EdgeRequireDeviceApproval
	gate := edgeProxyGateFromStatus(*status)
	status.ProxyLocked = gate.Locked
	status.ProxyLockReason = gate.Reason
}

func currentEdgeProxyGateState() edgeProxyGateState {
	if !config.EdgeEnabled || !config.EdgeRequireDeviceApproval {
		return edgeProxyGateState{}
	}
	store := getLogsStatsStore()
	if store == nil {
		return edgeProxyGateFromStatus(edgeDeviceAuthStatusResponse{})
	}
	cached := store.edgeProxyIdentity.Load()
	if cached == nil || !time.Now().Before(cached.expiresAt) {
		// Publish under the write lock so a refresh cannot undo an invalidation.
		store.mu.Lock()
		defer store.mu.Unlock()
		cached = store.edgeProxyIdentity.Load()
		if cached == nil || !time.Now().Before(cached.expiresAt) {
			expiresAt := time.Now().Add(time.Second)
			rec, found, err := loadEdgeDeviceIdentityUnlocked(store)
			if err != nil {
				return edgeProxyGateState{Locked: true, Reason: edgeProxyLockReasonStoreError}
			}
			cached = &edgeProxyIdentityStatus{found: found, enrollmentStatus: rec.EnrollmentStatus, expiresAt: expiresAt}
			store.edgeProxyIdentity.Store(cached)
		}
	}
	return edgeProxyGateFromStatus(edgeDeviceAuthStatusResponse{StoreAvailable: true, IdentityConfigured: cached.found, EnrollmentStatus: cached.enrollmentStatus})
}

func edgeProxyGateFromStatus(status edgeDeviceAuthStatusResponse) edgeProxyGateState {
	if !config.EdgeEnabled || !config.EdgeRequireDeviceApproval {
		return edgeProxyGateState{}
	}
	if !config.EdgeDeviceAuthEnabled {
		return edgeProxyGateState{Locked: true, Reason: edgeProxyLockReasonAuthDisabled}
	}
	if !status.StoreAvailable {
		return edgeProxyGateState{Locked: true, Reason: edgeProxyLockReasonStoreMissing}
	}
	if !status.IdentityConfigured {
		return edgeProxyGateState{Locked: true, Reason: edgeProxyLockReasonIdentityMissing}
	}
	if status.EnrollmentStatus != edgeEnrollmentStatusApproved {
		return edgeProxyGateState{Locked: true, Reason: edgeProxyLockReasonNotApproved}
	}
	return edgeProxyGateState{}
}

func normalizeEdgeStatus(raw string) string {
	status := strings.ToLower(strings.TrimSpace(raw))
	if status == "" || len(status) > 64 {
		return ""
	}
	for _, r := range status {
		if (r < 'a' || r > 'z') && r != '_' && (r < '0' || r > '9') {
			return ""
		}
	}
	return status
}

func clampEdgeText(raw string, limit int) string {
	raw = strings.TrimSpace(raw)
	if limit <= 0 || len(raw) <= limit {
		return raw
	}
	return raw[:limit]
}

func clampEdgeMetadataText(raw string, limit int) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || limit <= 0 {
		return ""
	}
	if len(raw) > limit {
		raw = raw[:limit]
	}
	for _, r := range raw {
		if r < 0x20 || r > 0x7e {
			return ""
		}
	}
	return raw
}

func clampEdgeDeployText(raw string, limit int) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || limit <= 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if b.Len() >= limit {
			break
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(r)
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func normalizeEdgeHex64(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if len(raw) != 64 {
		return ""
	}
	for _, r := range raw {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return raw
}

func normalizeEdgeAppDeployID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 64 {
		return ""
	}
	for _, r := range raw {
		if (r < 'a' || r > 'z') &&
			(r < 'A' || r > 'Z') &&
			(r < '0' || r > '9') &&
			r != '.' && r != '_' && r != ':' && r != '-' {
			return ""
		}
	}
	return raw
}

type edgeRemoteSSHDeviceSession struct {
	DeviceID                           string `json:"device_id"`
	SessionID                          string `json:"session_id"`
	OperatorPublicKey                  string `json:"operator_public_key"`
	OperatorPublicKeyFingerprintSHA256 string `json:"operator_public_key_fingerprint_sha256"`
	ExpiresAtUnix                      int64  `json:"expires_at_unix"`
	CreatedAtUnix                      int64  `json:"created_at_unix"`
	Nonce                              string `json:"nonce"`
	CenterSigningPublicKey             string `json:"center_signing_public_key"`
	Signature                          string `json:"signature"`
}

var edgeRemoteSSHActive sync.Map

var edgeRemoteSSHHostKeyMu sync.Mutex

func applyEdgeRemoteSSHSession(ctx context.Context, identity edgeDeviceIdentityRecord, session *edgeRemoteSSHDeviceSession) {
	if session == nil || !config.RemoteSSHGatewayEnabled || !config.RemoteSSHGatewayEmbeddedEnabled {
		return
	}
	if err := verifyEdgeRemoteSSHDeviceSession(ctx, identity, *session); err != nil {
		log.Printf("[REMOTE_SSH][WARN] rejected pending session: %v", err)
		return
	}
	if _, loaded := edgeRemoteSSHActive.LoadOrStore(session.SessionID, struct{}{}); loaded {
		return
	}
	go func() {
		defer edgeRemoteSSHActive.Delete(session.SessionID)
		runCtx := context.Background()
		if deadline := time.Unix(session.ExpiresAtUnix, 0).UTC(); time.Now().UTC().Before(deadline) {
			var cancel context.CancelFunc
			runCtx, cancel = context.WithDeadline(runCtx, deadline)
			defer cancel()
		}
		if err := runEdgeRemoteSSHSession(runCtx, identity, *session); err != nil {
			log.Printf("[REMOTE_SSH][WARN] session %s failed: %v", session.SessionID, err)
		}
	}()
	_ = ctx
}

func runEdgeRemoteSSHSession(ctx context.Context, identity edgeDeviceIdentityRecord, session edgeRemoteSSHDeviceSession) error {
	signer, hostFP, err := ensureEdgeRemoteSSHHostSigner(ctx)
	if err != nil {
		return err
	}
	streamURL, err := centerRemoteSSHGatewayStreamURL(identity.CenterURL)
	if err != nil {
		return err
	}
	hostPublicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	headers, err := signedEdgeRemoteSSHGatewayStreamHeaders(identity, session.SessionID, hostFP, hostPublicKey)
	if err != nil {
		return err
	}
	tlsConfig, err := centertls.BuildTLSConfig(edgeCenterTLSConfig())
	if err != nil {
		return err
	}
	conn, err := remotestream.DialUpgradeWithOptions(ctx, streamURL, headers, remotestream.DialOptions{TLSConfig: tlsConfig})
	if err != nil {
		return err
	}
	defer conn.Close()
	return serveEdgeRemoteSSHConn(ctx, conn, session, signer)
}

func serveEdgeRemoteSSHConn(ctx context.Context, conn net.Conn, session edgeRemoteSSHDeviceSession, signer ssh.Signer) error {
	allowedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(session.OperatorPublicKey)))
	if err != nil {
		return fmt.Errorf("parse operator public key: %w", err)
	}
	serverConfig := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-tukuyomi-remote-ssh",
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(allowedKey.Marshal()) {
				return nil, fmt.Errorf("unauthorized remote ssh key")
			}
			return &ssh.Permissions{Extensions: map[string]string{"username": meta.User()}}, nil
		},
	}
	serverConfig.AddHostKey(signer)
	sshConn, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		return err
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(requests)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for newChannel := range channels {
			if newChannel.ChannelType() != "session" {
				_ = newChannel.Reject(ssh.UnknownChannelType, "only session channels are allowed")
				continue
			}
			channel, reqs, err := newChannel.Accept()
			if err != nil {
				continue
			}
			handleEdgeRemoteSSHSessionChannel(ctx, channel, reqs)
		}
	}()
	select {
	case <-ctx.Done():
		_ = sshConn.Close()
		return ctx.Err()
	case <-done:
		return nil
	}
}

type edgeRemoteSSHPTYRequest struct {
	Term     string
	Columns  uint32
	Rows     uint32
	WidthPX  uint32
	HeightPX uint32
	Modes    string
}

type edgeRemoteSSHWindowChangeRequest struct {
	Columns  uint32
	Rows     uint32
	WidthPX  uint32
	HeightPX uint32
}

func handleEdgeRemoteSSHSessionChannel(ctx context.Context, channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	var (
		ptyReq  = edgeRemoteSSHPTYRequest{Term: "xterm", Columns: 80, Rows: 24}
		ptyFile *os.File
		started bool
		done    chan struct{}
	)
	for req := range requests {
		switch req.Type {
		case "pty-req":
			if started {
				replySSHRequest(req, false)
				continue
			}
			var parsed edgeRemoteSSHPTYRequest
			if err := ssh.Unmarshal(req.Payload, &parsed); err != nil || parsed.Columns == 0 || parsed.Rows == 0 || parsed.Columns > 1000 || parsed.Rows > 1000 {
				replySSHRequest(req, false)
				continue
			}
			ptyReq = parsed
			replySSHRequest(req, true)
		case "window-change":
			var parsed edgeRemoteSSHWindowChangeRequest
			if err := ssh.Unmarshal(req.Payload, &parsed); err != nil || parsed.Columns == 0 || parsed.Rows == 0 || parsed.Columns > 1000 || parsed.Rows > 1000 {
				continue
			}
			if ptyFile != nil {
				_ = pty.Setsize(ptyFile, &pty.Winsize{Rows: uint16(parsed.Rows), Cols: uint16(parsed.Columns)})
			}
		case "shell":
			if started {
				replySSHRequest(req, false)
				continue
			}
			started = true
			var startErr error
			ptyFile, done, startErr = startEdgeRemoteSSHShell(ctx, channel, ptyReq)
			replySSHRequest(req, startErr == nil)
			if startErr != nil {
				return
			}
		default:
			replySSHRequest(req, false)
		}
	}
	if ptyFile != nil {
		_ = ptyFile.Close()
	}
	if done != nil {
		<-done
	}
}

func startEdgeRemoteSSHShell(ctx context.Context, channel ssh.Channel, req edgeRemoteSSHPTYRequest) (*os.File, chan struct{}, error) {
	if os.Geteuid() == 0 && strings.TrimSpace(config.RemoteSSHGatewayRunAsUser) == "" {
		return nil, nil, fmt.Errorf("remote ssh refuses to run shell as root without remote_ssh.gateway.embedded_server.run_as_user")
	}
	cmd := exec.CommandContext(ctx, config.RemoteSSHGatewayShell)
	cmd.Dir = config.RemoteSSHGatewayWorkingDir
	cmd.Env = buildEdgeRemoteSSHShellEnv(req.Term, config.RemoteSSHGatewayRunAsUser)
	if runAs := strings.TrimSpace(config.RemoteSSHGatewayRunAsUser); runAs != "" {
		cred, err := remoteSSHCredentialForUser(runAs)
		if err != nil {
			return nil, nil, err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(req.Rows), Cols: uint16(req.Columns)})
	if err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ptmx.Close()
		go func() {
			_, _ = io.Copy(ptmx, channel)
			_ = ptmx.Close()
		}()
		_, _ = io.Copy(channel, ptmx)
		_ = cmd.Wait()
	}()
	return ptmx, done, nil
}

func verifyEdgeRemoteSSHDeviceSession(ctx context.Context, identity edgeDeviceIdentityRecord, session edgeRemoteSSHDeviceSession) error {
	session.DeviceID = strings.TrimSpace(session.DeviceID)
	session.SessionID = strings.TrimSpace(session.SessionID)
	session.OperatorPublicKey = strings.TrimSpace(session.OperatorPublicKey)
	session.OperatorPublicKeyFingerprintSHA256 = strings.ToLower(strings.TrimSpace(session.OperatorPublicKeyFingerprintSHA256))
	session.Nonce = strings.TrimSpace(session.Nonce)
	session.CenterSigningPublicKey = strings.TrimSpace(session.CenterSigningPublicKey)
	session.Signature = strings.TrimSpace(session.Signature)
	if session.DeviceID != identity.DeviceID {
		return fmt.Errorf("remote ssh session device mismatch")
	}
	if session.SessionID == "" || session.OperatorPublicKey == "" || session.Nonce == "" || session.ExpiresAtUnix <= time.Now().UTC().Unix() {
		return fmt.Errorf("remote ssh session payload is incomplete")
	}
	operatorKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(session.OperatorPublicKey))
	if err != nil {
		return fmt.Errorf("remote ssh operator key is invalid: %w", err)
	}
	if got := remoteSSHPublicKeyFingerprintHex(operatorKey); got != session.OperatorPublicKeyFingerprintSHA256 {
		return fmt.Errorf("remote ssh operator key fingerprint mismatch")
	}
	if _, err := centerRemoteSSHGatewayStreamURL(identity.CenterURL); err != nil {
		return err
	}
	configuredCenterSigningKey := strings.TrimSpace(config.RemoteSSHGatewayCenterSigningPublicKey)
	if session.CenterSigningPublicKey != configuredCenterSigningKey {
		refreshed, refreshErr := persistRemoteSSHGatewayCenterSigningKeyFromApprovedCenter(ctx, identity, true, "center:"+identity.DeviceID)
		if refreshErr != nil {
			return fmt.Errorf("remote ssh center signing key refresh failed: %w", refreshErr)
		}
		configuredCenterSigningKey = strings.TrimSpace(refreshed)
		if session.CenterSigningPublicKey != configuredCenterSigningKey {
			return fmt.Errorf("remote ssh center signing key mismatch")
		}
	}
	centerPublicKey, err := parseEdgeRemoteSSHCenterSigningPublicKey(configuredCenterSigningKey)
	if err != nil {
		return err
	}
	signature, err := base64.StdEncoding.DecodeString(session.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("remote ssh session signature is invalid")
	}
	if !ed25519.Verify(centerPublicKey, []byte(edgeRemoteSSHDeviceSessionSignedMessage(session)), signature) {
		return fmt.Errorf("remote ssh session signature verification failed")
	}
	return acceptEdgeRemoteSSHSessionNonce(ctx, session.SessionID, session.Nonce, session.ExpiresAtUnix)
}

func parseEdgeRemoteSSHCenterSigningPublicKey(value string) (ed25519.PublicKey, error) {
	value = strings.TrimSpace(value)
	raw, ok := strings.CutPrefix(value, "ed25519:")
	if !ok || raw == "" {
		return nil, fmt.Errorf("remote ssh center signing public key is not configured")
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("remote ssh center signing public key is invalid")
	}
	return ed25519.PublicKey(decoded), nil
}

func edgeRemoteSSHDeviceSessionSignedMessage(session edgeRemoteSSHDeviceSession) string {
	return strings.Join([]string{
		"tukuyomi-remote-ssh-pending-v1",
		strings.TrimSpace(session.DeviceID),
		strings.TrimSpace(session.SessionID),
		strings.TrimSpace(session.OperatorPublicKey),
		strings.ToLower(strings.TrimSpace(session.OperatorPublicKeyFingerprintSHA256)),
		strconv.FormatInt(session.ExpiresAtUnix, 10),
		strconv.FormatInt(session.CreatedAtUnix, 10),
		strings.TrimSpace(session.Nonce),
	}, "\n")
}

func acceptEdgeRemoteSSHSessionNonce(ctx context.Context, sessionID string, nonce string, expiresAtUnix int64) error {
	sessionID = strings.TrimSpace(sessionID)
	nonce = strings.TrimSpace(nonce)
	if sessionID == "" || nonce == "" || expiresAtUnix <= time.Now().UTC().Unix() {
		return fmt.Errorf("remote ssh nonce payload is invalid")
	}
	sum := sha256.Sum256([]byte("remote-ssh-session-nonce\n" + sessionID + "\n" + nonce))
	nonceHash := hex.EncodeToString(sum[:])
	now := time.Now().UTC().Unix()
	return WithConfigDBStore(func(db *sql.DB, driver string) error {
		if _, err := db.ExecContext(ctx, `DELETE FROM remote_ssh_accepted_nonces WHERE expires_at_unix <= `+remoteSSHPlaceholder(driver, 1), now); err != nil {
			return err
		}
		_, err := db.ExecContext(ctx, `
INSERT INTO remote_ssh_accepted_nonces (nonce_hash, session_id, expires_at_unix, accepted_at_unix)
VALUES (`+remoteSSHPlaceholders(driver, 4, 1)+`)`,
			nonceHash,
			sessionID,
			expiresAtUnix,
			now,
		)
		if err != nil {
			return fmt.Errorf("remote ssh session nonce replay rejected")
		}
		return nil
	})
}

func remoteSSHPlaceholder(driver string, index int) string {
	if driver == "pgsql" {
		return fmt.Sprintf("$%d", index)
	}
	return "?"
}

func buildEdgeRemoteSSHShellEnv(term string, runAsUser string) []string {
	env := []string{
		"TERM=" + clampRemoteSSHTerm(term),
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	username := strings.TrimSpace(runAsUser)
	home := ""
	if username != "" {
		if u, err := user.Lookup(username); err == nil {
			home = strings.TrimSpace(u.HomeDir)
		}
	} else if u, err := user.Current(); err == nil {
		username = strings.TrimSpace(u.Username)
		home = strings.TrimSpace(u.HomeDir)
		if slash := strings.LastIndex(username, string(os.PathSeparator)); slash >= 0 {
			username = username[slash+1:]
		}
	}
	if username != "" {
		env = append(env, "USER="+username, "LOGNAME="+username)
	}
	if strings.HasPrefix(home, "/") {
		env = append(env, "HOME="+home)
	}
	return env
}

func replySSHRequest(req *ssh.Request, ok bool) {
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func remoteSSHCredentialForUser(name string) (*syscall.Credential, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid uid for %s", name)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid gid for %s", name)
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

func ensureEdgeRemoteSSHHostSigner(ctx context.Context) (ssh.Signer, string, error) {
	edgeRemoteSSHHostKeyMu.Lock()
	defer edgeRemoteSSHHostKeyMu.Unlock()

	var signer ssh.Signer
	var fingerprint string
	err := WithConfigDBStore(func(db *sql.DB, driver string) error {
		row := db.QueryRowContext(ctx, `
SELECT private_key_pem, public_key_fingerprint_sha256
  FROM remote_ssh_host_keys
 ORDER BY created_at_unix ASC
 LIMIT 1`)
		var privatePEM string
		if err := row.Scan(&privatePEM, &fingerprint); err == nil {
			parsed, parseErr := signerFromRemoteSSHPrivateKeyPEM(privatePEM)
			if parseErr != nil {
				return parseErr
			}
			signer = parsed
			return nil
		} else if err != sql.ErrNoRows {
			return err
		}
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
		if err != nil {
			return err
		}
		privatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}))
		parsed, err := ssh.NewSignerFromKey(privateKey)
		if err != nil {
			return err
		}
		fingerprint = remoteSSHPublicKeyFingerprintHex(parsed.PublicKey())
		keyID, err := remoteSSHHostKeyID()
		if err != nil {
			return err
		}
		_, err = db.ExecContext(ctx, `
INSERT INTO remote_ssh_host_keys
    (key_id, private_key_pem, public_key_fingerprint_sha256, created_at_unix, rotated_at_unix)
VALUES
    (`+remoteSSHPlaceholders(driver, 5, 1)+`)`,
			keyID,
			privatePEM,
			fingerprint,
			time.Now().UTC().Unix(),
			int64(0),
		)
		if err != nil {
			return err
		}
		signer = parsed
		return nil
	})
	return signer, fingerprint, err
}

func signerFromRemoteSSHPrivateKeyPEM(raw string) (ssh.Signer, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("invalid remote ssh host key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}

func remoteSSHPublicKeyFingerprintHex(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return hex.EncodeToString(sum[:])
}

func remoteSSHHostKeyID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "host-" + hex.EncodeToString(raw[:]), nil
}

func signedEdgeRemoteSSHGatewayStreamHeaders(identity edgeDeviceIdentityRecord, sessionID string, hostKeyFingerprint string, hostPublicKey string) (http.Header, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return nil, err
	}
	bodyHash := edgeRemoteSSHGatewayStreamBodyHash(sessionID, hostKeyFingerprint, hostPublicKey)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(identity.DeviceID, identity.KeyID, timestamp, nonce, bodyHash)))
	headers := http.Header{}
	headers.Set("X-Tukuyomi-Device-ID", identity.DeviceID)
	headers.Set("X-Tukuyomi-Key-ID", identity.KeyID)
	headers.Set("X-Tukuyomi-Public-Key-Fingerprint-SHA256", identity.PublicKeyFingerprintSHA256)
	headers.Set("X-Tukuyomi-Remote-SSH-Session-ID", strings.TrimSpace(sessionID))
	headers.Set("X-Tukuyomi-Remote-SSH-Host-Key-Fingerprint-SHA256", strings.ToLower(strings.TrimSpace(hostKeyFingerprint)))
	headers.Set("X-Tukuyomi-Remote-SSH-Host-Public-Key", strings.TrimSpace(hostPublicKey))
	headers.Set("X-Tukuyomi-Timestamp", timestamp)
	headers.Set("X-Tukuyomi-Nonce", nonce)
	headers.Set("X-Tukuyomi-Body-Hash", bodyHash)
	headers.Set("X-Tukuyomi-Signature", base64.StdEncoding.EncodeToString(signature))
	return headers, nil
}

func edgeRemoteSSHGatewayStreamBodyHash(sessionID string, hostKeyFingerprint string, hostPublicKey string) string {
	sum := sha256.Sum256([]byte("remote-ssh-gateway-stream\n" + strings.TrimSpace(sessionID) + "\n" + strings.ToLower(strings.TrimSpace(hostKeyFingerprint)) + "\n" + strings.TrimSpace(hostPublicKey)))
	return hex.EncodeToString(sum[:])
}

// signedEdgeDeviceUploadHeaders signs an upload in headers, as the Remote SSH
// Gateway stream does, so Center can check the device before it reads the
// body. The JSON body keeps its own signature.
func signedEdgeDeviceUploadHeaders(identity edgeDeviceIdentityRecord, endpoint string, body []byte) (http.Header, error) {
	privateKey, _, err := parseEdgeDevicePrivateKey(identity.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	nonce, err := randomEdgeIdentifier("nonce")
	if err != nil {
		return nil, err
	}
	contentSum := sha256.Sum256(body)
	contentHash := hex.EncodeToString(contentSum[:])
	bodyHash := edgeDeviceUploadBodyHash(endpoint, contentHash)
	signature := ed25519.Sign(privateKey, []byte(edgeEnrollmentSignedMessage(identity.DeviceID, identity.KeyID, timestamp, nonce, bodyHash)))
	headers := http.Header{}
	headers.Set("X-Tukuyomi-Device-ID", identity.DeviceID)
	headers.Set("X-Tukuyomi-Key-ID", identity.KeyID)
	headers.Set("X-Tukuyomi-Public-Key-Fingerprint-SHA256", identity.PublicKeyFingerprintSHA256)
	headers.Set("X-Tukuyomi-Timestamp", timestamp)
	headers.Set("X-Tukuyomi-Nonce", nonce)
	headers.Set("X-Tukuyomi-Content-SHA256", contentHash)
	headers.Set("X-Tukuyomi-Body-Hash", bodyHash)
	headers.Set("X-Tukuyomi-Signature", base64.StdEncoding.EncodeToString(signature))
	return headers, nil
}

func edgeDeviceUploadBodyHash(endpoint string, contentSHA256 string) string {
	sum := sha256.Sum256([]byte("device-upload\n" + strings.TrimSpace(endpoint) + "\n" + strings.ToLower(strings.TrimSpace(contentSHA256))))
	return hex.EncodeToString(sum[:])
}

func centerRemoteSSHGatewayStreamURL(centerBaseURL string) (string, error) {
	baseURL, err := normalizeCenterDeviceAPIBaseURL(centerBaseURL)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("center URL is not configured")
	}
	if u.Scheme == "http" && !remoteSSHCenterURLAllowsHTTP(u) {
		return "", fmt.Errorf("remote ssh center URL must use https unless it is literal loopback HTTP or admin.allow_insecure_defaults is enabled for local testing")
	}
	return centerDeviceAPIURL(baseURL, "/v1/remote-ssh/gateway-stream")
}

func centerRemoteSSHSigningKeyURL(centerBaseURL string) (string, error) {
	baseURL, err := normalizeCenterDeviceAPIBaseURL(centerBaseURL)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("center URL is not configured")
	}
	if u.Scheme == "http" && !remoteSSHCenterURLAllowsHTTP(u) {
		return "", fmt.Errorf("remote ssh center URL must use https unless it is literal loopback HTTP or admin.allow_insecure_defaults is enabled for local testing")
	}
	return centerDeviceAPIURL(baseURL, "/v1/remote-ssh/signing-key")
}

func remoteSSHCenterURLAllowsHTTP(u *url.URL) bool {
	if config.AllowInsecureDefaults {
		return true
	}
	if u == nil {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(u.Hostname()))
	return ip != nil && ip.IsLoopback()
}

func remoteSSHPlaceholders(driver string, count int, start int) string {
	parts := make([]string, 0, count)
	for i := 0; i < count; i++ {
		if driver == "pgsql" {
			parts = append(parts, fmt.Sprintf("$%d", start+i))
		} else {
			parts = append(parts, "?")
		}
	}
	return strings.Join(parts, ", ")
}

func clampRemoteSSHTerm(term string) string {
	term = strings.TrimSpace(term)
	if term == "" || len(term) > 64 {
		return "xterm"
	}
	for _, r := range term {
		if r < 32 || r > 126 || r == '=' {
			return "xterm"
		}
	}
	return term
}
