package center

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/appdeploybundle"
	"tukuyomi/internal/config"
	"tukuyomi/internal/edgeartifactbundle"
	"tukuyomi/internal/handler"
	"tukuyomi/internal/middleware"
)

var centerExperimentalAppDeployDeviceAPI atomic.Bool

type enrollmentDecisionRequest struct {
	Reason string `json:"reason"`
}

type enrollmentTokenCreateRequest struct {
	Label         string `json:"label"`
	MaxUses       int64  `json:"max_uses"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
}

type runtimeAssignmentRequest struct {
	RuntimeFamily    string `json:"runtime_family"`
	RuntimeID        string `json:"runtime_id"`
	ArtifactRevision string `json:"artifact_revision"`
	Reason           string `json:"reason"`
}

type runtimeAssignmentClearRequest struct {
	RuntimeFamily string `json:"runtime_family"`
	RuntimeID     string `json:"runtime_id"`
}

type runtimeAssignmentRemovalRequest struct {
	RuntimeFamily string `json:"runtime_family"`
	RuntimeID     string `json:"runtime_id"`
	Reason        string `json:"reason"`
}

type runtimeArtifactImportRequest struct {
	ArtifactB64 string `json:"artifact_b64"`
}

type runtimeBuildStartRequest struct {
	RuntimeFamily string `json:"runtime_family"`
	RuntimeID     string `json:"runtime_id"`
	Assign        bool   `json:"assign"`
	Reason        string `json:"reason"`
}

type appDeployRequestCreateRequest struct {
	AppID               string                `json:"app_id"`
	Operation           string                `json:"operation"`
	PackageRevision     string                `json:"package_revision"`
	BasePackageRevision string                `json:"base_package_revision"`
	RuntimeFamily       string                `json:"runtime_family"`
	RuntimeID           string                `json:"runtime_id"`
	Roots               []AppDeployRootRecord `json:"roots"`
	RestartBehavior     string                `json:"restart_behavior"`
	ScriptTimeoutSec    int64                 `json:"script_timeout_sec"`
	PreSwitchScript     string                `json:"pre_switch_script"`
	PostSwitchScript    string                `json:"post_switch_script"`
	Reason              string                `json:"reason"`
}

type appDeployRequestClearRequest struct {
	AppID string `json:"app_id"`
}

type proxyRuleBundleBuildRequest struct {
	Raw                  string `json:"raw"`
	SourceConfigRevision string `json:"source_config_revision"`
	SourceProxyETag      string `json:"source_proxy_etag"`
	Assign               bool   `json:"assign"`
	Reason               string `json:"reason"`
}

type proxyRuleAssignmentRequest struct {
	BundleRevision string `json:"bundle_revision"`
	Reason         string `json:"reason"`
}

type wafRuleAssignmentRequest struct {
	BundleRevision string `json:"bundle_revision"`
	Reason         string `json:"reason"`
}

type remoteSSHPolicyUpdateRequest struct {
	Enabled   bool  `json:"enabled"`
	MaxTTLSec int64 `json:"max_ttl_sec"`
	// AllowedRunAsUser never had an effect. A client that still sends a user
	// is told where the user is set.
	AllowedRunAsUser string `json:"allowed_run_as_user"`
	RequireReason    *bool  `json:"require_reason"`
}

type remoteSSHSessionCreateRequest struct {
	OperatorPublicKey string `json:"operator_public_key"`
	TTLSec            int64  `json:"ttl_sec"`
	Reason            string `json:"reason"`
}

type remoteSSHSigningKeyRotateRequest struct {
	Confirm bool `json:"confirm"`
}

type proxyRuleValidateRequest struct {
	Raw string `json:"raw"`
}

func registerDeviceEnrollmentRoutes(r *gin.Engine, runtimeCfg RuntimeConfig) {
	centerExperimentalAppDeployDeviceAPI.Store(runtimeCfg.ExperimentalAppDeployEnabled)
	deviceUploadLimit := middleware.ConcurrencyGuardMiddleware(middleware.NewConcurrencyGuard(MaxConcurrentDeviceUploadBodies, "device_upload"))
	r.POST("/v1/enroll", postDeviceEnrollment)
	r.POST("/v1/device-status", postDeviceStatus)
	requireSignedUploads := runtimeCfg.RequireSignedDeviceUploadHeaders
	r.POST("/v1/device-config-snapshot", deviceUploadSignatureMiddleware("/v1/device-config-snapshot", requireSignedUploads), deviceUploadLimit, postDeviceConfigSnapshot)
	r.POST("/v1/rule-artifact-bundle", deviceUploadSignatureMiddleware("/v1/rule-artifact-bundle", requireSignedUploads), deviceUploadLimit, postRuleArtifactBundle)
	r.POST("/v1/runtime-artifact-download", postRuntimeArtifactDownload)
	r.POST("/v1/proxy-rules-bundle-download", postProxyRulesBundleDownload)
	r.POST("/v1/waf-rule-artifact-download", postWAFRuleArtifactDownload)
	r.POST("/v1/waf-exclusions-download", postWAFExclusionsDownload)
	r.POST("/v1/fp-tuner-result-upload", deviceUploadSignatureMiddleware("/v1/fp-tuner-result-upload", true), deviceUploadLimit, postFPTunerResultUpload)
	r.POST("/v1/waf-blocks-upload", deviceUploadSignatureMiddleware("/v1/waf-blocks-upload", true), deviceUploadLimit, postWAFBlocksUpload)
	if runtimeCfg.ExperimentalAppDeployEnabled {
		baselineUploadLimit := middleware.ConcurrencyGuardMiddleware(middleware.NewQueuedConcurrencyGuard(
			MaxConcurrentAppDeployBaselineUploadBodies,
			MaxQueuedAppDeployBaselineUploads,
			AppDeployBaselineUploadQueueTimeout,
			"app_deploy_baseline_upload",
		))
		daemonLogUploadLimit := middleware.ConcurrencyGuardMiddleware(middleware.NewConcurrencyGuard(MaxConcurrentDaemonLogArchiveUploadBodies, "daemon_log_upload"))
		r.POST("/v1/app-deploy-package-download", postAppDeployPackageDownload)
		r.POST("/v1/app-deploy-baseline-upload", deviceUploadSignatureMiddleware("/v1/app-deploy-baseline-upload", requireSignedUploads), baselineUploadLimit, postAppDeployBaselineUpload)
		r.POST("/v1/daemon-log-archive-upload", deviceUploadSignatureMiddleware("/v1/daemon-log-archive-upload", requireSignedUploads), daemonLogUploadLimit, postDaemonLogArchiveUpload)
	}
	r.GET("/v1/remote-ssh/signing-key", getPublicRemoteSSHSigningKey)
	r.GET("/v1/remote-ssh/gateway-stream", getRemoteSSHGatewayStream)
	r.GET(
		"/v1/remote-ssh/operator-stream",
		handler.AdminAuthCookieNamesMiddleware(centerAdminAuthCookieNames),
		middleware.AdminAuthRequiredWithResolver(handler.DBAdminAuthResolverWithCookieNames(centerAdminAuthCookieNames)),
		getRemoteSSHOperatorStream,
	)
}

func registerCenterDeviceAdminRoutes(api *gin.RouterGroup, runtimeCfg RuntimeConfig) {
	api.GET("/devices", getCenterDevices)
	api.POST("/devices/:device_id/revoke", postCenterDeviceRevoke)
	api.POST("/devices/:device_id/archive", postCenterDeviceArchive)
	api.GET("/devices/:device_id/config-snapshot", getCenterDeviceConfigSnapshot)
	api.GET("/devices/:device_id/config-snapshots", getCenterDeviceConfigSnapshots)
	api.GET("/devices/:device_id/config-snapshots/:revision", getCenterDeviceConfigSnapshotRevision)
	api.POST("/devices/:device_id/config-snapshots/:revision/delete", postCenterDeviceItemDelete(DeleteDeviceConfigSnapshot))
	api.GET("/devices/:device_id/runtime-deployment", getCenterDeviceRuntimeDeployment)
	api.GET("/devices/:device_id/proxy-rules", getCenterDeviceProxyRules)
	api.POST("/devices/:device_id/proxy-rules/validate", postCenterDeviceProxyRulesValidate)
	api.POST("/devices/:device_id/proxy-rules/bundles", postCenterDeviceProxyRuleBundle)
	api.GET("/devices/:device_id/proxy-rules/bundles/:revision", getCenterDeviceProxyRuleBundle)
	api.POST("/devices/:device_id/proxy-rules/bundles/:revision/delete", postCenterDeviceItemDelete(DeleteProxyRuleBundle))
	api.POST("/devices/:device_id/proxy-rules/assignments", postCenterDeviceProxyRuleAssignment)
	api.POST("/devices/:device_id/proxy-rules/assignments/clear", postCenterDeviceProxyRuleAssignmentClear)
	api.GET("/devices/:device_id/waf-rules", getCenterDeviceWAFRules)
	api.GET("/devices/:device_id/waf-rules/bundles/:revision", getCenterDeviceWAFRuleBundle)
	api.POST("/devices/:device_id/waf-rules/bundles/:revision/delete", postCenterDeviceItemDelete(DeleteWAFRuleBundle))
	api.GET("/devices/:device_id/waf-rules/bundles/:revision/download", getCenterDeviceWAFRuleBundleDownload)
	api.POST("/devices/:device_id/waf-rules/bundles/import", postCenterDeviceWAFRuleBundleImport)
	api.GET("/devices/:device_id/waf-rules/bundles/:revision/files", getCenterDeviceWAFRuleBundleFile)
	api.POST("/devices/:device_id/waf-rules/assignments", postCenterDeviceWAFRuleAssignment)
	api.POST("/devices/:device_id/waf-rules/assignments/clear", postCenterDeviceWAFRuleAssignmentClear)
	api.GET("/devices/:device_id/remote-ssh", getCenterDeviceRemoteSSH)
	api.PUT("/devices/:device_id/remote-ssh/policy", putCenterDeviceRemoteSSHPolicy)
	api.POST("/devices/:device_id/remote-ssh/sessions", postCenterDeviceRemoteSSHSession)
	api.POST("/devices/:device_id/remote-ssh/web-terminal", postCenterDeviceRemoteSSHWebTerminal)
	api.GET("/remote-ssh/signing-key", getCenterRemoteSSHSigningKey)
	api.POST("/remote-ssh/signing-key/rotate", postCenterRemoteSSHSigningKeyRotate)
	api.GET("/remote-ssh/web-terminals/:terminal_id/ws", getCenterRemoteSSHWebTerminalWS)
	api.POST("/remote-ssh/sessions/:session_id/close", postCenterRemoteSSHSessionClose)
	api.POST("/remote-ssh/sessions/:session_id/terminate", postCenterRemoteSSHSessionTerminate)
	if runtimeCfg.ExperimentalAppDeployEnabled {
		api.GET("/devices/:device_id/app-deployments", getCenterDeviceAppDeployments)
		api.GET("/devices/:device_id/app-deployments/packages/:revision", getCenterDeviceAppDeployPackage)
		api.POST("/devices/:device_id/app-deployments/packages/:revision/delete", postCenterDeviceItemDelete(DeleteAppDeployPackage))
		api.GET("/devices/:device_id/app-deployments/packages/:revision/diff", getCenterDeviceAppDeployPackageDiff)
		api.GET("/devices/:device_id/app-deployments/packages/:revision/download", getCenterDeviceAppDeployPackageDownload)
		api.GET("/devices/:device_id/app-deployments/packages/:revision/files", getCenterDeviceAppDeployPackageFile)
		api.POST("/devices/:device_id/app-deployments/packages/import", postCenterDeviceAppDeployPackageImport)
		api.POST("/devices/:device_id/app-deployments/requests", postCenterDeviceAppDeployRequest)
		api.POST("/devices/:device_id/app-deployments/requests/clear", postCenterDeviceAppDeployRequestClear)
		api.GET("/devices/:device_id/app-deployments/daemon-logs/:revision/download", getCenterDeviceDaemonLogArchiveDownload)
		api.POST("/devices/:device_id/app-deployments/daemon-logs/:revision/delete", postCenterDeviceDaemonLogArchiveDelete)
	}
	api.POST("/devices/:device_id/runtime-assignments", postCenterDeviceRuntimeAssignment)
	api.POST("/devices/:device_id/runtime-assignments/remove", postCenterDeviceRuntimeAssignmentRemoval)
	api.POST("/devices/:device_id/runtime-assignments/clear", postCenterDeviceRuntimeAssignmentClear)
	api.POST("/runtime-artifacts/import", postCenterRuntimeArtifactImport)
	api.POST("/runtime-artifacts/:revision/delete", postCenterRuntimeArtifactDelete)
	api.GET("/runtime-builder/capabilities", getCenterRuntimeBuilderCapabilities)
	api.GET("/devices/:device_id/runtime-builds", getCenterDeviceRuntimeBuilds)
	api.POST("/devices/:device_id/runtime-builds", postCenterDeviceRuntimeBuild)
	api.GET("/runtime-builds/:job_id", getCenterRuntimeBuildJob)
	api.GET("/devices/enrollments", getCenterDeviceEnrollments)
	api.POST("/devices/enrollments/:enrollment_id/approve", postCenterDeviceEnrollmentApprove)
	api.POST("/devices/enrollments/:enrollment_id/reject", postCenterDeviceEnrollmentReject)
	api.GET("/enrollment-tokens", getCenterEnrollmentTokens)
	api.POST("/enrollment-tokens", postCenterEnrollmentToken)
	api.POST("/enrollment-tokens/:token_id/revoke", postCenterEnrollmentTokenRevoke)
}

func postDeviceEnrollment(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxEnrollmentBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req EnrollmentRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment payload"})
		return
	}
	verified, err := VerifyEnrollmentRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}

	record, err := CreatePendingEnrollment(c.Request.Context(), enrollmentInsert{
		DeviceID:                   verified.DeviceID,
		KeyID:                      verified.KeyID,
		PublicKeyPEM:               verified.PublicKeyPEM,
		PublicKeyFingerprintSHA256: verified.PublicKeyFingerprintSHA256,
		LicenseKeyHash:             enrollmentLicenseKeyHash(c.Request),
		NonceHash:                  verified.NonceHash,
		BodyHash:                   verified.BodyHash,
		SignatureB64:               verified.SignatureB64,
		RemoteAddr:                 requestRemoteAddr(c.Request),
		UserAgent:                  c.Request.UserAgent(),
		RequestedAt:                time.Now().UTC(),
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrEnrollmentTokenRequired):
			c.JSON(http.StatusUnauthorized, gin.H{"error": "enrollment token required"})
			return
		case errors.Is(err, ErrEnrollmentTokenInvalid):
			c.JSON(http.StatusForbidden, gin.H{"error": "invalid enrollment token"})
			return
		case errors.Is(err, ErrEnrollmentReplay):
			c.JSON(http.StatusConflict, gin.H{"error": "enrollment replay rejected"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store enrollment"})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"status":        record.Status,
		"enrollment_id": record.EnrollmentID,
		"device_id":     record.DeviceID,
		"key_id":        record.KeyID,
	})
}

func postDeviceStatus(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxDeviceStatusBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req DeviceStatusRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device status payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device status payload"})
		return
	}
	normalizedReq, _, err := normalizeDeviceStatusRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	verified, err := VerifyDeviceStatusRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	checkedAt := time.Now().UTC().Unix()
	runtimeAssignments := []RuntimeDeviceAssignment{}
	var proxyRuleAssignment *ProxyRuleDeviceAssignment
	var wafRuleAssignment *WAFRuleDeviceAssignment
	var appDeployAssignment *AppDeployDeviceAssignment
	ruleArtifactUploadRequired := false
	configSnapshotUploadRequired := false
	var remoteSSHSession *RemoteSSHDeviceSession
	fpTuner := gin.H{}
	// A revoked or archived device still learns its state from the response, but
	// it no longer updates anything that Center stores about it.
	if record.FromApprovedDevice && record.Status == DeviceStatusApproved {
		if err := TouchApprovedDeviceHeartbeat(c.Request.Context(), verified.DeviceID, checkedAt, DeviceRuntimeInventory{
			RuntimeRole:                verified.RuntimeRole,
			BuildVersion:               verified.BuildVersion,
			GoVersion:                  verified.GoVersion,
			OS:                         verified.OS,
			Arch:                       verified.Arch,
			KernelVersion:              verified.KernelVersion,
			DistroID:                   verified.DistroID,
			DistroIDLike:               verified.DistroIDLike,
			DistroVersion:              verified.DistroVersion,
			RuntimeDeploymentSupported: verified.RuntimeDeploymentSupported,
			RuntimeInventory:           verified.RuntimeInventory,
			AppDeployCandidates:        verified.AppDeployCandidates,
			ProxyRuleApplyStatus:       verified.ProxyRuleApplyStatus,
			WAFRuleApplyStatus:         verified.WAFRuleApplyStatus,
			AppDeployApplyStatus:       verified.AppDeployApplyStatus,
		}); err != nil {
			if errors.Is(err, ErrDeviceStatusNotFound) {
				c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update device last seen"})
			return
		}
		if record.Status == DeviceStatusApproved {
			required, err := DeviceConfigSnapshotUploadRequiredForDevice(c.Request.Context(), verified.DeviceID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to inspect config snapshot storage"})
				return
			}
			configSnapshotUploadRequired = required
			assignment, err := PendingProxyRuleAssignmentForDevice(c.Request.Context(), verified.DeviceID, checkedAt)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load proxy rule assignment"})
				return
			}
			proxyRuleAssignment = assignment
		}
		if record.Status == DeviceStatusApproved {
			assignment, err := PendingWAFRuleAssignmentForDevice(c.Request.Context(), verified.DeviceID, checkedAt)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load WAF rule assignment"})
				return
			}
			wafRuleAssignment = assignment
			required, err := WAFRuleArtifactUploadRequiredForDevice(c.Request.Context(), verified.DeviceID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to inspect WAF rule artifact storage"})
				return
			}
			ruleArtifactUploadRequired = required
			// The Gateway keeps its exclusions while Center cannot read the list, and the
			// other assignments still arrive.
			if set, err := WAFExclusionSetForDevice(c.Request.Context(), verified.DeviceID); err != nil {
				log.Printf("[CENTER][WAF_EXCLUSIONS][ERROR] load the set of device %s: %v", verified.DeviceID, err)
			} else {
				fpTuner["exclusions"] = gin.H{"revision": set.Revision, "size_bytes": len(set.Raw), "count": set.Count}
			}
			if blocks, err := WAFBlocksStatusForDevice(c.Request.Context(), verified.DeviceID); err != nil {
				log.Printf("[CENTER][WAF_BLOCKS][ERROR] load the state of device %s: %v", verified.DeviceID, err)
			} else {
				fpTuner["blocks"] = blocks
			}
			if task, err := FPTunerTaskForDevice(c.Request.Context(), verified.DeviceID); err != nil {
				log.Printf("[CENTER][FP_TUNER][ERROR] load the task of device %s: %v", verified.DeviceID, err)
			} else if task != nil {
				fpTuner["task"] = task
			}
		}
		if record.Status == DeviceStatusApproved {
			session, err := PendingRemoteSSHSessionForDevice(c.Request.Context(), verified.DeviceID, checkedAt)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load remote ssh session"})
				return
			}
			remoteSSHSession = session
		}
		if record.Status == DeviceStatusApproved && centerExperimentalAppDeployDeviceAPI.Load() {
			assignment, err := PendingAppDeployAssignmentForDevice(c.Request.Context(), verified.DeviceID, checkedAt)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load app deploy assignment"})
				return
			}
			appDeployAssignment = assignment
		}
		if record.Status == DeviceStatusApproved && verified.RuntimeDeploymentSupported {
			assignments, err := PendingRuntimeAssignmentsForDevice(c.Request.Context(), verified.DeviceID, checkedAt)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load runtime assignments"})
				return
			}
			runtimeAssignments = assignments
		}
	}
	resp := gin.H{
		"status":          record.Status,
		"device_id":       verified.DeviceID,
		"key_id":          verified.KeyID,
		"product_id":      record.ProductID,
		"checked_at_unix": checkedAt,
	}
	if len(runtimeAssignments) > 0 {
		resp["runtime_assignments"] = runtimeAssignments
	}
	if proxyRuleAssignment != nil {
		resp["proxy_rule_assignment"] = proxyRuleAssignment
	}
	if wafRuleAssignment != nil {
		resp["waf_rule_assignment"] = wafRuleAssignment
	}
	if len(fpTuner) > 0 {
		resp["fp_tuner"] = fpTuner
	}
	if ruleArtifactUploadRequired {
		resp["rule_artifact_upload_required"] = true
	}
	if configSnapshotUploadRequired {
		resp["config_snapshot_upload_required"] = true
	}
	if remoteSSHSession != nil {
		resp["remote_ssh_session"] = remoteSSHSession
	}
	if appDeployAssignment != nil {
		resp["app_deploy_assignment"] = appDeployAssignment
	}
	c.JSON(http.StatusOK, resp)
}

func postDeviceConfigSnapshot(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxDeviceConfigSnapshotBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req DeviceConfigSnapshotRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid config snapshot payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid config snapshot payload"})
		return
	}
	normalizedReq, _, _, err := normalizeDeviceConfigSnapshotRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	if !deviceUploadSignerMatches(c, req.DeviceID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "device upload signer mismatch"})
		return
	}
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyDeviceConfigSnapshotRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	receivedAt := time.Now().UTC().Unix()
	snapshot, err := StoreDeviceConfigSnapshot(c.Request.Context(), DeviceConfigSnapshotInsert{
		DeviceID:       verified.DeviceID,
		Revision:       verified.ConfigRevision,
		PayloadHash:    verified.PayloadHash,
		PayloadJSON:    verified.PayloadJSON,
		ReceivedAtUnix: receivedAt,
	})
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
			return
		}
		if errors.Is(err, ErrInvalidEnrollment) {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid config snapshot payload"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store config snapshot"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status":           "stored",
		"config_revision":  snapshot.Revision,
		"received_at_unix": snapshot.CreatedAtUnix,
	})
}

func postRuleArtifactBundle(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxRuleArtifactBundleBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req RuleArtifactBundleRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid rule artifact bundle payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid rule artifact bundle payload"})
		return
	}
	normalizedReq, _, _, err := normalizeRuleArtifactBundleRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	if !deviceUploadSignerMatches(c, req.DeviceID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "device upload signer mismatch"})
		return
	}
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyRuleArtifactBundleRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	parsed, err := edgeartifactbundle.Parse(verified.BundleBytes)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if err := validateParsedRuleArtifactUpload(verified, parsed); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	receivedAt := time.Now().UTC().Unix()
	stored, err := StoreRuleArtifactBundle(c.Request.Context(), RuleArtifactBundleInsert{
		DeviceID:         verified.DeviceID,
		BundleRevision:   parsed.Revision,
		BundleHash:       parsed.BundleHash,
		CompressedSize:   parsed.CompressedSize,
		UncompressedSize: parsed.UncompressedSize,
		FileCount:        parsed.FileCount,
		Files:            parsed.Files,
		ReceivedAtUnix:   receivedAt,
	})
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
			return
		}
		if errors.Is(err, ErrInvalidEnrollment) {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid rule artifact bundle payload"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to store rule artifact bundle"})
		return
	}
	status := "stored"
	if !stored.Stored {
		status = "duplicate"
	}
	c.JSON(http.StatusOK, gin.H{
		"status":           status,
		"bundle_revision":  stored.BundleRevision,
		"bundle_hash":      stored.BundleHash,
		"file_count":       stored.FileCount,
		"received_at_unix": stored.CreatedAtUnix,
	})
}

func postRuntimeArtifactDownload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxRuntimeArtifactDownloadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req RuntimeArtifactDownloadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime artifact download payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime artifact download payload"})
		return
	}
	normalizedReq, _, err := normalizeRuntimeArtifactDownloadRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyRuntimeArtifactDownloadRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	artifact, body, err := RuntimeArtifactDownloadForDevice(
		c.Request.Context(),
		verified.DeviceID,
		verified.RuntimeFamily,
		verified.RuntimeID,
		verified.ArtifactRevision,
		verified.ArtifactHash,
	)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound), errors.Is(err, ErrRuntimeArtifactNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "runtime artifact not found"})
		case errors.Is(err, ErrRuntimeArtifactIncompatible):
			c.JSON(http.StatusForbidden, gin.H{"error": "runtime artifact is not assigned to this device"})
		case errors.Is(err, ErrRuntimeArtifactInvalid):
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "runtime artifact storage is invalid"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load runtime artifact"})
		}
		return
	}
	filename := artifact.RuntimeID + "-" + artifact.ArtifactRevision[:12] + ".tar.gz"
	c.Header("Content-Disposition", "attachment; filename=\""+filename+"\"")
	c.Header("Content-Length", strconv.FormatInt(int64(len(body)), 10))
	c.Header("X-Tukuyomi-Runtime-Family", artifact.RuntimeFamily)
	c.Header("X-Tukuyomi-Runtime-ID", artifact.RuntimeID)
	c.Header("X-Tukuyomi-Runtime-Artifact-Revision", artifact.ArtifactRevision)
	c.Header("X-Tukuyomi-Runtime-Artifact-Hash", artifact.ArtifactHash)
	c.Data(http.StatusOK, "application/gzip", body)
}

func postProxyRulesBundleDownload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxProxyRulesBundleDownloadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req ProxyRulesBundleDownloadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules bundle download payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules bundle download payload"})
		return
	}
	normalizedReq, _, err := normalizeProxyRulesBundleDownloadRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyProxyRulesBundleDownloadRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	bundle, body, err := ProxyRuleBundleDownloadForDevice(c.Request.Context(), verified.DeviceID, verified.BundleRevision, verified.PayloadHash)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound), errors.Is(err, ErrProxyRuleBundleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "proxy rules bundle not found"})
		case errors.Is(err, ErrProxyRuleInvalid):
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid proxy rules bundle"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load proxy rules bundle"})
		}
		return
	}
	c.Header("Content-Disposition", "attachment; filename=\"proxy-rules-"+bundle.BundleRevision[:12]+".json\"")
	c.Header("Content-Length", strconv.FormatInt(int64(len(body)), 10))
	c.Header("X-Tukuyomi-Proxy-Rules-Bundle-Revision", bundle.BundleRevision)
	c.Header("X-Tukuyomi-Proxy-Rules-Payload-Hash", bundle.PayloadHash)
	c.Header("X-Tukuyomi-Proxy-Rules-Payload-ETag", bundle.PayloadETag)
	c.Header("X-Tukuyomi-Proxy-Rules-Source-ETag", bundle.SourceProxyETag)
	c.Data(http.StatusOK, "application/json", body)
}

// verifyWAFRuleDownload answers a request that does not come from an approved device, or
// that was accepted before, and reports whether the handler may go on.
func verifyWAFRuleDownload(c *gin.Context, req WAFRuleArtifactDownloadRequest) (verifiedWAFRuleArtifactDownloadRequest, bool) {
	normalizedReq, _, err := normalizeWAFRuleArtifactDownloadRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return verifiedWAFRuleArtifactDownloadRequest{}, false
	}
	req = normalizedReq
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return verifiedWAFRuleArtifactDownloadRequest{}, false
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return verifiedWAFRuleArtifactDownloadRequest{}, false
	}
	verified, err := VerifyWAFRuleArtifactDownloadRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return verifiedWAFRuleArtifactDownloadRequest{}, false
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return verifiedWAFRuleArtifactDownloadRequest{}, false
	}
	return verified, true
}

func postWAFRuleArtifactDownload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxWAFRuleArtifactDownloadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req WAFRuleArtifactDownloadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule artifact download payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule artifact download payload"})
		return
	}
	verified, ok := verifyWAFRuleDownload(c, req)
	if !ok {
		return
	}
	bundle, body, err := WAFRuleArtifactDownloadForDevice(c.Request.Context(), verified.DeviceID, verified.BundleRevision)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound), errors.Is(err, ErrWAFRuleBundleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "WAF rule artifact not found"})
		case errors.Is(err, ErrWAFRuleInvalid):
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid WAF rule artifact"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load WAF rule artifact"})
		}
		return
	}
	filename := "waf-rules-" + bundle.BundleRevision[:12] + ".tar.gz"
	c.Header("Content-Disposition", "attachment; filename=\""+filename+"\"")
	c.Header("Content-Length", strconv.FormatInt(int64(len(body)), 10))
	c.Header("X-Tukuyomi-WAF-Rule-Bundle-Revision", bundle.BundleRevision)
	c.Data(http.StatusOK, "application/gzip", body)
}

func postAppDeployPackageDownload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxAppDeployPackageDownloadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req AppDeployPackageDownloadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy package download payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy package download payload"})
		return
	}
	normalizedReq, _, err := normalizeAppDeployPackageDownloadRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyAppDeployPackageDownloadRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	pkg, body, err := AppDeployPackageDownloadForDevice(
		c.Request.Context(),
		verified.DeviceID,
		verified.AppID,
		verified.PackageRevision,
		verified.PackageHash,
	)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	filename := safeAppDeployPackageFilename(pkg.AppID, pkg.PackageRevision)
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Header("Content-Length", strconv.FormatInt(int64(len(body)), 10))
	c.Header("X-Tukuyomi-App-Deploy-App-ID", pkg.AppID)
	c.Header("X-Tukuyomi-App-Deploy-Package-Revision", pkg.PackageRevision)
	c.Header("X-Tukuyomi-App-Deploy-Package-Hash", pkg.PackageHash)
	c.Data(http.StatusOK, "application/zip", body)
}

func postAppDeployBaselineUpload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxAppDeployBaselineUploadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req AppDeployBaselineUploadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy baseline upload payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy baseline upload payload"})
		return
	}
	normalizedReq, _, err := normalizeAppDeployBaselineUploadRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	if !deviceUploadSignerMatches(c, req.DeviceID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "device upload signer mismatch"})
		return
	}
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyAppDeployBaselineUploadRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	var request AppDeployRequestRecord
	if err := withCenterDB(c.Request.Context(), func(db *sql.DB, driver string) error {
		rec, found, err := loadAppDeployRequestForAppTx(c.Request.Context(), db, driver, verified.DeviceID, verified.AppID)
		if err != nil {
			return err
		}
		if !found || rec.Operation != AppDeployOperationAdopt || rec.ProfileRevision != verified.ProfileRevision {
			return ErrAppDeployNotFound
		}
		if mustMarshalAppDeployRoots(rec.Roots) != mustMarshalAppDeployRoots(verified.Roots) {
			return ErrAppDeployInvalid
		}
		request = rec
		return nil
	}); err != nil {
		respondAppDeployError(c, err)
		return
	}
	pkg, created, err := StoreAppDeployPackage(c.Request.Context(), AppDeployPackageImport{
		DeviceID:        verified.DeviceID,
		AppID:           verified.AppID,
		RuntimeFamily:   verified.RuntimeFamily,
		RuntimeID:       verified.RuntimeID,
		Roots:           request.Roots,
		Label:           "Gateway baseline",
		Note:            "Adopted from Gateway current Runtime App source.",
		SourceType:      AppDeploySourceGatewayBaseline,
		Archive:         verified.Package,
		UploadedBy:      "gateway:" + verified.DeviceID,
		UploadedAtUnix:  time.Now().UTC().Unix(),
		UpsertProfile:   true,
		ProfileRevision: request.ProfileRevision,
	})
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"package": pkg, "created": created})
}

func postDaemonLogArchiveUpload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxDaemonLogArchiveUploadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req DaemonLogArchiveUploadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid daemon log archive upload payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid daemon log archive upload payload"})
		return
	}
	normalizedReq, _, err := normalizeDaemonLogArchiveUploadRequest(req, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	req = normalizedReq
	if !deviceUploadSignerMatches(c, req.DeviceID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "device upload signer mismatch"})
		return
	}
	record, err := LookupDeviceStatus(c.Request.Context(), req.DeviceID, req.KeyID, req.PublicKeyFingerprintSHA256)
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device status not found"})
		case errors.Is(err, ErrDeviceStatusKeyMismatch):
			c.JSON(http.StatusForbidden, gin.H{"error": "device key mismatch"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load device status"})
		}
		return
	}
	if !record.FromApprovedDevice || record.Status != DeviceStatusApproved {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	verified, err := VerifyDaemonLogArchiveUploadRequest(req, record.PublicKeyPEM, time.Now().UTC())
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if !acceptDeviceRequest(c, deviceSignature{Scope: deviceSignatureScopeBody, DeviceID: req.DeviceID, KeyID: req.KeyID, Nonce: req.Nonce, Timestamp: req.Timestamp}) {
		return
	}
	archive, created, err := StoreDaemonLogArchive(c.Request.Context(), DaemonLogArchiveImport{
		DeviceID:         verified.DeviceID,
		AppID:            verified.AppID,
		ProcessID:        verified.ProcessID,
		LogFile:          verified.LogFile,
		ArchiveName:      verified.ArchiveName,
		ArchiveHash:      verified.ArchiveHash,
		CompressedSize:   verified.CompressedSize,
		UncompressedSize: verified.UncompressedSize,
		RotatedAtUnix:    verified.RotatedAtUnix,
		Archive:          verified.Archive,
	})
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"archive": archive, "created": created})
}

func getCenterDevices(c *gin.Context) {
	devices, err := ListDevices(c.Request.Context(), parseBoolQuery(c.Query("include_archived")))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list devices"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"devices": devices})
}

func postCenterDeviceRevoke(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	record, err := RevokeDeviceApproval(c.Request.Context(), deviceID, centerAdminActor(c))
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke device approval"})
		return
	}
	if err := terminateRemoteSSHSessionsOfUnapprovedDevices(c.Request.Context()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "device approval was revoked, but its remote ssh sessions could not be terminated; revoke it again"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"device": record})
}

func getCenterDeviceConfigSnapshot(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	snapshot, err := LoadLatestDeviceConfigSnapshot(c.Request.Context(), deviceID)
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "config snapshot not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load config snapshot"})
		return
	}
	name := safeConfigSnapshotFilename(snapshot.DeviceID, snapshot.Revision)
	c.Header("Content-Disposition", `attachment; filename="`+name+`"`)
	c.Data(http.StatusOK, "application/json; charset=utf-8", snapshot.PayloadJSON)
}

func getCenterDeviceConfigSnapshots(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	limit := parseBoundedInt(c.Query("limit"), 6, 1, 6)
	offset := parseBoundedInt(c.Query("offset"), 0, 0, 1000000)
	result, err := ListDeviceConfigSnapshots(c.Request.Context(), deviceID, limit, offset)
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list config snapshots"})
		return
	}
	c.JSON(http.StatusOK, result)
}

func getCenterDeviceConfigSnapshotRevision(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	snapshot, err := LoadDeviceConfigSnapshot(c.Request.Context(), deviceID, revision)
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "config snapshot not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load config snapshot"})
		return
	}
	if parseBoolQuery(c.Query("download")) {
		name := safeConfigSnapshotFilename(snapshot.DeviceID, snapshot.Revision)
		c.Header("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", snapshot.PayloadJSON)
}

func postCenterDeviceArchive(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	record, err := ArchiveDeviceApproval(c.Request.Context(), deviceID, centerAdminActor(c))
	if err != nil {
		switch {
		case errors.Is(err, ErrDeviceStatusNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		case errors.Is(err, ErrDeviceArchiveInvalid):
			c.JSON(http.StatusConflict, gin.H{"error": "device must be revoked before archive"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to archive device"})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"device": record})
}

func getCenterDeviceRuntimeDeployment(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	view, err := RuntimeDeploymentForDevice(c.Request.Context(), deviceID)
	if err != nil {
		if errors.Is(err, ErrDeviceStatusNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load runtime deployment"})
		return
	}
	c.JSON(http.StatusOK, view)
}

func getCenterDeviceProxyRules(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	view, err := ProxyRulesDeploymentForDevice(c.Request.Context(), deviceID)
	if err != nil {
		respondProxyRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func postCenterDeviceProxyRulesValidate(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxProxyRulePayloadBytes+8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req proxyRuleValidateRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules payload"})
		return
	}
	_ = deviceID
	raw, etag, proxy, err := handler.NormalizeProxyRulesRawStandalone(req.Raw)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "messages": []string{err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":       true,
		"messages": []string{},
		"raw":      raw,
		"etag":     etag,
		"proxy":    proxy,
	})
}

func postCenterDeviceProxyRuleBundle(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxProxyRulePayloadBytes+16*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req proxyRuleBundleBuildRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules bundle payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules bundle payload"})
		return
	}
	bundle, err := BuildProxyRuleBundleForDevice(c.Request.Context(), ProxyRuleBundleBuild{
		DeviceID:             deviceID,
		Raw:                  req.Raw,
		SourceConfigRevision: req.SourceConfigRevision,
		SourceProxyETag:      req.SourceProxyETag,
		CreatedBy:            centerAdminActor(c),
	})
	if err != nil {
		respondProxyRuleError(c, err)
		return
	}
	resp := gin.H{"bundle": bundle}
	if req.Assign {
		assignment, err := AssignProxyRuleBundleToDevice(c.Request.Context(), ProxyRuleAssignmentUpdate{
			DeviceID:       deviceID,
			BundleRevision: bundle.BundleRevision,
			Reason:         req.Reason,
			AssignedBy:     centerAdminActor(c),
		})
		if err != nil {
			respondProxyRuleError(c, err)
			return
		}
		resp["assignment"] = assignment
	}
	c.JSON(http.StatusCreated, resp)
}

func getCenterDeviceProxyRuleBundle(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	bundle, err := LoadProxyRuleBundleForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondProxyRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"bundle": bundle,
		"raw":    string(bundle.PayloadJSON),
	})
}

func postCenterDeviceProxyRuleAssignment(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req proxyRuleAssignmentRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rule assignment payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rule assignment payload"})
		return
	}
	assignment, err := AssignProxyRuleBundleToDevice(c.Request.Context(), ProxyRuleAssignmentUpdate{
		DeviceID:       deviceID,
		BundleRevision: req.BundleRevision,
		Reason:         req.Reason,
		AssignedBy:     centerAdminActor(c),
	})
	if err != nil {
		respondProxyRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assignment": assignment})
}

func postCenterDeviceProxyRuleAssignmentClear(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	cleared, err := ClearProxyRuleAssignment(c.Request.Context(), deviceID)
	if err != nil {
		respondProxyRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cleared": cleared})
}

func getCenterDeviceWAFRules(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	view, err := WAFRulesDeploymentForDevice(c.Request.Context(), deviceID)
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func getCenterDeviceWAFRuleBundle(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	bundle, err := LoadWAFRuleBundleForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, bundle)
}

func getCenterDeviceWAFRuleBundleDownload(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	bundle, body, err := DownloadWAFRuleBundleForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	filename := safeWAFRuleBundleFilename(deviceID, bundle.BundleRevision)
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Header("X-Tukuyomi-WAF-Rule-Bundle-Revision", bundle.BundleRevision)
	c.Header("X-Tukuyomi-WAF-Rule-Bundle-Hash", bundle.BundleHash)
	c.Data(http.StatusOK, "application/zip", body)
}

func postCenterDeviceWAFRuleBundleImport(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxRuleArtifactBundleBodyBytes)
	if err := c.Request.ParseMultipartForm(MaxRuleArtifactBundleBodyBytes); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule bundle upload"})
		return
	}
	file, _, err := c.Request.FormFile("bundle")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bundle file is required"})
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, MaxRuleArtifactBundleBodyBytes+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read WAF rule bundle upload"})
		return
	}
	if len(raw) == 0 || len(raw) > MaxRuleArtifactBundleBodyBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule bundle upload size"})
		return
	}
	assign := parseBoolQuery(c.PostForm("assign"))
	reason := strings.TrimSpace(c.PostForm("reason"))
	if reason == "" {
		reason = "center WAF rule bundle upload"
	}
	result, err := ImportWAFRuleBundleForDevice(c.Request.Context(), WAFRuleBundleImport{
		DeviceID: deviceID,
		Archive:  raw,
		Assign:   assign,
		Reason:   reason,
		Actor:    centerAdminActor(c),
	})
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func getCenterDeviceWAFRuleBundleFile(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	assetPath := strings.TrimSpace(c.Query("path"))
	if assetPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path is required"})
		return
	}
	file, err := LoadWAFRuleBundleFileForDevice(c.Request.Context(), deviceID, revision, assetPath)
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"file": file,
		"raw":  string(file.Body),
	})
}

func postCenterDeviceWAFRuleAssignment(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req wafRuleAssignmentRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule assignment payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule assignment payload"})
		return
	}
	assignment, err := AssignWAFRuleBundleToDevice(c.Request.Context(), WAFRuleAssignmentUpdate{
		DeviceID:       deviceID,
		BundleRevision: req.BundleRevision,
		Reason:         req.Reason,
		AssignedBy:     centerAdminActor(c),
	})
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assignment": assignment})
}

func postCenterDeviceWAFRuleAssignmentClear(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	cleared, err := ClearWAFRuleAssignment(c.Request.Context(), deviceID)
	if err != nil {
		respondWAFRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cleared": cleared})
}

func getCenterDeviceAppDeployments(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	view, err := AppDeploymentsForDevice(c.Request.Context(), deviceID)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func getCenterDeviceAppDeployPackage(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	detail, err := LoadAppDeployPackageForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, detail)
}

func getCenterDeviceAppDeployPackageDiff(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	diff, err := DiffAppDeployPackagesForDevice(c.Request.Context(), deviceID, c.Query("base_revision"), revision)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"diff": diff})
}

func getCenterDeviceAppDeployPackageDownload(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	pkg, body, err := DownloadAppDeployPackageForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+safeAppDeployPackageFilename(pkg.AppID, pkg.PackageRevision)+`"`)
	c.Header("X-Tukuyomi-App-Deploy-App-ID", pkg.AppID)
	c.Header("X-Tukuyomi-App-Deploy-Package-Revision", pkg.PackageRevision)
	c.Header("X-Tukuyomi-App-Deploy-Package-Hash", pkg.PackageHash)
	c.Data(http.StatusOK, "application/zip", body)
}

func getCenterDeviceAppDeployPackageFile(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	assetPath := strings.TrimSpace(c.Query("path"))
	if assetPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path is required"})
		return
	}
	file, err := LoadAppDeployPackageFileForDevice(c.Request.Context(), deviceID, revision, assetPath)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"file": file.File,
		"raw":  file.Raw,
	})
}

func getCenterDeviceDaemonLogArchiveDownload(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	archive, body, err := DownloadDaemonLogArchiveForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+safeDaemonLogArchiveFilename(archive)+`"`)
	c.Header("X-Tukuyomi-Daemon-Log-Archive-Revision", archive.ArchiveRevision)
	c.Header("X-Tukuyomi-Daemon-Log-Archive-Hash", archive.ArchiveHash)
	c.Data(http.StatusOK, "application/gzip", body)
}

func postCenterDeviceDaemonLogArchiveDelete(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	revision, ok := parseConfigRevisionParam(c)
	if !ok {
		return
	}
	deleted, err := DeleteDaemonLogArchiveForDevice(c.Request.Context(), deviceID, revision)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": deleted})
}

func postCenterDeviceAppDeployPackageImport(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, appdeploybundle.MaxCompressedBytes+64*1024)
	if err := c.Request.ParseMultipartForm(appdeploybundle.MaxCompressedBytes + 64*1024); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy package upload"})
		return
	}
	file, _, err := c.Request.FormFile("package")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "package file is required"})
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, appdeploybundle.MaxCompressedBytes+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read app deploy package upload"})
		return
	}
	if len(raw) == 0 || len(raw) > appdeploybundle.MaxCompressedBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy package upload size"})
		return
	}
	now := time.Now().UTC().Unix()
	roots, err := parseAppDeployRootsJSON(c.PostForm("roots_json"))
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	pkg, created, err := StoreAppDeployPackage(c.Request.Context(), AppDeployPackageImport{
		DeviceID:       deviceID,
		AppID:          c.PostForm("app_id"),
		RuntimeFamily:  c.PostForm("runtime_family"),
		RuntimeID:      c.PostForm("runtime_id"),
		Roots:          roots,
		Label:          c.PostForm("label"),
		Note:           c.PostForm("note"),
		Archive:        raw,
		UploadedBy:     centerAdminActor(c),
		UploadedAtUnix: now,
		UpsertProfile:  true,
	})
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	resp := gin.H{"package": pkg, "created": created}
	if parseBoolQuery(c.PostForm("assign")) {
		reason := strings.TrimSpace(c.PostForm("reason"))
		if reason == "" {
			reason = "center app package upload and deploy"
		}
		req, err := CreateAppDeployRequest(c.Request.Context(), AppDeployRequestUpdate{
			DeviceID:            deviceID,
			AppID:               pkg.AppID,
			Operation:           AppDeployOperationDeploy,
			PackageRevision:     pkg.PackageRevision,
			BasePackageRevision: c.PostForm("base_package_revision"),
			RestartBehavior:     c.PostForm("restart_behavior"),
			ScriptTimeoutSec:    parseFormInt64(c.PostForm("script_timeout_sec"), 60),
			PreSwitchScript:     c.PostForm("pre_switch_script"),
			PostSwitchScript:    c.PostForm("post_switch_script"),
			Reason:              reason,
			RequestedBy:         centerAdminActor(c),
			RequestedAtUnix:     now,
		})
		if err != nil {
			respondAppDeployError(c, err)
			return
		}
		resp["request"] = req
	}
	c.JSON(http.StatusCreated, resp)
}

func postCenterDeviceAppDeployRequest(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, appdeploybundle.MaxScriptBytes*2+16*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req appDeployRequestCreateRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy request payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy request payload"})
		return
	}
	record, err := CreateAppDeployRequest(c.Request.Context(), AppDeployRequestUpdate{
		DeviceID:            deviceID,
		AppID:               req.AppID,
		Operation:           req.Operation,
		PackageRevision:     req.PackageRevision,
		BasePackageRevision: req.BasePackageRevision,
		RuntimeFamily:       req.RuntimeFamily,
		RuntimeID:           req.RuntimeID,
		Roots:               req.Roots,
		RestartBehavior:     req.RestartBehavior,
		ScriptTimeoutSec:    req.ScriptTimeoutSec,
		PreSwitchScript:     req.PreSwitchScript,
		PostSwitchScript:    req.PostSwitchScript,
		Reason:              req.Reason,
		RequestedBy:         centerAdminActor(c),
		RequestedAtUnix:     time.Now().UTC().Unix(),
	})
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"request": record})
}

func postCenterDeviceAppDeployRequestClear(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req appDeployRequestClearRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy request payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy request payload"})
		return
	}
	cleared, err := ClearAppDeployRequest(c.Request.Context(), deviceID, req.AppID)
	if err != nil {
		respondAppDeployError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cleared": cleared})
}

func postCenterDeviceRuntimeAssignment(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req runtimeAssignmentRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
		return
	}
	record, err := AssignRuntimeArtifactToDevice(c.Request.Context(), RuntimeAssignmentUpdate{
		DeviceID:         deviceID,
		RuntimeFamily:    req.RuntimeFamily,
		RuntimeID:        req.RuntimeID,
		ArtifactRevision: req.ArtifactRevision,
		Reason:           req.Reason,
		AssignedBy:       centerAdminActor(c),
	})
	if err != nil {
		respondRuntimeAssignmentError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assignment": record})
}

func postCenterDeviceRuntimeAssignmentClear(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req runtimeAssignmentClearRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
		return
	}
	cleared, err := ClearRuntimeAssignment(c.Request.Context(), deviceID, req.RuntimeFamily, req.RuntimeID)
	if err != nil {
		respondRuntimeAssignmentError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cleared": cleared})
}

func postCenterDeviceRuntimeAssignmentRemoval(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req runtimeAssignmentRemovalRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
		return
	}
	record, err := RequestRuntimeRemovalForDevice(c.Request.Context(), RuntimeAssignmentUpdate{
		DeviceID:      deviceID,
		RuntimeFamily: req.RuntimeFamily,
		RuntimeID:     req.RuntimeID,
		Reason:        req.Reason,
		AssignedBy:    centerAdminActor(c),
	})
	if err != nil {
		respondRuntimeAssignmentError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assignment": record})
}

func postCenterRuntimeArtifactImport(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxRuntimeArtifactImportBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req runtimeArtifactImportRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime artifact import payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime artifact import payload"})
		return
	}
	compressed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ArtifactB64))
	if err != nil || len(compressed) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime artifact import payload"})
		return
	}
	record, err := StoreRuntimeArtifactBundle(c.Request.Context(), compressed, centerAdminActor(c))
	if err != nil {
		if errors.Is(err, ErrRuntimeArtifactInvalid) {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to import runtime artifact"})
		return
	}
	status := "stored"
	code := http.StatusCreated
	if !record.Stored {
		status = "duplicate"
		code = http.StatusOK
	}
	c.JSON(code, gin.H{
		"status":   status,
		"artifact": record,
	})
}

func getCenterRuntimeBuilderCapabilities(c *gin.Context) {
	c.JSON(http.StatusOK, RuntimeBuilderCapabilityStatus(c.Request.Context()))
}

func getCenterDeviceRuntimeBuilds(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	limit := parseBoundedInt(c.Query("limit"), 20, 1, 100)
	jobs, err := RuntimeBuildJobsForDevice(deviceID, limit)
	if err != nil {
		respondRuntimeBuildError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"jobs": jobs})
}

func postCenterDeviceRuntimeBuild(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req runtimeBuildStartRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime build payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime build payload"})
		return
	}
	job, err := StartRuntimeBuild(c.Request.Context(), RuntimeBuildStart{
		DeviceID:      deviceID,
		RuntimeFamily: req.RuntimeFamily,
		RuntimeID:     req.RuntimeID,
		Assign:        req.Assign,
		Reason:        req.Reason,
		Actor:         centerAdminActor(c),
	})
	if err != nil {
		respondRuntimeBuildError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func getCenterRuntimeBuildJob(c *gin.Context) {
	jobID := strings.TrimSpace(c.Param("job_id"))
	if len(jobID) < 5 || len(jobID) > 64 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job_id"})
		return
	}
	job, found := RuntimeBuildJobStatus(jobID)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "runtime build job not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"job": job})
}

func getCenterDeviceRemoteSSH(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	limit := parseBoundedInt(c.Query("limit"), 20, 1, 100)
	view, err := RemoteSSHViewForDevice(c.Request.Context(), deviceID, limit)
	if err != nil {
		respondRemoteSSHError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func putCenterDeviceRemoteSSHPolicy(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req remoteSSHPolicyUpdateRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh policy payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh policy payload"})
		return
	}
	if strings.TrimSpace(req.AllowedRunAsUser) != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "allowed_run_as_user is not supported; the shell runs as remote_ssh.gateway.embedded_server.run_as_user of the Gateway"})
		return
	}
	requireReason := true
	if req.RequireReason != nil {
		requireReason = *req.RequireReason
	}
	principal := centerAdminPrincipal(c)
	policy, err := UpsertRemoteSSHPolicy(c.Request.Context(), RemoteSSHPolicyUpdate{
		DeviceID:          deviceID,
		Enabled:           req.Enabled,
		MaxTTLSec:         req.MaxTTLSec,
		RequireReason:     requireReason,
		UpdatedByUserID:   principal.UserID,
		UpdatedByUsername: centerAdminActor(c),
		UpdatedAtUnix:     time.Now().UTC().Unix(),
	})
	if err != nil {
		respondRemoteSSHError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func postCenterDeviceRemoteSSHSession(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 12*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req remoteSSHSessionCreateRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh session payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh session payload"})
		return
	}
	principal := centerAdminPrincipal(c)
	session, err := CreateRemoteSSHSession(c.Request.Context(), RemoteSSHSessionCreate{
		DeviceID:          deviceID,
		Reason:            req.Reason,
		OperatorMode:      RemoteSSHOperatorModeCLI,
		OperatorPublicKey: req.OperatorPublicKey,
		TTLSec:            req.TTLSec,
		RequestedByUserID: principal.UserID,
		RequestedBy:       centerAdminActor(c),
		OperatorIP:        requestRemoteAddr(c.Request),
		OperatorUserAgent: c.Request.UserAgent(),
		CreatedAtUnix:     time.Now().UTC().Unix(),
	})
	if err != nil {
		respondRemoteSSHError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"session": session})
}

func getCenterRemoteSSHSigningKey(c *gin.Context) {
	publicKey, err := RemoteSSHCenterSigningPublicKey(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load remote ssh signing key"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"public_key": publicKey,
		"algorithm":  "ed25519",
	})
}

func postCenterRemoteSSHSigningKeyRotate(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req remoteSSHSigningKeyRotateRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh signing key rotate payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh signing key rotate payload"})
		return
	}
	if !req.Confirm {
		c.JSON(http.StatusPreconditionRequired, gin.H{"error": "confirm is required"})
		return
	}
	publicKey, err := RotateRemoteSSHCenterSigningKey(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to rotate remote ssh signing key"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"public_key": publicKey,
		"algorithm":  "ed25519",
	})
}

func getPublicRemoteSSHSigningKey(c *gin.Context) {
	if !config.CurrentCenterSessionSettings().RemoteSSHCenterEnabled {
		c.JSON(http.StatusConflict, gin.H{"error": "remote ssh is disabled"})
		return
	}
	publicKey, err := RemoteSSHCenterSigningPublicKey(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load remote ssh signing key"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"public_key": publicKey,
		"algorithm":  "ed25519",
	})
}

func respondRuntimeAssignmentError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrRuntimeArtifactNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "runtime artifact not found"})
	case errors.Is(err, ErrRuntimeArtifactInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime assignment payload"})
	case errors.Is(err, ErrRuntimeAssignmentDispatched):
		c.JSON(http.StatusConflict, gin.H{"error": "runtime assignment has already been dispatched"})
	case errors.Is(err, ErrRuntimeArtifactIncompatible):
		c.JSON(http.StatusConflict, gin.H{"error": "runtime artifact is incompatible with device"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update runtime assignment"})
	}
}

func respondProxyRuleError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrProxyRuleBundleNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "proxy rules bundle not found"})
	case errors.Is(err, ErrProxyRuleAssignmentDispatched):
		c.JSON(http.StatusConflict, gin.H{"error": "proxy rules assignment has already been dispatched"})
	case errors.Is(err, handler.ErrProxyRulesRedacted):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ErrProxyRuleInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy rules payload"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update proxy rules"})
	}
}

func respondWAFRuleError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrWAFRuleBundleNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "WAF rule bundle not found"})
	case errors.Is(err, ErrWAFRuleAssignmentDispatched):
		c.JSON(http.StatusConflict, gin.H{"error": "WAF rule assignment has already been dispatched"})
	case errors.Is(err, ErrWAFRuleInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule payload"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update WAF rules"})
	}
}

func respondRemoteSSHError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrRemoteSSHDisabled):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "remote ssh is disabled"})
	case errors.Is(err, ErrRemoteSSHPolicyDisabled):
		c.JSON(http.StatusForbidden, gin.H{"error": "remote ssh policy is disabled for this device"})
	case errors.Is(err, ErrRemoteSSHSessionLimit):
		c.JSON(http.StatusConflict, gin.H{"error": "remote ssh session limit exceeded"})
	case errors.Is(err, ErrRemoteSSHInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote ssh payload"})
	case errors.Is(err, ErrRemoteSSHSessionNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "remote ssh session not found"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update remote ssh"})
	}
}

func respondRuntimeBuildError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrRuntimeBuildInProgress):
		c.JSON(http.StatusConflict, gin.H{"error": "runtime build is already running"})
	case errors.Is(err, ErrRuntimeBuilderUnavailable):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, ErrRuntimeArtifactInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid runtime build payload"})
	case errors.Is(err, ErrRuntimeArtifactIncompatible):
		c.JSON(http.StatusConflict, gin.H{"error": "runtime build is incompatible with this device"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start runtime build"})
	}
}

func respondAppDeployError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrAppDeployNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "app deploy package not found"})
	case errors.Is(err, ErrAppDeployIncompatible):
		c.JSON(http.StatusConflict, gin.H{"error": "app deploy request is incompatible with this device"})
	case errors.Is(err, ErrAppDeployInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid app deploy payload"})
	default:
		log.Printf("[CENTER][APP_DEPLOY][ERROR] %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update app deployments"})
	}
}

func getCenterDeviceEnrollments(c *gin.Context) {
	limit := parseBoundedInt(c.Query("limit"), 100, 1, 500)
	status := strings.ToLower(strings.TrimSpace(c.Query("status")))
	if status == "" {
		status = EnrollmentStatusPending
	}
	enrollments, err := ListEnrollments(c.Request.Context(), status, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list enrollments"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"enrollments": enrollments})
}

func getCenterEnrollmentTokens(c *gin.Context) {
	limit := parseBoundedInt(c.Query("limit"), 100, 1, 500)
	tokens, err := ListEnrollmentTokens(c.Request.Context(), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list enrollment tokens"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"tokens": tokens})
}

func postCenterEnrollmentToken(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req enrollmentTokenCreateRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment token payload"})
		return
	}
	record, token, err := CreateEnrollmentToken(c.Request.Context(), EnrollmentTokenCreate{
		Label:         req.Label,
		MaxUses:       req.MaxUses,
		ExpiresAtUnix: req.ExpiresAtUnix,
		CreatedBy:     centerAdminActor(c),
	})
	if err != nil {
		if errors.Is(err, ErrEnrollmentTokenRequest) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment token payload"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create enrollment token"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"token":  token,
		"record": record,
	})
}

func postCenterEnrollmentTokenRevoke(c *gin.Context) {
	id, ok := parseTokenIDParam(c)
	if !ok {
		return
	}
	record, err := RevokeEnrollmentToken(c.Request.Context(), id, centerAdminActor(c))
	if err != nil {
		if errors.Is(err, ErrEnrollmentTokenNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "enrollment token not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke enrollment token"})
		return
	}
	if err := terminateRemoteSSHSessionsOfUnapprovedDevices(c.Request.Context()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "enrollment token was revoked, but remote ssh sessions of its devices could not be terminated; revoke it again"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"token": record})
}

func postCenterDeviceEnrollmentApprove(c *gin.Context) {
	id, ok := parseEnrollmentIDParam(c)
	if !ok {
		return
	}
	record, err := ApproveEnrollment(c.Request.Context(), id, centerAdminActor(c))
	respondEnrollmentDecision(c, record, err)
}

func postCenterDeviceEnrollmentReject(c *gin.Context) {
	id, ok := parseEnrollmentIDParam(c)
	if !ok {
		return
	}
	var req enrollmentDecisionRequest
	if c.Request.Body != nil {
		_ = c.ShouldBindJSON(&req)
	}
	record, err := RejectEnrollment(c.Request.Context(), id, centerAdminActor(c), req.Reason)
	respondEnrollmentDecision(c, record, err)
}

func respondEnrollmentDecision(c *gin.Context, record EnrollmentRecord, err error) {
	if err == nil {
		c.JSON(http.StatusOK, gin.H{"enrollment": record})
		return
	}
	switch {
	case errors.Is(err, ErrEnrollmentNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "enrollment not found"})
	case errors.Is(err, ErrDeviceIDConflict):
		c.JSON(http.StatusConflict, gin.H{"error": ErrDeviceIDConflict.Error()})
	case errors.Is(err, ErrEnrollmentAlreadyClosed):
		c.JSON(http.StatusConflict, gin.H{"error": "enrollment is already closed"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update enrollment"})
	}
}

func parseEnrollmentIDParam(c *gin.Context) (int64, bool) {
	raw := strings.TrimSpace(c.Param("enrollment_id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid enrollment_id"})
		return 0, false
	}
	return id, true
}

func parseTokenIDParam(c *gin.Context) (int64, bool) {
	raw := strings.TrimSpace(c.Param("token_id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid token_id"})
		return 0, false
	}
	return id, true
}

func parseDeviceIDParam(c *gin.Context) (string, bool) {
	deviceID := strings.TrimSpace(c.Param("device_id"))
	if !deviceIDPattern.MatchString(deviceID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid device_id"})
		return "", false
	}
	return deviceID, true
}

func parseConfigRevisionParam(c *gin.Context) (string, bool) {
	revision := strings.ToLower(strings.TrimSpace(c.Param("revision")))
	if !hex64Pattern.MatchString(revision) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid revision"})
		return "", false
	}
	return revision, true
}

func safeConfigSnapshotFilename(deviceID string, revision string) string {
	return safeDeviceFilenamePrefix(deviceID) + "-config-" + safeRevisionFilenamePart(revision, "snapshot") + ".json"
}

func safeWAFRuleBundleFilename(deviceID string, revision string) string {
	return safeDeviceFilenamePrefix(deviceID) + "-waf-rules-" + safeRevisionFilenamePart(revision, "bundle") + ".zip"
}

func safeAppDeployPackageFilename(appID string, revision string) string {
	return safeDeviceFilenamePrefix(appID) + "-app-deploy-" + safeRevisionFilenamePart(revision, "package") + ".zip"
}

func safeDaemonLogArchiveFilename(archive DaemonLogArchiveRecord) string {
	return safeDeviceFilenamePrefix(archive.AppID) + "-daemon-log-" + safeRevisionFilenamePart(archive.ArchiveRevision, "archive") + ".log.gz"
}

func parseAppDeployRootsJSON(raw string) ([]AppDeployRootRecord, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ErrAppDeployInvalid
	}
	var roots []AppDeployRootRecord
	if err := json.Unmarshal([]byte(raw), &roots); err != nil {
		return nil, ErrAppDeployInvalid
	}
	normalized, _, err := normalizeAppDeployRoots(roots)
	if err != nil {
		return nil, err
	}
	return normalized, nil
}

func safeDeviceFilenamePrefix(deviceID string) string {
	deviceID = strings.TrimSpace(deviceID)
	var b strings.Builder
	for _, r := range deviceID {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		b.WriteString("device")
	}
	return b.String()
}

func safeRevisionFilenamePart(revision string, fallback string) string {
	revision = strings.ToLower(strings.TrimSpace(revision))
	if len(revision) > 12 {
		revision = revision[:12]
	}
	if revision == "" {
		revision = fallback
	}
	return revision
}

func centerAdminActor(c *gin.Context) string {
	if c == nil {
		return "unknown"
	}
	if v, ok := c.Get("tukuyomi.admin_principal"); ok {
		if principal, ok := v.(adminauth.Principal); ok && strings.TrimSpace(principal.Username) != "" {
			return principal.Username
		}
	}
	if actor := strings.TrimSpace(c.GetString("tukuyomi.admin_actor")); actor != "" {
		return actor
	}
	if actor := strings.TrimSpace(c.GetString("tukuyomi.admin_auth_fallback_actor")); actor != "" {
		return actor
	}
	return "unknown"
}

func centerAdminPrincipal(c *gin.Context) adminauth.Principal {
	if c == nil {
		return adminauth.Principal{}
	}
	if v, ok := c.Get("tukuyomi.admin_principal"); ok {
		if principal, ok := v.(adminauth.Principal); ok {
			return principal
		}
	}
	return adminauth.Principal{}
}

func requestRemoteAddr(r *http.Request) string {
	if r == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func parseBoundedInt(raw string, def int, min int, max int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func parseFormInt64(raw string, def int64) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func parseBoolQuery(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
