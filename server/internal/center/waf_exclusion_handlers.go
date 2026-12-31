package center

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/wafexclusion"
)

const maxWAFExclusionRequestBytes = 256 * 1024

type wafExclusionCreateRequest struct {
	Host      string                `json:"host"`
	Scheme    string                `json:"scheme"`
	Path      string                `json:"path"`
	PathMatch string                `json:"path_match"`
	Targets   []wafexclusion.Target `json:"targets"`
	ExpiresAt *time.Time            `json:"expires_at"`
	Reason    string                `json:"reason"`
	Devices   []string              `json:"devices"`
}

type wafExclusionUpdateRequest struct {
	// ExpiresAt is absent for no change and null for no expiry.
	ExpiresAt json.RawMessage `json:"expires_at"`
	PathMatch *string         `json:"path_match"`
	Reason    *string         `json:"reason"`
	Devices   *[]string       `json:"devices"`
}

type wafExclusionRecordView struct {
	WAFExclusionRecord
	Status   string `json:"status"`
	RuleLine string `json:"rule_line"`
}

func newWAFExclusionRecordView(record WAFExclusionRecord) wafExclusionRecordView {
	status := "active"
	if record.Expired(time.Now()) {
		status = "expired"
	}
	return wafExclusionRecordView{WAFExclusionRecord: record, Status: status, RuleLine: record.RuleText()}
}

func registerCenterWAFExclusionRoutes(api *gin.RouterGroup) {
	api.GET("/waf-exclusions", getCenterWAFExclusions)
	api.POST("/waf-exclusions", postCenterWAFExclusion)
	api.PUT("/waf-exclusions/:exclusion_id", putCenterWAFExclusion)
	api.POST("/waf-exclusions/:exclusion_id/delete", postCenterWAFExclusionDelete)
	api.GET("/devices/:device_id/waf-exclusions", getCenterDeviceWAFExclusions)
}

func getCenterWAFExclusions(c *gin.Context) {
	view, err := ListWAFExclusions(c.Request.Context())
	if err != nil {
		respondWAFExclusionError(c, err)
		return
	}
	exclusions := make([]wafExclusionRecordView, 0, len(view.Exclusions))
	for _, record := range view.Exclusions {
		exclusions = append(exclusions, newWAFExclusionRecordView(record))
	}
	c.JSON(http.StatusOK, gin.H{
		"etag":           view.ETag,
		"exclusions":     exclusions,
		"max_exclusions": wafexclusion.MaxExclusions,
		"devices":        view.Devices,
	})
}

func getCenterDeviceWAFExclusions(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	exclusions, omitted, err := ReportedWAFExclusions(c.Request.Context(), deviceID)
	if err != nil {
		respondWAFExclusionError(c, err)
		return
	}
	if exclusions == nil {
		exclusions = []wafexclusion.Exclusion{}
	}
	c.JSON(http.StatusOK, gin.H{"device_id": deviceID, "exclusions": exclusions, "omitted": omitted})
}

func postCenterWAFExclusion(c *gin.Context) {
	var in wafExclusionCreateRequest
	if !decodeWAFExclusionRequest(c, &in) {
		return
	}
	exclusion := wafexclusion.Exclusion{Host: in.Host, Scheme: in.Scheme, Path: in.Path, PathMatch: in.PathMatch, Targets: in.Targets, Reason: in.Reason}
	if in.ExpiresAt != nil {
		exclusion.ExpiresAt = *in.ExpiresAt
	}
	record, etag, err := CreateWAFExclusion(c.Request.Context(), c.GetHeader("If-Match"), exclusion, in.Devices, centerAdminActor(c))
	respondWAFExclusionChange(c, record, etag, err)
}

func putCenterWAFExclusion(c *gin.Context) {
	id, ok := parseWAFExclusionID(c)
	if !ok {
		return
	}
	var in wafExclusionUpdateRequest
	if !decodeWAFExclusionRequest(c, &in) {
		return
	}
	change := WAFExclusionChange{PathMatch: in.PathMatch, Reason: in.Reason, Devices: in.Devices}
	if len(in.ExpiresAt) > 0 {
		var expiresAt *time.Time
		if err := json.Unmarshal(in.ExpiresAt, &expiresAt); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "expires_at must be a time as in RFC 3339, or null"})
			return
		}
		if expiresAt == nil {
			expiresAt = &time.Time{}
		}
		change.ExpiresAt = expiresAt
	}
	record, etag, err := UpdateWAFExclusion(c.Request.Context(), c.GetHeader("If-Match"), id, change, centerAdminActor(c))
	respondWAFExclusionChange(c, record, etag, err)
}

func postCenterWAFExclusionDelete(c *gin.Context) {
	id, ok := parseWAFExclusionID(c)
	if !ok {
		return
	}
	_, etag, err := DeleteWAFExclusion(c.Request.Context(), c.GetHeader("If-Match"), id)
	if err != nil {
		respondWAFExclusionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true, "etag": etag})
}

func parseWAFExclusionID(c *gin.Context) (int, bool) {
	id, err := strconv.Atoi(c.Param("exclusion_id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid exclusion_id"})
		return 0, false
	}
	return id, true
}

func decodeWAFExclusionRequest(c *gin.Context, out any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxWAFExclusionRequestBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF exclusion payload"})
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF exclusion payload"})
		return false
	}
	return true
}

func respondWAFExclusionChange(c *gin.Context, record WAFExclusionRecord, etag string, err error) {
	if err != nil {
		respondWAFExclusionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"exclusion": newWAFExclusionRecordView(record), "etag": etag})
}

func respondWAFExclusionError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrWAFExclusionConflict):
		body := gin.H{"error": "conflict"}
		if view, err := ListWAFExclusions(c.Request.Context()); err == nil {
			body["currentETag"] = view.ETag
		}
		c.JSON(http.StatusConflict, body)
	case errors.Is(err, ErrWAFExclusionNotFound), errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrWAFExclusionInvalid):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load or store the WAF exclusions"})
	}
}

// postWAFExclusionsDownload sends a Gateway the exclusions that it should have from
// Center. The request is that of a WAF rule artifact, with the revision of the set.
func postWAFExclusionsDownload(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxWAFRuleArtifactDownloadBodyBytes)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	var req WAFRuleArtifactDownloadRequest
	if err := decoder.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF exclusions download payload"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF exclusions download payload"})
		return
	}
	verified, ok := verifyWAFRuleDownload(c, req)
	if !ok {
		return
	}
	set, err := WAFExclusionSetForDevice(c.Request.Context(), verified.DeviceID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load the WAF exclusions"})
		return
	}
	if set.Revision != verified.BundleRevision {
		c.JSON(http.StatusConflict, gin.H{"error": ErrWAFExclusionSetChanged.Error()})
		return
	}
	c.Header("Content-Length", strconv.Itoa(len(set.Raw)))
	c.Data(http.StatusOK, "application/json", set.Raw)
}
