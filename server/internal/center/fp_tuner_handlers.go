package center

import (
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/wafexclusion"
)

type fpTunerProposeRequest struct {
	GroupID string `json:"group_id"`
}

type fpTunerApproveRequest struct {
	TaskID    string     `json:"task_id"`
	PathMatch string     `json:"path_match"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type fpTunerDismissRequest struct {
	TaskID string `json:"task_id"`
}

type fpTunerTaskView struct {
	*FPTunerTask
	// Overdue is true when the Gateway did not answer in time.
	Overdue bool `json:"overdue"`
	// Exclusion is what the rule of the proposal covers, with the narrower scope.
	Exclusion *wafexclusion.Exclusion `json:"exclusion,omitempty"`
}

func registerCenterFPTunerRoutes(api *gin.RouterGroup) {
	api.GET("/devices/:device_id/fp-tuner", getCenterDeviceFPTuner)
	api.POST("/devices/:device_id/fp-tuner/propose", postCenterDeviceFPTunerPropose)
	api.POST("/devices/:device_id/fp-tuner/approve", postCenterDeviceFPTunerApprove)
	api.POST("/devices/:device_id/fp-tuner/dismiss", postCenterDeviceFPTunerDismiss)
}

func respondFPTunerTask(c *gin.Context, status int, task *FPTunerTask) {
	if task == nil {
		c.JSON(status, gin.H{"task": nil})
		return
	}
	view := fpTunerTaskView{FPTunerTask: task, Overdue: task.Overdue(time.Now())}
	if task.Proposal != nil && task.Proposal.RuleLine != "" {
		if exclusion, err := wafexclusion.ParseRuleText(task.Proposal.RuleLine); err == nil {
			view.Exclusion = &exclusion
		}
	}
	c.JSON(status, gin.H{"task": view})
}

func getCenterDeviceFPTuner(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	task, err := LoadFPTunerTask(c.Request.Context(), deviceID)
	if err != nil {
		respondFPTunerTaskError(c, err)
		return
	}
	respondFPTunerTask(c, http.StatusOK, task)
}

func postCenterDeviceFPTunerPropose(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	var in fpTunerProposeRequest
	if !decodeWAFExclusionRequest(c, &in) {
		return
	}
	actor := centerAdminActor(c)
	task, err := StartFPTunerTask(c.Request.Context(), deviceID, in.GroupID, actor)
	if err != nil {
		respondFPTunerTaskError(c, err)
		return
	}
	log.Printf("[CENTER][FP_TUNER] propose device=%s task=%s by %s", deviceID, task.ID, actor)
	respondFPTunerTask(c, http.StatusAccepted, task)
}

func postCenterDeviceFPTunerApprove(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	var in fpTunerApproveRequest
	if !decodeWAFExclusionRequest(c, &in) {
		return
	}
	var expiresAt time.Time
	if in.ExpiresAt != nil {
		expiresAt = *in.ExpiresAt
	}
	actor := centerAdminActor(c)
	task, err := ApproveFPTunerTask(c.Request.Context(), deviceID, in.TaskID, in.PathMatch, expiresAt, actor)
	if err != nil {
		respondFPTunerTaskError(c, err)
		return
	}
	log.Printf("[CENTER][FP_TUNER] approve device=%s task=%s path_match=%s by %s", deviceID, task.ID, task.Approval.PathMatch, actor)
	respondFPTunerTask(c, http.StatusAccepted, task)
}

func postCenterDeviceFPTunerDismiss(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	var in fpTunerDismissRequest
	if !decodeWAFExclusionRequest(c, &in) {
		return
	}
	if err := DismissFPTunerTask(c.Request.Context(), deviceID, in.TaskID); err != nil {
		respondFPTunerTaskError(c, err)
		return
	}
	respondFPTunerTask(c, http.StatusOK, nil)
}

func respondFPTunerTaskError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrFPTunerTaskConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, ErrFPTunerTaskInvalid):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load or store the FP Tuner task"})
	}
}

// postFPTunerResultUpload takes the result of a Gateway. The signed headers name the device
// and cover the body.
func postFPTunerResultUpload(c *gin.Context) {
	raw, err := readPackedUpload(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid FP Tuner result payload"})
		return
	}
	if err := StoreFPTunerResult(c.Request.Context(), c.GetString(deviceUploadSignerContextKey), raw); err != nil {
		respondFPTunerTaskError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "stored"})
}
