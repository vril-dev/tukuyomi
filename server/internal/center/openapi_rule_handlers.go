package center

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/openapirules"
)

// MaxOpenAPIRuleSetUploadBytes bounds one description upload: the files
// themselves plus the multipart framing.
const MaxOpenAPIRuleSetUploadBytes = openapirules.MaxSourceTotalBytes + 1<<20

type openAPIRuleSetOverridesRequest struct {
	OverridesYAML string `json:"overrides_yaml"`
}

type openAPIRuleSetModeRequest struct {
	Mode string `json:"mode"`
}

type openAPIRuleSetDeployRequest struct {
	DeviceID   string `json:"device_id"`
	RevisionID int64  `json:"revision_id"`
	Reason     string `json:"reason"`
}

func registerCenterOpenAPIRuleRoutes(api *gin.RouterGroup) {
	api.GET("/openapi-rule-sets", getCenterOpenAPIRuleSets)
	api.POST("/openapi-rule-sets/import", postCenterOpenAPIRuleSetImport)
	api.GET("/openapi-rule-sets/:rule_set_id", getCenterOpenAPIRuleSet)
	api.PUT("/openapi-rule-sets/:rule_set_id/overrides", putCenterOpenAPIRuleSetOverrides)
	api.POST("/openapi-rule-sets/:rule_set_id/mode", postCenterOpenAPIRuleSetMode)
	api.POST("/openapi-rule-sets/:rule_set_id/deployments", postCenterOpenAPIRuleSetDeployment)
	api.POST("/openapi-rule-sets/:rule_set_id/deployments/remove", postCenterOpenAPIRuleSetDeploymentRemove)
	api.POST("/openapi-rule-sets/:rule_set_id/delete", postCenterOpenAPIRuleSetDelete)
}

func getCenterOpenAPIRuleSets(c *gin.Context) {
	sets, err := ListOpenAPIRuleSets(c.Request.Context())
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rule_sets": sets})
}

func postCenterOpenAPIRuleSetImport(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxOpenAPIRuleSetUploadBytes)
	if err := c.Request.ParseMultipartForm(MaxOpenAPIRuleSetUploadBytes); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid OpenAPI upload"})
		return
	}
	form := c.Request.MultipartForm
	headers := form.File["files"]
	if len(headers) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "files are required"})
		return
	}
	if len(headers) > openapirules.MaxSourceFiles {
		c.JSON(http.StatusBadRequest, gin.H{"error": "too many files"})
		return
	}
	// The browser sends only base names, so the relative path of each file,
	// which external $ref values use, comes in a parallel "paths" field.
	paths := form.Value["paths"]
	files := make([]openapirules.File, 0, len(headers))
	for i, header := range headers {
		name := header.Filename
		if i < len(paths) && strings.TrimSpace(paths[i]) != "" {
			name = paths[i]
		}
		file, err := header.Open()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read OpenAPI upload"})
			return
		}
		data, err := io.ReadAll(io.LimitReader(file, openapirules.MaxSourceFileBytes+1))
		file.Close()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read OpenAPI upload"})
			return
		}
		files = append(files, openapirules.File{Path: name, Data: data})
	}
	detail, err := ImportOpenAPIRuleSet(c.Request.Context(), OpenAPIRuleSetImport{
		Name:     c.PostForm("name"),
		Files:    files,
		MainFile: strings.TrimSpace(c.PostForm("main_file")),
		Actor:    centerAdminActor(c),
	})
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, detail)
}

func getCenterOpenAPIRuleSet(c *gin.Context) {
	id, ok := parseOpenAPIRuleSetIDParam(c)
	if !ok {
		return
	}
	var revisionID int64
	if raw := strings.TrimSpace(c.Query("revision_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid revision_id"})
			return
		}
		revisionID = v
	}
	detail, err := LoadOpenAPIRuleSetRevision(c.Request.Context(), id, revisionID)
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, detail)
}

func putCenterOpenAPIRuleSetOverrides(c *gin.Context) {
	id, ok := parseOpenAPIRuleSetIDParam(c)
	if !ok {
		return
	}
	var req openAPIRuleSetOverridesRequest
	if !decodeOpenAPIRuleRequest(c, 1<<20, &req) {
		return
	}
	detail, err := UpdateOpenAPIRuleSetOverrides(c.Request.Context(), id, req.OverridesYAML, centerAdminActor(c))
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, detail)
}

func postCenterOpenAPIRuleSetMode(c *gin.Context) {
	id, ok := parseOpenAPIRuleSetIDParam(c)
	if !ok {
		return
	}
	var req openAPIRuleSetModeRequest
	if !decodeOpenAPIRuleRequest(c, 8*1024, &req) {
		return
	}
	detail, err := SetOpenAPIRuleSetMode(c.Request.Context(), id, strings.TrimSpace(req.Mode), centerAdminActor(c))
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, detail)
}

func postCenterOpenAPIRuleSetDeployment(c *gin.Context) {
	id, ok := parseOpenAPIRuleSetIDParam(c)
	if !ok {
		return
	}
	var req openAPIRuleSetDeployRequest
	if !decodeOpenAPIRuleRequest(c, 8*1024, &req) {
		return
	}
	result, err := DeployOpenAPIRuleSet(c.Request.Context(), OpenAPIRuleSetDeploy{
		RuleSetID:  id,
		RevisionID: req.RevisionID,
		DeviceID:   req.DeviceID,
		Reason:     req.Reason,
		Actor:      centerAdminActor(c),
	})
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func postCenterOpenAPIRuleSetDeploymentRemove(c *gin.Context) {
	id, ok := parseOpenAPIRuleSetIDParam(c)
	if !ok {
		return
	}
	var req openAPIRuleSetDeployRequest
	if !decodeOpenAPIRuleRequest(c, 8*1024, &req) {
		return
	}
	result, err := RemoveOpenAPIRuleSetFromDevice(c.Request.Context(), OpenAPIRuleSetDeploy{
		RuleSetID: id,
		DeviceID:  req.DeviceID,
		Reason:    req.Reason,
		Actor:     centerAdminActor(c),
	})
	if err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func postCenterOpenAPIRuleSetDelete(c *gin.Context) {
	id, ok := parseOpenAPIRuleSetIDParam(c)
	if !ok {
		return
	}
	if err := DeleteOpenAPIRuleSet(c.Request.Context(), id); err != nil {
		respondOpenAPIRuleError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func decodeOpenAPIRuleRequest(c *gin.Context, limit int64, out any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid OpenAPI rule set payload"})
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid OpenAPI rule set payload"})
		return false
	}
	return true
}

func parseOpenAPIRuleSetIDParam(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.Param("rule_set_id")), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid rule_set_id"})
		return 0, false
	}
	return id, true
}

func respondOpenAPIRuleError(c *gin.Context, err error) {
	var input *OpenAPIRuleSetInputError
	switch {
	case errors.As(err, &input):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": input.Error(), "messages": []string{input.Error()}})
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
	case errors.Is(err, ErrOpenAPIRuleSetNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "OpenAPI rule set not found"})
	case errors.Is(err, ErrWAFRuleBundleNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "WAF rule bundle not found"})
	case errors.Is(err, ErrOpenAPIRuleSetExists):
		c.JSON(http.StatusConflict, gin.H{"error": "an OpenAPI rule set with this name already exists"})
	case errors.Is(err, ErrOpenAPIRuleSetChanged):
		c.JSON(http.StatusConflict, gin.H{"error": "the OpenAPI rule set was changed at the same time; open it again and retry"})
	case errors.Is(err, ErrOpenAPIRuleSetDeployed):
		c.JSON(http.StatusConflict, gin.H{"error": "the OpenAPI rule set is deployed; remove it from every device first"})
	case errors.Is(err, ErrOpenAPIRuleSetNoCurrentRules):
		c.JSON(http.StatusConflict, gin.H{"error": "the device's current WAF rules have not reached Center yet; wait for the device to report them"})
	case errors.Is(err, ErrOpenAPIRuleSetRequestPending):
		c.JSON(http.StatusConflict, gin.H{"error": "the device has a WAF rule request that it has not applied yet; wait for it, or cancel it on the device's WAF Rules page"})
	case errors.Is(err, ErrOpenAPIRuleSetIDRangeInUse):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, ErrWAFRuleAssignmentDispatched):
		c.JSON(http.StatusConflict, gin.H{"error": "WAF rule assignment has already been dispatched"})
	case errors.Is(err, ErrWAFRuleInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF rule payload"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update OpenAPI rules"})
	}
}
