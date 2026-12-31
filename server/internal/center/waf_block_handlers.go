package center

import (
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
	"tukuyomi/internal/middleware"
	"tukuyomi/internal/wafblocks"
)

func registerCenterWAFBlockRoutes(api *gin.RouterGroup) {
	api.GET("/devices/:device_id/waf-blocks", getCenterDeviceWAFBlocks)
	api.POST("/devices/:device_id/waf-blocks/request", postCenterDeviceWAFBlocksRequest)
}

func getCenterDeviceWAFBlocks(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	view, err := LoadWAFBlocks(c.Request.Context(), deviceID)
	if err != nil {
		respondWAFBlocksError(c, err)
		return
	}
	view.CanWrite = middleware.AdminMayWrite(c) && !config.AdminReadOnly
	c.JSON(http.StatusOK, view)
}

func postCenterDeviceWAFBlocksRequest(c *gin.Context) {
	deviceID, ok := parseDeviceIDParam(c)
	if !ok {
		return
	}
	if err := RequestWAFBlocks(c.Request.Context(), deviceID); err != nil {
		respondWAFBlocksError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"requested": true})
}

func respondWAFBlocksError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrDeviceStatusNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrWAFBlocksInvalid):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load or store the WAF blocks"})
	}
}

func readPackedUpload(c *gin.Context) ([]byte, error) {
	// To the end first: that is where the hash of the body is compared.
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, wafblocks.MaxUploadBytes))
	if err != nil {
		return nil, err
	}
	return wafblocks.DecodeUpload(body)
}

// postWAFBlocksUpload stores the report of a Gateway. The signed headers name the device
// and cover the body.
func postWAFBlocksUpload(c *gin.Context) {
	raw, err := readPackedUpload(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid WAF blocks payload"})
		return
	}
	deviceID := c.GetString(deviceUploadSignerContextKey)
	revision, err := StoreWAFBlocks(c.Request.Context(), deviceID, raw)
	if errors.Is(err, ErrDeviceStatusNotFound) {
		c.JSON(http.StatusForbidden, gin.H{"error": "device is not approved"})
		return
	}
	if err != nil {
		respondWAFBlocksError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "stored", "revision": revision})
}
