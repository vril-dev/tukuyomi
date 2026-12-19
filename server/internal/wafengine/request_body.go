package wafengine

import (
	"mime"
	"strings"
)

// RequestBodyContentTypeSupported reports whether Coraza has a body processor
// for the first Content-Type header, which is the one Coraza uses.
func RequestBodyContentTypeSupported(values []string) bool {
	if len(values) == 0 {
		return false
	}
	mediaType := strings.TrimSpace(values[0])
	if parsed, _, err := mime.ParseMediaType(mediaType); err == nil {
		mediaType = parsed
	} else if idx := strings.IndexByte(mediaType, ';'); idx >= 0 {
		mediaType = strings.TrimSpace(mediaType[:idx])
	}
	mediaType = strings.ToLower(mediaType)
	switch mediaType {
	case "application/x-www-form-urlencoded", "multipart/form-data", "application/json", "application/xml", "text/xml",
		// JSON of the AWS JSON protocols, which CRS 901360 also parses as JSON.
		"application/x-amz-json-1.0", "application/x-amz-json-1.1":
		return true
	}
	return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
}
