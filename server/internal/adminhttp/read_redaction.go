package adminhttp

import (
	"bytes"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/edgeconfigsnapshot"
	"tukuyomi/internal/middleware"
)

// ReadRedactions lists, for every route that a sign-in without write access may
// call, the places of secrets in its response. The key is the method and the
// path below the API base. A route with an empty list was checked and returns
// none. A route that is not listed is refused, so that a new one cannot show a
// secret unnoticed.
type ReadRedactions map[string][]edgeconfigsnapshot.ResponseRedaction

// Middleware replaces secrets in the responses to a sign-in that may only read:
// whoever may not change a setting does not need the credentials in it. It runs
// after the authentication.
func (routes ReadRedactions) Middleware(apiBase string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if middleware.AdminMayWrite(c) {
			c.Next()
			return
		}
		rules, ok := routes[c.Request.Method+" "+strings.TrimPrefix(c.FullPath(), apiBase)]
		if !ok || slices.ContainsFunc(rules, func(rule edgeconfigsnapshot.ResponseRedaction) bool {
			return rule.Kind == edgeconfigsnapshot.ResponseRefused
		}) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "this response needs a sign-in with write access"})
			return
		}
		if len(rules) == 0 {
			c.Next()
			return
		}
		original := c.Writer
		buffered := &bufferedResponse{ResponseWriter: original}
		c.Writer = buffered
		// A panic is answered through the original writer.
		defer func() { c.Writer = original }()
		c.Next()
		c.Writer = original

		// The length and the validator belong to the body before the redaction.
		original.Header().Del("Content-Length")
		original.Header().Del("ETag")
		body := buffered.body.Bytes()
		if len(body) > 0 {
			redacted, err := edgeconfigsnapshot.RedactResponse(body, rules)
			if err != nil {
				c.Header("Content-Disposition", "")
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			body = redacted
		}
		original.WriteHeaderNow()
		_, _ = original.Write(body)
	}
}

// bufferedResponse keeps the body until it has been redacted. The status and the
// headers go to the embedded writer, which sends them with the first write.
type bufferedResponse struct {
	gin.ResponseWriter
	body bytes.Buffer
}

func (w *bufferedResponse) Write(p []byte) (int, error)       { return w.body.Write(p) }
func (w *bufferedResponse) WriteString(s string) (int, error) { return w.body.WriteString(s) }
func (w *bufferedResponse) WriteHeaderNow()                   {}
func (w *bufferedResponse) Flush()                            {}
func (w *bufferedResponse) Size() int                         { return w.body.Len() }
func (w *bufferedResponse) Written() bool                     { return w.body.Len() > 0 }
