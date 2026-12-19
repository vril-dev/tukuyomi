package adminhttp

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/config"
)

const ReadOnlyMessage = "admin is read-only in this deployment; apply changes via rollout"

func ReadOnlyMutationMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !config.AdminReadOnly {
			c.Next()
			return
		}
		if c.Request.Method == http.MethodPut && strings.HasSuffix(c.FullPath(), "/auth/password") {
			value, _ := c.Get("tukuyomi.admin_principal")
			if principal, ok := value.(adminauth.Principal); ok && principal.AuthKind == adminauth.AuthKindSession && principal.MustChangePassword {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error":     ReadOnlyMessage,
			"read_only": true,
		})
	}
}
