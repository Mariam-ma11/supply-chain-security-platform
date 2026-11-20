package middleware

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
)

// DemoBearer implements a constant-time bearer token guard for the
// loopback-only DEPSCOPE demonstration. It is NOT multi-user authentication.
func DemoBearer(token string) gin.HandlerFunc {
	expected := []byte(token)
	return func(c *gin.Context) {
		auth := c.GetHeader("Authorization")
		const prefix = "Bearer "
		ok := strings.HasPrefix(auth, prefix) &&
			subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, prefix)), expected) == 1
		if !ok {
			c.Header("WWW-Authenticate", `Bearer realm="depscope-demo"`)
			api.Failure(c, http.StatusUnauthorized, "UNAUTHORIZED", "A valid bearer token is required")
			return
		}
		c.Next()
	}
}
