package middleware

import (
	"crypto/rand"
	"encoding/hex"
	"github.com/gin-gonic/gin"
)

func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Generate a new trusted ID; do not echo attacker-controlled identifiers.
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			c.AbortWithStatus(500)
			return
		}
		id := "req_" + hex.EncodeToString(b[:])
		c.Set("request_id", id)
		c.Header("X-Request-ID", id)
		c.Next()
	}
}
