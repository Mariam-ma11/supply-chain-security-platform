package middleware

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
)

// RateLimit is an in-memory fixed-window limiter per peer IP. Do not trust
// X-Forwarded-For: the demo API listens only on loopback. Distributed services
// need an external gateway limiter and verified proxy configuration.
func RateLimit(perMinute int) gin.HandlerFunc {
	if perMinute <= 0 {
		perMinute = 120
	}
	type window struct {
		start time.Time
		count int
	}
	var mu sync.Mutex
	hits := make(map[string]window)
	return func(c *gin.Context) {
		peer, _, err := net.SplitHostPort(c.Request.RemoteAddr)
		if err != nil {
			peer = c.Request.RemoteAddr
		}
		now := time.Now()
		mu.Lock()
		if len(hits) >= 4096 { // bounded memory for long-lived local demo sessions
			for ip, item := range hits {
				if now.Sub(item.start) >= time.Minute {
					delete(hits, ip)
				}
			}
		}
		if _, exists := hits[peer]; !exists && len(hits) >= 4096 {
			mu.Unlock()
			api.Failure(c, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests")
			return
		}
		item := hits[peer]
		if item.start.IsZero() || now.Sub(item.start) >= time.Minute {
			item = window{start: now}
		}
		item.count++
		hits[peer] = item
		denied := item.count > perMinute
		mu.Unlock()
		if denied {
			c.Header("Retry-After", strconv.Itoa(60))
			api.Failure(c, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests")
			return
		}
		c.Next()
	}
}
