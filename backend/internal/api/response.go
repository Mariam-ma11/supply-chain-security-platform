package api

import (
	"github.com/gin-gonic/gin"
	"net/http"
)

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type ErrorResponse struct {
	Error     APIError `json:"error"`
	RequestID string   `json:"request_id"`
}

func Failure(c *gin.Context, status int, code, message string) {
	requestID, _ := c.Get("request_id")
	id, _ := requestID.(string)
	c.AbortWithStatusJSON(status, ErrorResponse{Error: APIError{Code: code, Message: message}, RequestID: id})
}
func NotFound(c *gin.Context) { Failure(c, http.StatusNotFound, "NOT_FOUND", "Route not found") }
func MethodNotAllowed(c *gin.Context) {
	Failure(c, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
}
