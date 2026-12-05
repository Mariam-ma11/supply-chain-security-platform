package m1phase3

import (
	"context"
	"database/sql"
	"errors"
)

type userKey struct{}

// AuthenticatedUser must only be set by the existing, verified authentication middleware.
func WithAuthenticatedUser(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userKey{}, userID)
}
func authenticatedUser(ctx context.Context) string { v, _ := ctx.Value(userKey{}).(string); return v }

type Authorizer interface {
	CanScan(context.Context, string, string) (bool, error)
}
type AuthorizeFunc func(context.Context, string, string) (bool, error)

func (f AuthorizeFunc) CanScan(ctx context.Context, userID, projectID string) (bool, error) {
	return f(ctx, userID, projectID)
}

// OriginalProjectOwnerAuthorizer checks project ownership directly against M1's
// projects table. Check actual column names before wiring into the original repo.
type OriginalProjectOwnerAuthorizer struct{ DB *sql.DB }

func (p OriginalProjectOwnerAuthorizer) CanScan(ctx context.Context, userID, projectID string) (bool, error) {
	if p.DB == nil || userID == "" || projectID == "" {
		return false, errors.New("invalid authorizer")
	}
	var exists bool
	err := p.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE project_id=$1 AND owner_id=$2)`, projectID, userID).Scan(&exists)
	return exists, err
}
