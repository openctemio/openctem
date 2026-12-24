package jobs

import (
	"context"
	"time"
)

// UserInfoAdapter provides user information from the user service.
type UserInfoAdapter struct {
	getUserName func(ctx context.Context, userID string) (string, error)
}

// NewUserInfoAdapter creates a new user info adapter.
func NewUserInfoAdapter(getUserName func(ctx context.Context, userID string) (string, error)) *UserInfoAdapter {
	return &UserInfoAdapter{getUserName: getUserName}
}

// GetUserNameByID returns the display name for a user.
func (a *UserInfoAdapter) GetUserNameByID(ctx context.Context, id interface{ String() string }) (string, error) {
	return a.getUserName(ctx, id.String())
}

// DefaultExpiresIn is the default expiration time for invitations.
const DefaultExpiresIn = 7 * 24 * time.Hour
