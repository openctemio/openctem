package handler

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The profile (GET /users/me and the session bootstrap) carries the caller's
// own waiting promotion: its expiry and nothing else, absent when none waits.
func TestMeResponse_CarriesOnlyTheCallersWaitingPromotion(t *testing.T) {
	invited, err := user.New("ada@example.com", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	other, err := user.New("grace@example.com", "Grace")
	if err != nil {
		t.Fatal(err)
	}
	ends := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	field := func(h *UserHandler, u *user.User) (any, bool) {
		t.Helper()
		body, err := json.Marshal(h.MeResponse(context.Background(), u))
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}
		v, ok := raw["admin_promotion_expires_at"]
		return v, ok
	}

	h := &UserHandler{logger: logger.NewNop()}
	if _, ok := field(h, invited); ok {
		t.Fatal("no lookup configured: the field must be absent")
	}
	h.SetAdminPromotionExpiry(func(_ context.Context, id shared.ID) (*time.Time, error) {
		if id == invited.ID() {
			return &ends, nil
		}
		return nil, nil
	})
	if v, ok := field(h, invited); !ok || v != "2026-12-24T10:00:00Z" {
		t.Fatalf("waiting promotion: got %v, %v", v, ok)
	}
	if v, ok := field(h, other); ok {
		t.Fatalf("another account's promotion shows: %v", v)
	}
	h.SetAdminPromotionExpiry(func(context.Context, shared.ID) (*time.Time, error) {
		return nil, errors.New("database away")
	})
	if _, ok := field(h, invited); ok {
		t.Fatal("a failed lookup must leave the profile readable, without the field")
	}
}
