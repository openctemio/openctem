package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scim"
	"github.com/openctemio/openctem/server/pkg/domain/scimtoken"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneLock struct {
	tenant shared.ID
	err    error
}

func (l oneLock) Get(_ context.Context, tenantID shared.ID) (*ssolock.Lock, error) {
	if l.err != nil || tenantID != l.tenant {
		return nil, l.err
	}
	return &ssolock.Lock{TenantID: tenantID, Reason: "directory taken over", LockedBy: shared.NewID(),
		LockedAt: time.Date(2026, 12, 28, 14, 5, 0, 0, time.UTC)}, nil
}

// The page where the tokens are managed says since when provisioning is paused.
// An administrator reads it too, so it has neither the reason nor who did it.
func TestSCIMTokenHandler_ListSaysProvisioningIsPaused(t *testing.T) {
	locked := shared.NewID()
	list := func(locks SignInLocks, tenant shared.ID) *httptest.ResponseRecorder {
		h := NewSCIMTokenHandler(scim.NewTokenService(&memScimRepo{byID: map[shared.ID]*scimtoken.ScimToken{}}, "pepper", logger.NewNop()), logger.NewNop())
		if locks != nil {
			h.SetLocks(locks)
		}
		rec := httptest.NewRecorder()
		h.List(rec, scimTokenRequest(http.MethodGet, "/api/v1/scim-tokens", "", tenant, ""))
		return rec
	}
	rec := list(oneLock{tenant: locked}, locked)
	var body struct {
		PausedSince string `json:"paused_since"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.PausedSince != "2026-12-28T14:05:00Z" {
		t.Errorf("locked: %d %s", rec.Code, rec.Body)
	}
	if s := rec.Body.String(); strings.Contains(s, "taken over") || strings.Contains(s, "by") {
		t.Errorf("says why or who: %s", s)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"another organization": list(oneLock{tenant: locked}, shared.NewID()),
		"no lock store":        list(nil, locked),
	} {
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "paused") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := list(oneLock{err: errors.New("down")}, locked); rec.Code != http.StatusInternalServerError {
		t.Errorf("unreadable lock: %d %s", rec.Code, rec.Body)
	}
}
