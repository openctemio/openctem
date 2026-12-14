package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Adding a person directly needs a verified domain. The refusal carries its
// own code so the app can offer "Invite instead" for exactly this case; the
// sentence names the fix and holds no address.
func TestDirectAddNeedsVerifiedDomainHasItsCode(t *testing.T) {
	rec := httptest.NewRecorder()
	(&TenantHandler{logger: logger.NewNop()}).handleProvisioningError(rec,
		fmt.Errorf("create user: %w", tenantapp.ErrDirectAddNeedsVerifiedDomain))
	body := rec.Body.String()
	if rec.Code != http.StatusBadRequest || !strings.Contains(body, "DIRECT_ADD_NEEDS_VERIFIED_DOMAIN") {
		t.Fatalf("%d %s", rec.Code, body)
	}
	if !strings.Contains(body, "Invite them instead.") {
		t.Fatalf("the refusal must name the fix: %s", body)
	}
}

// Every refusal that means "invite this person" says so in a way the app can
// act on: an outside address has its own code, an existing account keeps its
// 409 and names its reason. The status of each is what it was, and no
// sentence holds an address.
func TestInviteInsteadRefusalsAreRecognisable(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		want   string
	}{
		{"outside the organization", tenantapp.ErrExternalNeedsInvitation, http.StatusBadRequest, `"code":"EXTERNAL_NEEDS_INVITATION"`},
		{"account exists", tenantapp.ErrAccountExists, http.StatusConflict, `"reason":"account_exists"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			(&TenantHandler{logger: logger.NewNop()}).handleProvisioningError(rec,
				fmt.Errorf("create user: %w", tt.err))
			body := rec.Body.String()
			if rec.Code != tt.status || !strings.Contains(body, tt.want) {
				t.Fatalf("%d %s, want %d with %s", rec.Code, body, tt.status, tt.want)
			}
			if !strings.Contains(body, "Invite them instead.") {
				t.Errorf("the refusal must name the fix: %s", body)
			}
			if strings.Contains(body, "@") {
				t.Errorf("the refusal holds an address: %s", body)
			}
		})
	}
}

// A refusal that an invitation would not fix is not marked as one.
func TestOtherProvisioningRefusalsAreNotInviteInstead(t *testing.T) {
	rec := httptest.NewRecorder()
	(&TenantHandler{logger: logger.NewNop()}).handleProvisioningError(rec,
		fmt.Errorf("create user: %w", tenantapp.ErrEmailDomainNotAllowed))
	body := rec.Body.String()
	if strings.Contains(body, "NEEDS_INVITATION") || strings.Contains(body, "account_exists") ||
		strings.Contains(body, "DIRECT_ADD_NEEDS_VERIFIED_DOMAIN") {
		t.Fatalf("a domain the organization does not allow is not fixed by an invitation: %d %s", rec.Code, body)
	}
}
