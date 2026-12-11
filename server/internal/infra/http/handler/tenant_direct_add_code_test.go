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
