package routes

import (
	"net/http"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// The MCP endpoint reads at most 1 MB of a call, whatever the server's own
// limit is, and says that the call was too large.
func TestMCPBodyLimit(t *testing.T) {
	p := &mcpoauthapp.Principal{GrantID: "g1", TenantID: "11111111-1111-1111-1111-111111111111", UserID: "22222222-2222-2222-2222-222222222222"}
	mux := middleware.BodyLimit(0)(newMCPOAuthMux(t, p))
	ping := func(size int) string {
		return `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", size) + `"}}`
	}
	if rec := mcpCall(mux, "Bearer octm_at_good", ping(900<<10), nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"result"`) {
		t.Errorf("900 KB: status %d %s", rec.Code, rec.Body.String())
	}
	rec := mcpCall(mux, "Bearer octm_at_good", ping(1<<20), nil)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "REQUEST_TOO_LARGE") {
		t.Errorf("over 1 MB: status %d %s", rec.Code, rec.Body.String())
	}
}
