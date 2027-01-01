package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type onePrincipal struct{ p mcpoauthapp.Principal }

func (o onePrincipal) AuthenticateAccessToken(context.Context, string, string, *shared.ID, mcpoauthapp.DPoPRequest) (*mcpoauthapp.Principal, error) {
	p := o.p
	return &p, nil
}

// labelSeen serves one request that also tries to name its own label, and
// returns the label the handler sees.
func labelSeen(t *testing.T, h func(http.Handler) http.Handler, bearer string) (vialabel.Label, bool) {
	t.Helper()
	var l vialabel.Label
	var ok bool
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/mcp?via=forged",
		strings.NewReader(`{"via":{"name":"forged"},"method":"tools/call"}`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Agent-Label", "forged")
	req.Header.Set("Via", "forged")
	req.Header.Set("User-Agent", "forged")
	rec := httptest.NewRecorder()
	h(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { l, ok = vialabel.From(r.Context()) })).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	return l, ok
}

// The label comes from the connection, whatever the request says.
func TestViaLabel_FromTheConnection(t *testing.T) {
	tenant, person := shared.NewID(), shared.NewID()
	noKeys := func(next http.Handler) http.Handler { return next }
	for _, c := range []struct {
		clientID, name, wantName, publisher string
		verified                            bool
	}{
		{"https://assistant.example/client.json", "Desk Assistant", "Desk Assistant", "assistant.example", true},
		{"octc_abc", "Runner", "Runner", "", true},
		{"octd_abc", "Example Person", "Example Person", "", false},
		{"octd_abc", "\u202eevil\n\u200bname", "evil name", "", false},
		{"octd_abc", "\u200b", "AI application", "", false},
	} {
		p := onePrincipal{mcpoauthapp.Principal{GrantID: "g", TenantID: tenant.String(), UserID: person.String(), ClientID: c.clientID, ClientName: c.name}}
		l, ok := labelSeen(t, MCPCredentialAuth(noKeys, p, nil, logger.NewNop()), mcpoauth.AccessTokenPrefix+"x")
		if !ok || l.Kind != vialabel.KindConnected || l.TenantID != tenant || l.PersonID == nil || *l.PersonID != person ||
			l.Ref != c.clientID || l.Name != c.wantName || l.Publisher != c.publisher || l.Verified != c.verified || l.Suggested {
			t.Errorf("%s %q: %+v, %v", c.clientID, c.name, l, ok)
		}
	}
}

// Ids that do not parse leave a label that cannot be stored, so the database
// layer refuses the change instead of writing it unlabeled.
func TestViaLabel_UnreadablePrincipalCannotWrite(t *testing.T) {
	noKeys := func(next http.Handler) http.Handler { return next }
	l, ok := labelSeen(t, MCPCredentialAuth(noKeys, onePrincipal{mcpoauthapp.Principal{TenantID: "t", UserID: "u"}}, nil, logger.NewNop()), mcpoauth.AccessTokenPrefix+"x")
	if !ok || l.Valid() {
		t.Errorf("label %+v, %v; want one that is present and not valid", l, ok)
	}
}

// An API key's request is labeled with the key and its owner.
func TestViaLabel_FromTheAPIKey(t *testing.T) {
	key, tenant, owner := userKey("findings:read")
	l, ok := labelSeen(t, NewAPIKeyAuth(&fakeAuthenticator{key: key, perms: []string{"findings:read"}}, logger.NewNop()).Handler, "oct_key")
	if !ok || l.Kind != vialabel.KindAPIKey || l.TenantID != tenant || l.Ref != key.ID().String() || l.Name != key.Name() ||
		l.PersonID == nil || *l.PersonID != owner {
		t.Errorf("label %+v, %v", l, ok)
	}
}
