package jwt

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// While servers of two releases run side by side, each reads the other's
// tokens. This release writes the key the previous one knows, reads both, and
// gives either the same rights. A key nobody knows gives none.
func TestTokenRoleKey(t *testing.T) {
	g := NewGenerator(TokenConfig{Secret: "test-secret-32chars-minimum-len-ok", Issuer: "openctem.api", AccessTokenDuration: time.Minute})
	issue := func(role string) string {
		t.Helper()
		tok, err := g.GenerateTenantScopedAccessTokenWithPermissions("u1", "u@x.com", "U", "sess1",
			TenantMembership{TenantID: "t1", TenantSlug: "acme", Role: role}, []string{"assets:read"}, false, 1, "password")
		if err != nil {
			t.Fatal(err)
		}
		return tok.AccessToken
	}
	for _, stored := range []string{rolekey.Remediator, rolekey.RemediationLead} {
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(issue(tenant.Role(stored).String()), ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(payload), `"role":"`+stored+`"`) || strings.Contains(string(payload), rolekey.Shown(stored)) {
			t.Errorf("a token for %s must hold that key: %s", stored, payload)
		}
		for _, key := range rolekey.All(stored) {
			claims, err := g.ValidateAccessToken(issue(key))
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			if claims.Role != stored || claims.GetTenantRole("t1") != stored || claims.IsAdmin {
				t.Errorf("token with %s reads as %q, %q", key, claims.Role, claims.GetTenantRole("t1"))
			}
		}
	}
	claims, err := g.ValidateAccessToken(issue("superfixer"))
	if err != nil {
		t.Fatal(err)
	}
	if claims.HasTenantRole("t1", "viewer") || tenant.Role(claims.GetTenantRole("t1")).IsValid() {
		t.Error("an unknown role in a token gives rights")
	}
}
