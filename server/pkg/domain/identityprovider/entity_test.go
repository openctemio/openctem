package identityprovider

import (
	"slices"
	"testing"
	"time"
)

func TestDefaultScopes_GraphScopeOnlyForEntra(t *testing.T) {
	cases := []struct {
		p        Provider
		wantRead bool
	}{
		{ProviderEntraID, true},
		{ProviderOkta, false},
		{ProviderGoogleWorkspace, false},
	}
	for _, c := range cases {
		got := New("id", "tenant", c.p, "SSO", "client", "secret").Scopes()
		if !slices.Contains(got, "openid") || !slices.Contains(got, "email") || !slices.Contains(got, "profile") {
			t.Errorf("%s: default scopes %v miss an OpenID Connect scope", c.p, got)
		}
		if slices.Contains(got, "User.Read") != c.wantRead {
			t.Errorf("%s: default scopes %v, User.Read wanted=%v", c.p, got, c.wantRead)
		}
		rec := Reconstruct("id", "tenant", c.p, "SSO", "client", "secret", "", "", nil, nil,
			true, "viewer", true, nil, time.Now(), time.Now(), "")
		if !slices.Equal(rec.Scopes(), DefaultScopes(c.p)) {
			t.Errorf("%s: a stored provider without scopes gets %v, want the defaults %v", c.p, rec.Scopes(), DefaultScopes(c.p))
		}
	}
}

func TestRequestScopes_DropsGraphScopesOutsideEntra(t *testing.T) {
	stored := []string{"openid", "email", "profile", "User.Read", "https://graph.microsoft.com/User.Read", "groups"}
	if got := RequestScopes(ProviderEntraID, stored); !slices.Equal(got, stored) {
		t.Errorf("Entra ID scopes changed: %v", got)
	}
	want := []string{"openid", "email", "profile", "groups"}
	for _, p := range []Provider{ProviderOkta, ProviderGoogleWorkspace} {
		if got := RequestScopes(p, stored); !slices.Equal(got, want) {
			t.Errorf("%s: request scopes %v, want %v", p, got, want)
		}
	}
	if got := RequestScopes(ProviderOkta, []string{"openid", "user.read"}); !slices.Equal(got, []string{"openid"}) {
		t.Errorf("case-insensitive match failed: %v", got)
	}
}
