package cirun

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// signedGitLabToken signs a GitLab token of the fixture's project with
// overrides applied (a nil value removes the claim).
func signedGitLabToken(t *testing.T, k *rsa.PrivateKey, kid string, tenant shared.ID, now time.Time, over map[string]any) string {
	t.Helper()
	c := jwtv5.MapClaims{"iss": keysIssuer, "aud": cirun.DefaultAudience(tenant),
		"sub": "project_path:acme/api:ref_type:branch:ref:main", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"nbf": now.Unix(), "jti": "j-" + kid + fmt.Sprint(now.UnixNano()), "project_path": "acme/api", "project_id": "42",
		"namespace_path": "acme", "ref": "main", "ref_type": "branch", "sha": "abc123", "pipeline_source": "push"}
	for k, v := range over {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A token the issuer really signed but that is refused for its audience,
// its times, its lifetime or a missing claim tells a self-managed issuer's
// job what to change, and the administrator's record names the class.
// Before, the job got the generic refusal and the record no cause.
func TestExchange_SignedTokenRefusalNamesTheCause(t *testing.T) {
	cases := []struct {
		name      string
		over      func(now time.Time) map[string]any
		cause     string
		code      string
		mustHave  string
		mustNotBe string
	}{
		{"audience", func(time.Time) map[string]any { return map[string]any{"aud": "openctem"} },
			VerifyCauseAudience, "audience_mismatch", `has "openctem"`, ""},
		{"expired", func(n time.Time) map[string]any {
			return map[string]any{"iat": n.Add(-2 * time.Hour).Unix(), "nbf": n.Add(-2 * time.Hour).Unix(), "exp": n.Add(-time.Hour).Unix()}
		}, VerifyCauseExpired, "expired", "NTP", ""},
		{"clock ahead", func(n time.Time) map[string]any {
			return map[string]any{"iat": n.Add(5 * time.Minute).Unix(), "nbf": n.Add(5 * time.Minute).Unix(), "exp": n.Add(10 * time.Minute).Unix()}
		}, VerifyCauseNotYetValid, "clock_skew", "NTP", ""},
		{"lifetime", func(n time.Time) map[string]any { return map[string]any{"exp": n.Add(25 * time.Hour).Unix()} },
			VerifyCauseLifetime, "lifetime_too_long", "24 hours", ""},
		{"no sub", func(time.Time) map[string]any { return map[string]any{"sub": nil} },
			VerifyCauseClaims, "claims_missing", "id_tokens", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newKeysFixture(t)
			st := &memUnverified{}
			f.svc.SetUnverifiedRefusalStore(st)
			raw := signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, tc.over(f.now))
			_, err := f.svc.Exchange(context.Background(), ExchangeInput{TenantID: f.tenant.String(), IDToken: raw})
			var refused *RefusedError
			if !errors.As(err, &refused) || refused.Code != tc.code {
				t.Fatalf("err = %v, want RefusedError %s", err, tc.code)
			}
			if !strings.Contains(refused.Message, tc.mustHave) {
				t.Fatalf("message %q lacks %q", refused.Message, tc.mustHave)
			}
			if strings.Contains(refused.Message, cirun.DefaultAudience(f.tenant)) && tc.cause == VerifyCauseAudience {
				t.Fatalf("message names the configured audience: %q", refused.Message)
			}
			if len(st.rows) != 1 || st.rows[0].Reason != UnverifiedNotVerified || st.rows[0].Cause != tc.cause {
				t.Fatalf("records %+v, want one not_verified/%s", st.rows, tc.cause)
			}
		})
	}
}

// A token signed by a key the trust configuration does not hold says
// nothing more than the generic refusal: the caller may be anyone.
func TestExchange_UnsignedRefusalStaysGeneric(t *testing.T) {
	f := newKeysFixture(t)
	st := &memUnverified{}
	f.svc.SetUnverifiedRefusalStore(st)
	// The known kid, but another key signed it: the signature fails.
	raw := signedGitLabToken(t, f.rotated, "old-key", f.tenant, f.now, map[string]any{"aud": "openctem"})
	_, err := f.svc.Exchange(context.Background(), ExchangeInput{TenantID: f.tenant.String(), IDToken: raw})
	var refused *RefusedError
	if errors.As(err, &refused) || !errors.Is(err, ErrExchangeRefused) {
		t.Fatalf("err = %v, want the generic refusal", err)
	}
	if len(st.rows) != 1 || st.rows[0].Cause != VerifyCauseSignature {
		t.Fatalf("records %+v, want cause signature", st.rows)
	}
}

// On a hosted issuer anyone can hold a signed token: the class is kept for
// the administrator only.
func TestExchange_SharedIssuerCauseWithheld(t *testing.T) {
	f := newKeysFixture(t)
	const hosted = "https://gitlab.com"
	f.cfg.Issuer = hosted
	f.repo.configs[f.tenant] = []cirun.TrustConfig{f.cfg}
	st := &memUnverified{}
	f.svc.SetUnverifiedRefusalStore(st)
	raw := signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, map[string]any{"iss": hosted, "aud": "openctem"})
	_, err := f.svc.Exchange(context.Background(), ExchangeInput{TenantID: f.tenant.String(), IDToken: raw})
	var refused *RefusedError
	if errors.As(err, &refused) || !errors.Is(err, ErrExchangeRefused) {
		t.Fatalf("err = %v, want the generic refusal", err)
	}
	if len(st.rows) != 1 || st.rows[0].Cause != VerifyCauseAudience {
		t.Fatalf("records %+v, want cause audience", st.rows)
	}
}

// An issuer whose own spelling ends in a slash verifies against a
// configuration stored without it (EnabledTrustConfigs matched it). Before,
// the token's iss never equalled the expected issuer and every job was
// refused.
func TestExchange_IssuerTrailingSlashVerifies(t *testing.T) {
	f := newKeysFixture(t)
	raw := signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, map[string]any{"iss": keysIssuer + "/"})
	tok, _, err := f.svc.verify(context.Background(), raw, []cirun.TrustConfig{f.cfg}, cirun.Hints{})
	if err != nil {
		t.Fatalf("token refused: %v", err)
	}
	if tok.Issuer != keysIssuer {
		t.Fatalf("issuer %q, want the configuration's %q", tok.Issuer, keysIssuer)
	}
	// One slash only: two are refused, and so is another path.
	raw = signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, map[string]any{"iss": keysIssuer + "//"})
	if _, _, err := f.svc.verify(context.Background(), raw, []cirun.TrustConfig{f.cfg}, cirun.Hints{}); err == nil {
		t.Fatal("a token whose iss has two trailing slashes verified")
	}
	raw = signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, map[string]any{"iss": keysIssuer + "/other"})
	if _, _, err := f.svc.verify(context.Background(), raw, []cirun.TrustConfig{f.cfg}, cirun.Hints{}); err == nil {
		t.Fatal("a token of another issuer path verified")
	}
}

func TestVerifyCause(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("token: %w", errors.Join(jwtv5.ErrTokenInvalidClaims, jwtv5.ErrTokenInvalidAudience)), VerifyCauseAudience},
		{fmt.Errorf("token: %w", errors.Join(jwtv5.ErrTokenInvalidClaims, jwtv5.ErrTokenExpired)), VerifyCauseExpired},
		{fmt.Errorf("token: %w", errors.Join(jwtv5.ErrTokenInvalidClaims, jwtv5.ErrTokenUsedBeforeIssued)), VerifyCauseNotYetValid},
		{fmt.Errorf("token: %w", errors.Join(jwtv5.ErrTokenInvalidClaims, jwtv5.ErrTokenNotValidYet)), VerifyCauseNotYetValid},
		{fmt.Errorf("token: %w", errors.Join(jwtv5.ErrTokenInvalidClaims, jwtv5.ErrTokenInvalidIssuer)), VerifyCauseUnknown},
		{fmt.Errorf("token: %w", errors.Join(jwtv5.ErrTokenSignatureInvalid, jwtv5.ErrTokenExpired)), VerifyCauseSignature},
		{fmt.Errorf("token: %w", oidc.ErrPastedKeyUnknown), VerifyCauseSignature},
		{fmt.Errorf("token: %w", oidc.ErrWorkloadLifetime), VerifyCauseLifetime},
		{fmt.Errorf("token: %w: sub", oidc.ErrWorkloadClaims), VerifyCauseClaims},
		{errors.New("other"), VerifyCauseUnknown},
		{nil, VerifyCauseUnknown},
	} {
		if got := VerifyCause(tc.err); got != tc.want {
			t.Errorf("VerifyCause(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestIssuerCause_DiscoveryInvalid(t *testing.T) {
	err := fmt.Errorf("%w: discovery: %w", oidc.ErrJWKSUnavailable, fmt.Errorf("%w: jwks_uri must use https", oidc.ErrDiscoveryInvalid))
	if got := IssuerCause(err); got != IssuerCauseDiscoveryInvalid {
		t.Fatalf("IssuerCause = %q, want discovery_invalid", got)
	}
	if msg := IssuerUnavailableMessage(IssuerCauseDiscoveryInvalid); !strings.Contains(msg, "external_url") {
		t.Fatalf("message %q names no fix", msg)
	}
}

// A quoted claim is bounded on a rune boundary and carries no control or
// format characters (bidirectional overrides, line separators).
func TestQuoteClaim(t *testing.T) {
	got := quoteClaim("a\u202eb\u2028c\u2029d\u200be\x00f\n")
	if got != `"abcdef"` {
		t.Fatalf("quoteClaim = %q", got)
	}
	long := strings.Repeat("\u00e9", 200)
	q := quoteClaim(long)
	if !utf8.ValidString(q) || utf8.RuneCountInString(q) != maxQuotedClaim+3+2 {
		t.Fatalf("quoteClaim long = %d runes, valid %v", utf8.RuneCountInString(q), utf8.ValidString(q))
	}
	if q2 := quoteClaim(string([]byte{0xff, 'a'})); q2 != `"a"` {
		t.Fatalf("invalid UTF-8 kept: %q", q2)
	}
}
