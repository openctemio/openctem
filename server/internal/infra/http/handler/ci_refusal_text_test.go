package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// A response cuts a long text at its end, where the fix and the link are:
// what a job reads fits whole for every cause, also with a long audience
// (docs/specs/ci-wrong-audience.md R15).
func TestCIRefusedTokenText_FitsWhole(t *testing.T) {
	tenant := shared.NewID()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	if got, changed := apierror.SafeMessage("CI_TOKEN_NOT_TRUSTED", http.StatusUnauthorized, ciNotTrustedMessage); changed {
		t.Errorf("the general text is sent as %q", got)
	}
	audiences := map[string]any{
		"none": nil, "short": "openctem", "variable": cirun.DefaultAudiencePrefix + "$OPENCTEM_TENANT_ID", "no id": cirun.DefaultAudiencePrefix,
		"another organization": cirun.DefaultAudience(shared.NewID()), "with an id": "https://scan.example.com/" + shared.NewID().String(),
		"long": strings.Repeat("https://scan.example.com/", 200), "long, not ASCII": strings.Repeat("\u1ec7", 5000),
		"many": []string{strings.Repeat("a", 500), strings.Repeat("b", 500)},
	}
	for name, err := range map[string]error{
		"audience":             jwtv5.ErrTokenInvalidAudience,
		"audience and expired": errors.Join(jwtv5.ErrTokenInvalidAudience, jwtv5.ErrTokenExpired),
		"expired":              jwtv5.ErrTokenExpired,
		"not yet valid":        jwtv5.ErrTokenUsedBeforeIssued,
		"lifetime":             oidc.ErrWorkloadLifetime,
		"claims":               oidc.ErrWorkloadClaims,
	} {
		if !cirunapp.VerifyCauseSigned(cirunapp.VerifyCause(err)) {
			t.Fatalf("%s is not a cause a job is told", name)
		}
		for aud, v := range audiences {
			b, _ := json.Marshal(map[string]any{"aud": v, "iat": now.Unix(), "exp": now.Add(48 * time.Hour).Unix()})
			raw := "e30." + base64.RawURLEncoding.EncodeToString(b) + ".x"
			msg := ciRefusedText(cirunapp.VerifyMessage(err, raw, tenant, now))
			got, _ := apierror.SafeMessage("CI_TOKEN_REFUSED", http.StatusUnauthorized, msg)
			if !strings.HasSuffix(got, ciRefusalHelp) || strings.Contains(got, `""`) || strings.Contains(got, `has "openctem:tenant:"`) {
				t.Errorf("%s, audience %s: %d letters, sent as %q", name, aud, len([]rune(msg)), got)
			}
		}
	}
}
