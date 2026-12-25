package cirun

// Why a CI token whose signature verified was still not accepted (its
// audience, its times, its lifetime or its claims), in words the job and
// the organization's administrator can act on. Design:
// docs/architecture/ci-runner-identity.md ("Refusal reasons").

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// Causes of a not_verified refusal. VerifyCauseSignature and
// VerifyCauseUnknown are recorded for the administrator only: the token was
// not shown to come from the issuer, so the caller may be anyone.
const (
	// VerifyCauseAudience: the token's aud is not the audience a trust
	// configuration of the issuer expects.
	VerifyCauseAudience = "audience"
	// VerifyCauseExpired: the token expired before it was exchanged.
	VerifyCauseExpired = "expired"
	// VerifyCauseNotYetValid: the token's iat or nbf is ahead of the
	// platform's clock by more than the allowed skew.
	VerifyCauseNotYetValid = "not_yet_valid"
	// VerifyCauseLifetime: the token lives longer than the platform accepts.
	VerifyCauseLifetime = "lifetime"
	// VerifyCauseClaims: iat, exp, sub or jti is missing or unusable.
	VerifyCauseClaims = "claims"
	// VerifyCauseSignature: the signature, algorithm or key did not verify.
	VerifyCauseSignature = "signature"
	// VerifyCauseUnknown: any other failure.
	VerifyCauseUnknown = "unknown"
)

// VerifyCause classifies why VerifyWorkloadToken refused a token. Every
// class but signature and unknown is decided after the signature verified
// (the JWT library checks claims only once the signature holds; the
// workload checks run after it), so those classes describe a token the
// issuer really signed.
func VerifyCause(err error) string {
	switch {
	case err == nil:
		return VerifyCauseUnknown
	case errors.Is(err, jwtv5.ErrTokenSignatureInvalid), errors.Is(err, jwtv5.ErrTokenUnverifiable),
		errors.Is(err, jwtv5.ErrTokenMalformed), errors.Is(err, oidc.ErrPastedKeyUnknown):
		// Checked first: a token whose signature failed never reaches the
		// claim checks, but a joined error could carry both.
		return VerifyCauseSignature
	case errors.Is(err, jwtv5.ErrTokenInvalidAudience):
		return VerifyCauseAudience
	case errors.Is(err, jwtv5.ErrTokenExpired):
		return VerifyCauseExpired
	case errors.Is(err, jwtv5.ErrTokenUsedBeforeIssued), errors.Is(err, jwtv5.ErrTokenNotValidYet):
		return VerifyCauseNotYetValid
	case errors.Is(err, oidc.ErrWorkloadLifetime):
		return VerifyCauseLifetime
	case errors.Is(err, oidc.ErrWorkloadClaims), errors.Is(err, jwtv5.ErrTokenRequiredClaimMissing),
		errors.Is(err, jwtv5.ErrTokenInvalidClaims) && !errors.Is(err, jwtv5.ErrTokenInvalidIssuer):
		return VerifyCauseClaims
	}
	return VerifyCauseUnknown
}

// VerifyCauseSigned reports whether the cause was decided after the token's
// signature verified (so telling the job is telling the issuer's own job).
func VerifyCauseSigned(cause string) bool {
	switch cause {
	case VerifyCauseAudience, VerifyCauseExpired, VerifyCauseNotYetValid, VerifyCauseLifetime, VerifyCauseClaims:
		return true
	}
	return false
}

// VerifyCauseCode is the refusal code a job gets for a signed cause
// (CI_TOKEN_<CODE> on the wire).
func VerifyCauseCode(cause string) string {
	switch cause {
	case VerifyCauseAudience:
		return "audience_mismatch"
	case VerifyCauseExpired:
		return "expired"
	case VerifyCauseNotYetValid:
		return "clock_skew"
	case VerifyCauseLifetime:
		return "lifetime_too_long"
	case VerifyCauseClaims:
		return "claims_missing"
	}
	return "not_trusted"
}

// VerifyCauseMessage tells the job what to change. It names only values the
// job's own token carries and the platform's clock, never the
// configuration's audience.
func VerifyCauseMessage(cause, raw string, tenantID shared.ID, now time.Time) string {
	c, _ := oidc.UnverifiedClaims(raw)
	at := func(key string) string {
		if c == nil {
			return ""
		}
		if v, ok := c[key].(float64); ok {
			return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
		}
		return ""
	}
	platform := now.UTC().Format(time.RFC3339)
	switch cause {
	case VerifyCauseAudience:
		aud := ""
		if c != nil {
			switch v := c["aud"].(type) {
			case string:
				aud = v
			case []any:
				parts := make([]string, 0, len(v))
				for _, p := range v {
					if s, ok := p.(string); ok {
						parts = append(parts, s)
					}
				}
				aud = strings.Join(parts, ", ")
			}
		}
		if namesOtherOrganization(aud, tenantID) {
			return "the token was made for another organization id than the one in OPENCTEM_TENANT_ID. " +
				"Set the job's id_tokens aud to openctem:tenant:<OPENCTEM_TENANT_ID>."
		}
		quoted := "aud " + quoteClaim(aud)
		switch {
		case strings.TrimSpace(aud) == "":
			quoted = "the token names none"
		case strings.TrimSpace(aud) == cirun.DefaultAudiencePrefix:
			quoted += ", with no organization id after it"
		case apierror.ContainsUUID(aud) || apierror.ContainsUUID(quoted):
			// Ids are cut out of every error text: quoted, the value would
			// look empty.
			quoted = "its value is left out here because it contains an id"
		}
		return "the token's audience (" + quoted + ") is not the audience the organization's CI trust " +
			"configuration expects. Set the job's id_tokens aud to openctem:tenant:<OPENCTEM_TENANT_ID>, or to the " +
			"audience shown on the trust configuration under Settings > CI/CD if an administrator chose another."
	case VerifyCauseExpired:
		return "the token expired (exp " + at("exp") + ", platform time " + platform + ") before it was exchanged. " +
			"Exchange the token at the start of the job; if the times above differ by more than a minute, the CI " +
			"server's or the platform's clock is wrong (enable NTP)."
	case VerifyCauseNotYetValid:
		return "the token is issued in the future by the platform's clock (iat " + at("iat") + ", platform time " +
			platform + "; the platform allows one minute). The CI server's or the platform's clock is wrong: enable NTP " +
			"on both, then retry."
	case VerifyCauseLifetime:
		return "the token lives longer than 24 hours (iat " + at("iat") + ", exp " + at("exp") + "). Lower the job's " +
			"timeout to 24 hours or less; GitLab ID tokens expire with the job timeout."
	case VerifyCauseClaims:
		return "the token lacks a claim the platform needs (iat, exp, sub or jti). Use the CI provider's OIDC ID " +
			"token (GitLab: id_tokens in the job), not another token."
	}
	return ""
}

// namesOtherOrganization reports whether an audience in the default form
// names an organization id, and none names tenantID, the one the job sent.
// auds is the token's aud, several joined with ", ".
func namesOtherOrganization(auds string, tenantID shared.ID) bool {
	other := false
	for _, aud := range strings.Split(auds, ", ") {
		s, ok := strings.CutPrefix(cirun.NormalizeAudience(aud), cirun.DefaultAudiencePrefix)
		if !ok {
			continue
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			continue
		}
		if id == tenantID {
			return false
		}
		other = true
	}
	return other
}

// quoteClaim quotes a token's own value for a message: bounded on a rune
// boundary, on one line, without control or Unicode format characters (line
// and paragraph separators, bidirectional controls, zero-width characters).
func quoteClaim(v string) string {
	v = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, v)
	if utf8.RuneCountInString(v) > 120 {
		v = string([]rune(v)[:120]) + "..."
	}
	return `"` + v + `"`
}
