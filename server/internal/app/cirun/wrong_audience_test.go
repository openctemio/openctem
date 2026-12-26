package cirun

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Spec: docs/specs/ci-wrong-audience.md.

type brokenUnverified struct{ memUnverified }

func (*brokenUnverified) RecordUnverifiedRefusal(context.Context, cirun.UnverifiedRefusal) error {
	return errors.New("there is no unique or exclusion constraint matching the ON CONFLICT specification")
}

// A count that cannot be stored never changes the answer of an exchange: the
// job gets word for word what it gets when the count is stored (R1).
func TestExchange_FailedCountKeepsTheAnswer(t *testing.T) {
	for name, over := range map[string]map[string]any{
		"wrong audience":  {"aud": "openctem"},
		"wrong signature": nil,
		"missing field":   {"sub": nil},
	} {
		t.Run(name, func(t *testing.T) {
			var got [2]string
			for i, st := range []cirun.UnverifiedRefusalStore{&memUnverified{}, &brokenUnverified{}} {
				f := newKeysFixture(t)
				f.svc.SetUnverifiedRefusalStore(st)
				k := f.key
				if over == nil {
					k = f.rotated
				}
				raw := signedGitLabToken(t, k, "old-key", f.tenant, f.now, over)
				_, err := f.svc.Exchange(context.Background(), ExchangeInput{TenantID: f.tenant.String(), IDToken: raw})
				if err != nil {
					got[i] = strings.ReplaceAll(err.Error(), f.tenant.String(), "ID")
					var refused *RefusedError
					if errors.As(err, &refused) {
						got[i] += "|" + refused.Code + "|" + refused.Message
					}
				}
			}
			if got[0] == "" || got[0] != got[1] {
				t.Fatalf("stored: %q, not stored: %q", got[0], got[1])
			}
		})
	}
}

// Signed refusals of the organization's own CI server are counted at once;
// made-up tokens and shared services stay limited, and never touch the count
// of a signed cause (R1).
func TestExchange_SignedRefusalsAreCountedExactly(t *testing.T) {
	f := newKeysFixture(t)
	st := &memUnverified{}
	f.svc.SetUnverifiedRefusalStore(st)
	send := func(over map[string]any, forged bool) {
		t.Helper()
		k := f.key
		if forged {
			k = f.rotated
		}
		raw := signedGitLabToken(t, k, "old-key", f.tenant, f.now, over)
		if _, err := f.svc.Exchange(context.Background(), ExchangeInput{TenantID: f.tenant.String(), IDToken: raw}); err == nil {
			t.Fatal("the token was accepted")
		}
	}
	for range 5 {
		send(map[string]any{"aud": "openctem"}, false)
		send(map[string]any{"aud": "openctem"}, true)
	}
	count := map[string]int{}
	for _, r := range st.rows {
		count[r.Cause] += r.Count
	}
	if count[VerifyCauseAudience] != 5 || count[VerifyCauseSignature] != 1 {
		t.Fatalf("counted %v, want 5 for the audience and one limited write for the signature", count)
	}
}

// Every reader of the audience agrees: the exchange reports the audience of
// the connection, not the one the job spelled, and the connection's sample
// check gives the answer the exchange gives (R8).
func TestAudienceWhiteSpace_ExchangeAndSampleCheckAgree(t *testing.T) {
	for name, tc := range map[string]struct {
		own, aud string
		want     bool
	}{
		"default, line break":   {"", "openctem:tenant:ID\n", true},
		"default, after colon":  {"", "openctem:tenant: ID", true},
		"own, in the token":     {"https://scan.example.com/ID", " https://scan.example.com/ID ", true},
		"own, in the setting":   {" https://scan.example.com/ID\n", "https://scan.example.com/ID", true},
		"own, other value":      {"https://scan.example.com/ID", "https://scan.example.com/ID/", false},
		"own, a space inside":   {"https://scan.example.com/ID", "https://scan.example.com /ID", false},
		"no-break space at end": {"", "openctem:tenant:ID\u00a0", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newKeysFixture(t)
			cfg := f.cfg
			own := strings.ReplaceAll(tc.own, "ID", f.tenant.String())
			cfg.Audience = own
			cfg.Normalize()
			aud := strings.ReplaceAll(tc.aud, "ID", f.tenant.String())
			raw := signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, map[string]any{"aud": aud})
			_, claims, err := f.svc.verify(context.Background(), raw, []cirun.TrustConfig{cfg}, cirun.Hints{})
			if (err == nil) != tc.want {
				t.Errorf("exchange: %v, want accepted %v", err, tc.want)
			}
			if err == nil && claims.Audience != cfg.Audience {
				t.Errorf("the exchange goes on with %q, want the connection's %q", claims.Audience, cfg.Audience)
			}
			source := string(cfg.KeySource)
			p, err := f.svc.PreviewTrust(context.Background(), f.tenant, PreviewInput{IDToken: raw, Config: TrustConfigInput{
				Provider: "gitlab", Issuer: cfg.Issuer, Audience: own, Rules: cfg.Rules, KeySource: &source, SigningKeys: &cfg.SigningKeys}})
			if err != nil {
				t.Fatal(err)
			}
			if p.Verified != tc.want {
				t.Errorf("sample check: %v (%s), want %v", p.Verified, p.VerifyError, tc.want)
			}
		})
	}
}

// Several audiences in one token: one of them has to be right, as before.
func TestAudienceWhiteSpace_SeveralAudiences(t *testing.T) {
	f := newKeysFixture(t)
	right := cirun.DefaultAudience(f.tenant)
	for name, tc := range map[string]struct {
		aud  []string
		want bool
	}{
		"one is right but for a space": {[]string{"https://other.example.com", right + " "}, true},
		"none is right":                {[]string{"https://other.example.com", right + "x"}, false},
		"empty ones":                   {[]string{" ", ""}, false},
	} {
		raw := signedGitLabToken(t, f.key, "old-key", f.tenant, f.now, map[string]any{"aud": tc.aud})
		if _, _, err := f.svc.verify(context.Background(), raw, []cirun.TrustConfig{f.cfg}, cirun.Hints{}); (err == nil) != tc.want {
			t.Errorf("%s: %v, want accepted %v", name, err, tc.want)
		}
	}
}

// White space is forgiven only on a token the CI server signed.
func TestAudienceWhiteSpace_WrongSignature(t *testing.T) {
	f := newKeysFixture(t)
	raw := signedGitLabToken(t, f.rotated, "old-key", f.tenant, f.now, map[string]any{"aud": cirun.DefaultAudience(f.tenant) + "\n"})
	if _, _, err := f.svc.verify(context.Background(), raw, []cirun.TrustConfig{f.cfg}, cirun.Hints{}); VerifyCause(err) != VerifyCauseSignature {
		t.Fatalf("err = %v, want a wrong signature", err)
	}
}

// Anybody can send signed tokens of a shared service: they raise no alert.
func TestSignedRefusalAlerts_SharedServiceRaisesNothing(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	for issuer, want := range map[string]int{
		"https://gitlab.com":                          0,
		"https://token.actions.githubusercontent.com": 0,
		"https://gitlab.example.com":                  1,
	} {
		records := []cirun.UnverifiedRefusal{{Issuer: issuer, Reason: UnverifiedNotVerified, Cause: VerifyCauseAudience,
			Count: 120, FirstSeen: now.Add(-time.Hour), LastSeen: now.Add(-time.Minute)}}
		configs := []cirun.TrustConfig{{ID: shared.NewID(), Name: "ci", Issuer: issuer, Enabled: true}}
		if got := signedRefusalAlerts(records, configs, nil, now); len(got) != want {
			t.Errorf("%s: %d alerts, want %d", issuer, len(got), want)
		}
	}
}

// Anybody can write the text of a token nobody signed, or of a shared
// service: none of it is kept.
func TestRecordRefused_TokenTextOnlyOfTheOwnServer(t *testing.T) {
	detail := tokenDetail{audience: "https://scan.example.com", repository: "acme/api"}
	for _, tc := range []struct {
		issuer, cause string
		kept          bool
	}{
		{"https://gitlab.example.com", VerifyCauseAudience, true},
		{"https://gitlab.example.com", VerifyCauseExpired, true},
		{"https://gitlab.example.com", VerifyCauseSignature, false},
		{"https://gitlab.example.com", VerifyCauseUnknown, false},
		{"https://gitlab.com", VerifyCauseAudience, false},
	} {
		st := &memUnverified{}
		s := &Service{now: time.Now, log: logger.NewNop()}
		s.SetUnverifiedRefusalStore(st)
		s.recordRefused(context.Background(), shared.NewID(), tc.issuer, UnverifiedNotVerified, tc.cause, detail)
		if len(st.rows) != 1 {
			t.Fatalf("%s %s: %d records", tc.issuer, tc.cause, len(st.rows))
		}
		if got := st.rows[0].Audience != "" || st.rows[0].Repository != ""; got != tc.kept {
			t.Errorf("%s %s: kept %t, want %t", tc.issuer, tc.cause, got, tc.kept)
		}
	}
}
