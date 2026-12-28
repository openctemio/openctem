package cirun

// The alert for signed refusals: a CI server the organization connected keeps
// sending tokens that are refused for their audience, times or claims. Spec:
// docs/specs/ci-wrong-audience.md.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// signedRefusalQuiet is how long an address stays without a refusal before
// its alert ends: a pipeline that runs once a night raises it once.
const signedRefusalQuiet = 24 * time.Hour

// signedRefusalKey holds the signedRefusal in the alert's detail.
const signedRefusalKey = "signed_refusal"

// signedRefusal is what the alert of one CI address says. It holds no
// audience: mail and chat reach people who may not read the connection.
type signedRefusal struct {
	// ConfigID is the connection, when only one uses the address.
	ConfigID string    `json:"trust_config_id,omitempty"`
	Names    []string  `json:"connections"`
	Host     string    `json:"address"`
	Cause    string    `json:"cause"`
	Count    int       `json:"count"`
	Since    time.Time `json:"since"`
}

// signedCauseWords say why the tokens are refused.
//
//nolint:gochecknoglobals // constant table
var signedCauseWords = map[string]string{
	VerifyCauseAudience:    "the token has the wrong audience",
	VerifyCauseExpired:     "the token had expired",
	VerifyCauseNotYetValid: "the token is not valid yet, the clocks differ",
	VerifyCauseLifetime:    "the token is valid for more than 24 hours",
	VerifyCauseClaims:      "the token lacks a required field",
}

func (s signedRefusal) text() (title, body string) {
	who, where := s.Host, fmt.Sprintf(" These connections use %s: %s.", s.Host, strings.Join(s.Names, ", "))
	if len(s.Names) == 1 {
		who, where = s.Names[0], ""
	}
	return "CI jobs refused: " + who, fmt.Sprintf("%d jobs were refused since %s. Reason: %s.%s The CI/CD page shows how to fix it.",
		s.Count, s.Since.UTC().Format("2 Jan 2006"), signedCauseWords[s.Cause], where)
}

// refusedAddressSubject is the alert subject of one CI address.
func refusedAddressSubject(issuer string) shared.ID {
	id, _ := shared.IDFromString(uuid.NewSHA1(uuid.NameSpaceURL, []byte(issuer)).String())
	return id
}

// signedRefusals returns the alerts for signed refusals that hold now.
func (j *AlertJob) signedRefusals(ctx context.Context, tenantID shared.ID, state []cirun.AlertState, now time.Time) ([]cirun.Alert, error) {
	if j.refusals == nil {
		return nil, nil
	}
	records, err := j.refusals.ListUnverifiedRefusals(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list unverified refusals: %w", err)
	}
	if len(records) == 0 {
		return nil, nil
	}
	configs, err := j.repo.ListTrustConfigs(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list trust configurations: %w", err)
	}
	firing := map[shared.ID]bool{}
	for _, s := range state {
		if s.Kind == cirun.AlertTokenRefusals {
			firing[s.SubjectID] = true
		}
	}
	return signedRefusalAlerts(records, configs, firing, now), nil
}

// signedRefusalAlerts decides: one alert per address, for its cause with the
// most refusals. A cause raises it at cirun.TokenRefusalBurst refusals of its
// period with the last one within cirun.TokenRefusalWindow, and holds it
// until signedRefusalQuiet has passed without one. A shared service raises
// nothing: anybody can send its signed tokens.
func signedRefusalAlerts(records []cirun.UnverifiedRefusal, configs []cirun.TrustConfig, firing map[shared.ID]bool, now time.Time) []cirun.Alert {
	worst := map[string]cirun.UnverifiedRefusal{}
	var order []string
	for _, r := range records {
		if r.Reason != UnverifiedNotVerified || !VerifyCauseSigned(r.Cause) || r.Issuer == "" || cirun.SharedIssuer(r.Issuer) ||
			r.Count < cirun.TokenRefusalBurst {
			continue
		}
		within := cirun.TokenRefusalWindow
		if firing[refusedAddressSubject(r.Issuer)] {
			within = signedRefusalQuiet
		}
		if r.LastSeen.Before(now.Add(-within)) {
			continue
		}
		w, seen := worst[r.Issuer]
		if !seen {
			order = append(order, r.Issuer)
		}
		if !seen || r.Count > w.Count {
			worst[r.Issuer] = r
		}
	}
	var out []cirun.Alert
	for _, issuer := range order {
		r := worst[issuer]
		s := signedRefusal{Host: cirun.IssuerHost(issuer), Cause: r.Cause, Count: r.Count, Since: r.FirstSeen}
		for i := range configs {
			if c := &configs[i]; c.Enabled && strings.TrimRight(c.Issuer, "/") == issuer {
				s.Names = append(s.Names, cirun.SanitizeLabel(c.Name, 80))
				s.ConfigID = c.ID.String()
			}
		}
		if len(s.Names) == 0 {
			continue // no enabled connection uses the address any more
		}
		if len(s.Names) > 1 {
			s.ConfigID = ""
		}
		out = append(out, cirun.Alert{Kind: cirun.AlertTokenRefusals, SubjectID: refusedAddressSubject(issuer),
			Detail: map[string]any{signedRefusalKey: s}})
	}
	return out
}
