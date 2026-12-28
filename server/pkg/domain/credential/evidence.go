package credential

import (
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DetailFingerprintsSeen lists the fingerprints of every secret a source has
// reported for this leak. It answers "is this password new?" when a leak is
// closed; it is never returned by a read.
const DetailFingerprintsSeen = "secret_fingerprints_seen"

// maxFingerprintsSeen bounds the list; the newest are kept.
const maxFingerprintsSeen = 100

func fingerprintsSeen(details map[string]any) []string {
	switch v := details[DetailFingerprintsSeen].(type) {
	case []string:
		return slices.Clone(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// SecretSeen reports whether the secret was reported for this leak before.
func (p *SecretProtector) SecretSeen(tenantID shared.ID, details map[string]any, secret string) bool {
	if stored, _ := details[DetailSecretFingerprint].(string); stored != "" {
		if stored == p.Fingerprint(tenantID, secret) {
			return true
		}
		// A row the start-up re-key could not move keeps the old recipe.
		if !HasTenantFingerprint(details) && stored == p.FingerprintV1(secret) {
			return true
		}
	}
	return slices.Contains(fingerprintsSeen(details), p.Fingerprint(tenantID, secret)) ||
		legacyPlaintext(details) == secret
}

// WithSecretSeen returns the seen list with secret added, and whether that
// changed it.
func (p *SecretProtector) WithSecretSeen(tenantID shared.ID, details map[string]any, secret string) ([]string, bool) {
	seen := fingerprintsSeen(details)
	fp := p.Fingerprint(tenantID, secret)
	if secret == "" || fp == "" || slices.Contains(seen, fp) {
		return seen, false
	}
	// The secret stored first was seen too.
	if stored, _ := details[DetailSecretFingerprint].(string); stored != "" && HasTenantFingerprint(details) &&
		stored != fp && !slices.Contains(seen, stored) {
		seen = append(seen, stored)
	}
	seen = append(seen, fp)
	if n := len(seen) - maxFingerprintsSeen; n > 0 {
		seen = seen[n:]
	}
	return seen, true
}

// leakDayLayout is the exact form of a leak date.
const leakDayLayout = "2006-01-02"

// LeakDay reads a leak date (YYYY-MM-DD, or a timestamp). A date that names
// only a year or a month, or lies in the future, says nothing exact: ok is
// false.
func LeakDay(s string, now time.Time) (day time.Time, ok bool) {
	s = strings.TrimSpace(s)
	t, err := time.Parse(leakDayLayout, s)
	if err != nil {
		if t, err = time.Parse(time.RFC3339, s); err != nil {
			return time.Time{}, false
		}
	}
	day = dayOf(t)
	// A source ahead of this server's time zone may be on the next day.
	if day.After(dayOf(now).AddDate(0, 0, 1)) {
		return time.Time{}, false
	}
	return day, true
}

// ValidLeakDate reports whether s is empty or a date an import may carry:
// YYYY, YYYY-MM, YYYY-MM-DD or a timestamp.
func ValidLeakDate(s string) bool {
	if s = strings.TrimSpace(s); s == "" {
		return true
	}
	for _, layout := range []string{"2006", "2006-01", leakDayLayout, time.RFC3339} {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

func dayOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// NewEvidence decides whether a report of a leak that was closed on closedAt
// proves something new, and says what in reason. details are the stored ones.
//
//   - A leak dated after the closing, with a date not reported before.
//   - A secret not reported before, unless its date shows that it leaked
//     before the closing. Without any date it counts: a password nobody has
//     looked at must not be hidden.
//
// The same record again is never new, whatever the source's rhythm.
func (p *SecretProtector) NewEvidence(tenantID shared.ID, details map[string]any, c *CredentialImport, closedAt, now time.Time) (reason string, isNew bool) {
	closed := dayOf(closedAt)
	leakDay, dated := LeakDay(c.DedupKey.BreachDate, now)
	if c.SecretValue != "" && !p.SecretSeen(tenantID, details, c.SecretValue) {
		if !dated && c.Source.DiscoveredAt != nil {
			leakDay, dated = dayOf(*c.Source.DiscoveredAt), true
		}
		if !dated {
			return "a password not seen before, leak date not given", true
		}
		if !leakDay.Before(closed) {
			return "a password not seen before, leaked on " + leakDay.Format(leakDayLayout), true
		}
		return "", false
	}
	stored, _ := details["breach_date"].(string)
	if dated && leakDay.After(closed) && strings.TrimSpace(stored) != strings.TrimSpace(c.DedupKey.BreachDate) {
		return "a newer leak, dated " + leakDay.Format(leakDayLayout), true
	}
	return "", false
}
