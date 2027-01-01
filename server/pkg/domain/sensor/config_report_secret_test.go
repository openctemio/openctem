package sensor

import (
	"strings"
	"testing"
)

// A check's free text is the sensor's: what looks like a secret is masked
// before it is stored, also when the cap would cut it.
func TestSanitizeConfigReport_MasksSecretsInCheckText(t *testing.T) {
	const secret = "Zq9-canary-4f7a1c"
	raw := []byte(`{"schema":1,"observed_at":"2026-10-05T10:00:00Z","checks":[{"id":"platform.tls","status":"warn","severity":"low",
		"code":"x","summary":"login failed, password=` + secret + `",
		"excerpt":"Authorization: Bearer ` + secret + `"},
		{"id":"platform.reach","status":"warn","severity":"low","code":"x",
		"summary":"` + strings.Repeat("a ", 140) + `token=` + secret + `"}]}`)
	rep, _, err := SanitizeConfigReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Checks) != 2 {
		t.Fatalf("checks %+v", rep.Checks)
	}
	for _, c := range rep.Checks {
		if strings.Contains(c.Summary+c.Excerpt, secret[:6]) {
			t.Fatalf("secret kept: %q %q", c.Summary, c.Excerpt)
		}
	}
	if !strings.Contains(rep.Checks[0].Summary+rep.Checks[1].Summary, "login failed") {
		t.Fatalf("text lost: %+v", rep.Checks)
	}
}
