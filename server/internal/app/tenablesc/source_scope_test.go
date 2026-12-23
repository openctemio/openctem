package tenablesc

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseFeatures(t *testing.T) {
	assert.Equal(t, []string{"host_checks", "scope"}, parseFeatures([]any{"scope", "host_checks", "later", 4}))
	assert.Empty(t, parseFeatures(nil))
	assert.Empty(t, parseFeatures("scope"))
}

// A connector replaced by an older release refuses what it does not know;
// the next job must not ask again, or no sync would ever succeed.
func TestRefusesFeatures(t *testing.T) {
	for msg, want := range map[string]bool{
		`tenable.sc connector refused the job: unknown include "scope"`:                       true,
		`tenable.sc connector refused the job: payload: json: unknown field "host_checks"`:    true,
		`tenable.sc connector refused the job: none of the requested repositories is allowed`: false,
		`tenable.sc sync of "sc": tenable.sc rejected the API keys`:                           false,
	} {
		assert.Equal(t, want, refusesFeatures(msg), msg)
	}
}

func TestSyncInclude(t *testing.T) {
	st := SyncState{Features: []string{FeatureHostChecks, FeatureScope}}
	base := []string{"hosts", "vulns", "mitigated", "plugins"}
	assert.Equal(t, base, (&Service{}).syncInclude(SyncState{}))
	assert.Equal(t, append(append([]string{}, base...), "host_checks"), (&Service{}).syncInclude(st), "no store: the scope is not asked for")
}
