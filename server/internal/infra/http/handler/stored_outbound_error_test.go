package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	cs "github.com/openctemio/openctem/server/pkg/domain/contentsource"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// A failure text stored before fixed words were used reads as "could not
// connect": never the dialed address, the guard's refusal or the resolver's
// answer. A refused name and a missing name read alike. Fixed sentences stay.
func TestStoredOutboundError(t *testing.T) {
	unreachable := httpsec.OutboundMessage(httpsec.OutboundUnreachable)
	for in, want := range map[string]string{
		"fetch failed: Get \"https://git.example.com/r.git/info/refs\": dial tcp 198.51.100.23:443: connect: connection refused": unreachable,
		"the repository host is not allowed: host resolves to a blocked address":                                                 unreachable,
		"the repository host is not allowed: host does not resolve":                                                              unreachable,
		"fetch: Get \"https://scope.example.com\": ssrf guard: host resolves to a blocked address":                               unreachable,
		"fetch failed: the ref was not found in the repository":                                                                  "fetch failed: the ref was not found in the repository",
		"the program scope source is gone":                                                                                       "the program scope source is gone",
		"":                                                                                                                       "",
	} {
		if got := storedOutboundError(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// The organization's own rule source shows an older stored failure in fixed
// words.
func TestContentSourceResponse_OwnSourceStoredErrorFixedWords(t *testing.T) {
	tenant := shared.NewID()
	now := time.Now()
	own := &cs.Source{
		ID: shared.NewID(), Scope: cs.ScopeTenant, TenantID: &tenant, Slug: "rules", Name: "Rules", Kind: cs.KindSemgrepRules,
		Origin: cs.OriginGit, URL: "https://git.example.com/acme/rules.git", Ref: "main", SyncIntervalMin: 60,
		LastSyncAt: &now, LastSyncStatus: cs.SyncFailed,
		LastSyncError: "fetch failed: Get \"https://git.example.com\": dial tcp 198.51.100.23:443: i/o timeout",
	}
	raw, _ := json.Marshal(toContentSourceResponse(own, tenant))
	body := string(raw)
	if strings.Contains(body, "198.51.100.23") || strings.Contains(body, "dial tcp") {
		t.Errorf("own source shows the stored cause: %s", body)
	}
	if !strings.Contains(body, "Could not connect") {
		t.Errorf("own source: %s", body)
	}
}
