package unit

// My work asks for its list with its own copy of the view params when the
// quick views cannot be read. That copy is a file of the web console; this
// holds it to the server's definitions, so the two cannot drift.

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestMyWorkFallbackParamsMatchTheQuickViews(t *testing.T) {
	raw, err := os.ReadFile("../../../web/src/features/my-work/lib/fallback-view-params.json")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	// With informational findings included: the fallback filters none out.
	server := map[string]string{}
	for _, v := range vulnerability.FindingQuickViews(true) {
		server[v.Key] = v.Params
	}
	keys := []string{
		vulnerability.QuickViewMyQueue, vulnerability.QuickViewMyTeam,
		vulnerability.QuickViewMyDueSoon, vulnerability.QuickViewMyAcceptedExpiring,
	}
	if len(got) != len(keys) {
		t.Fatalf("fallback has %d views, want %v", len(got), keys)
	}
	for _, k := range keys {
		if got[k] != server[k] {
			t.Errorf("%s: fallback %q, server %q", k, got[k], server[k])
		}
	}
}
