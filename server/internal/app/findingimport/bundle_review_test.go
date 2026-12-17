package findingimport

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type reviewSetting struct {
	review bool
	err    error
}

func (r reviewSetting) GetScopeSettings(context.Context, string) (*tenant.ScopeSettings, error) {
	if r.err != nil {
		return nil, r.err
	}
	return &tenant.ScopeSettings{ReviewBeforeInventory: r.review}, nil
}

// Hosts of a recon bundle that no scope entry covers follow "Review
// discovered assets first": off (the default) they are not held and their
// findings are not tagged candidate; on, or when the setting cannot be read,
// they are held and tagged. The scope verdict itself never changes: only a
// scope entry makes a host in_target.
func TestBundle_HostsOutsideScopeFollowTheReviewSetting(t *testing.T) {
	nuclei := `{"template-id":"t1","info":{"name":"N","severity":"high"},"host":"https://evil.net","matched-at":"https://evil.net/","type":"http"}` + "\n"
	for name, tc := range map[string]struct {
		setting  ScopeSettingsReader
		wantHeld bool
	}{
		"review off":  {reviewSetting{review: false}, false},
		"review on":   {reviewSetting{review: true}, true},
		"read failed": {reviewSetting{err: errors.New("db down")}, true},
		"not wired":   {nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			svc, ing, _ := newSvc(ingest.SourceResolveDryRun)
			svc.SetScopeCover(&coverNames{roots: []string{"example.com"}})
			if tc.setting != nil {
				svc.SetScopeSettings(tc.setting)
			}
			req := Request{TenantID: shared.NewID(), ReceiptID: shared.NewID(), SessionID: "s"}
			res := importBundle(t, svc, req, reconZip(t, "example.com", map[string]string{"nuclei_output/high_json.txt": nuclei}))
			if len(res) != 1 || res[0].Candidates == 0 {
				t.Fatalf("results %+v", res)
			}
			if res[0].CandidatesHeld != tc.wantHeld {
				t.Fatalf("held = %v, want %v", res[0].CandidatesHeld, tc.wantHeld)
			}
			if sc := scopeOf(t, ing.calls[0]); sc["evil.net"] != ingest.ImportScopeOutside {
				t.Fatalf("scope verdict %q, want outside_target whatever the setting", sc["evil.net"])
			}
			for _, f := range ing.calls[0].Report.Findings {
				if got := slices.Contains(f.Tags, TagCandidate); got != tc.wantHeld {
					t.Fatalf("finding tagged candidate = %v, want %v", got, tc.wantHeld)
				}
			}
		})
	}
}
