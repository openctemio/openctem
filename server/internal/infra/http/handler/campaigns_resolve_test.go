package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// One address for every campaign: GET /campaigns/{id} answers the kind of an id
// the caller may read, and one identical 404 for every other case.

const (
	resolveTestID   = "11111111-1111-4111-8111-111111111111"
	resolveFixID    = "22222222-2222-4222-8222-222222222222"
	resolveHiddenID = "33333333-3333-4333-8333-333333333333" // exists, caller may not see it
	resolveOtherOrg = "44444444-4444-4444-8444-444444444444" // another organization's
)

type fakeCampaignNames struct{ names map[string]string }

func (f fakeCampaignNames) name(id string) (string, error) {
	if n, ok := f.names[id]; ok {
		return n, nil
	}
	return "", shared.ErrNotFound
}

type fakeTestNames struct{ fakeCampaignNames }

func (f fakeTestNames) TestCampaignName(_ context.Context, _, id, _ string, _ bool) (string, error) {
	return f.name(id)
}

type fakeFixNames struct{ fakeCampaignNames }

func (f fakeFixNames) FixCampaignName(_ context.Context, _, id string) (string, error) {
	return f.name(id)
}

func resolveCall(t *testing.T, h *CampaignsHandler, id string, perms ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/campaigns/"+id, nil)
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", id)
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rc)
	ctx = context.WithValue(ctx, middleware.TenantIDKey, "55555555-5555-4555-8555-555555555555")
	ctx = context.WithValue(ctx, middleware.UserIDKey, "66666666-6666-4666-8666-666666666666")
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	w := httptest.NewRecorder()
	h.Resolve(w, r.WithContext(ctx))
	return w
}

func newResolveHandler(off ...string) *CampaignsHandler {
	gate := fakeModuleGate{off: map[string]map[string]bool{}}
	for _, m := range off {
		if gate.off["55555555-5555-4555-8555-555555555555"] == nil {
			gate.off["55555555-5555-4555-8555-555555555555"] = map[string]bool{}
		}
		gate.off["55555555-5555-4555-8555-555555555555"][m] = true
	}
	return &CampaignsHandler{
		testNames: fakeTestNames{fakeCampaignNames{map[string]string{resolveTestID: "Q3 test"}}},
		fixNames:  fakeFixNames{fakeCampaignNames{map[string]string{resolveFixID: "Patch run"}}},
		modules:   gate,
		logger:    logger.NewNop(),
	}
}

var bothReads = []string{permission.PentestCampaignsRead.String(), permission.RemediationRead.String()}

func TestResolveCampaign_AnswersTheKindOfAReadableId(t *testing.T) {
	h := newResolveHandler()
	for id, want := range map[string]string{resolveTestID: "test", resolveFixID: "fix"} {
		w := resolveCall(t, h, id, bothReads...)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d, body %s", id, w.Code, w.Body)
		}
		var got struct{ Kind, ID, Name string }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Kind != want || got.ID != id || got.Name == "" {
			t.Errorf("%s: got %+v, want kind %s", id, got, want)
		}
	}
}

// The same status and body for an unknown id, another organization's id, a
// campaign the caller is not on, a malformed id, a kind the caller may not
// read and a kind whose module is off: nothing says which one it was.
func TestResolveCampaign_EveryRefusalIsTheSame404(t *testing.T) {
	type c struct {
		name  string
		h     *CampaignsHandler
		id    string
		perms []string
	}
	cases := []c{
		{"unknown id", newResolveHandler(), "77777777-7777-4777-8777-777777777777", bothReads},
		{"another organization", newResolveHandler(), resolveOtherOrg, bothReads},
		{"not on the team", newResolveHandler(), resolveHiddenID, bothReads},
		{"malformed id", newResolveHandler(), "not-an-id", bothReads},
		{"no permission for the kind", newResolveHandler(), resolveTestID, []string{permission.RemediationRead.String()}},
		{"no permission at all", newResolveHandler(), resolveFixID, nil},
		{"test module off", newResolveHandler("pentest"), resolveTestID, bothReads},
		{"fix module off", newResolveHandler("remediation"), resolveFixID, bothReads},
	}
	ref := resolveCall(t, cases[0].h, cases[0].id, cases[0].perms...)
	if ref.Code != http.StatusNotFound {
		t.Fatalf("unknown id: status %d, want 404", ref.Code)
	}
	for _, tc := range cases {
		w := resolveCall(t, tc.h, tc.id, tc.perms...)
		if w.Code != http.StatusNotFound || w.Body.String() != ref.Body.String() {
			t.Errorf("%s: %d %s, want the same as an unknown id: %d %s", tc.name, w.Code, w.Body, ref.Code, ref.Body)
		}
	}
}
