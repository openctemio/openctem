package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	explorationapp "github.com/openctemio/openctem/server/internal/app/exploration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func distinctIDs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = shared.NewID().String()
	}
	return out
}

func idsJSON(field string, ids []string) string {
	b, _ := json.Marshal(map[string][]string{field: ids})
	return string(b)
}

// assertTooManyIDs checks the standard error shape of an id list over its
// ceiling: 400, code TOO_MANY_IDS, the ceiling in the message and params.
func assertTooManyIDs(t *testing.T, rec *httptest.ResponseRecorder, limit int) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details struct {
			Params map[string]string `json:"params"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	n := strconv.Itoa(limit)
	if body.Code != string(apierror.CodeTooManyIDs) {
		t.Fatalf("code = %q, want TOO_MANY_IDS", body.Code)
	}
	if !strings.Contains(body.Message, n) || body.Details.Params["max"] != n {
		t.Fatalf("the answer must name the ceiling %s: %+v", n, body)
	}
}

func TestRequestIDs(t *testing.T) {
	a, b := shared.NewID().String(), shared.NewID().String()
	cases := []struct {
		name  string
		in    []string
		limit int
		want  []string
		ok    bool
	}{
		{"nil stays nil", nil, 3, nil, true},
		{"empty stays empty", []string{}, 3, []string{}, true},
		{"duplicates removed, order kept", []string{b, a, b, a}, 4, []string{b, a}, true},
		{"trimmed and blanks dropped", []string{" " + a + " ", "", "  ", a}, 4, []string{a}, true},
		{"at the limit", []string{a, b, "c"}, 3, []string{a, b, "c"}, true},
		{"over the limit", []string{a, b, "c", "d"}, 3, nil, false},
		{"over the limit even when duplicates", []string{a, a, a, a}, 3, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			got := c.in
			ok := requestIDs(rec, "ids", &got, c.limit)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				assertTooManyIDs(t, rec, c.limit)
				return
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("nothing is written on success, got %s", rec.Body.String())
			}
			if (got == nil) != (c.want == nil) || len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
		})
	}
}

func TestQueryIDs(t *testing.T) {
	a, b := shared.NewID().String(), shared.NewID().String()
	for _, c := range []struct {
		query string
		want  int
		ok    bool
	}{
		{"", 0, true},
		{"?finding_ids=", 0, true},
		{"?finding_ids=" + a + "," + b + "," + a, 2, true},
		{"?finding_ids=" + strings.Join(distinctIDs(3), ","), 3, true},
		{"?finding_ids=" + strings.Join(distinctIDs(4), ","), 0, false},
	} {
		rec := httptest.NewRecorder()
		ids, ok := queryIDs(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/x"+c.query, nil), "finding_ids", 3)
		if ok != c.ok || len(ids) != c.want {
			t.Fatalf("%q: got %d ids ok=%v, want %d ok=%v", c.query, len(ids), ok, c.want, c.ok)
		}
		if !ok {
			assertTooManyIDs(t, rec, 3)
		}
	}
}

// A bulk attribution decision takes up to its ceiling of assets; one more is
// refused before the service runs, and duplicates reach the service once.
func TestEASMHandler_Decide_IDListCeiling(t *testing.T) {
	tenant := shared.NewID()
	limit := easmapp.MaxDecisionBatch

	t.Run("at the limit passes", func(t *testing.T) {
		rv := &fakeReviewer{res: &easmapp.DecisionResult{}}
		h := NewEASMHandler(nil, logger.NewNop()).SetReview(rv, nil)
		ids := distinctIDs(limit)
		rec := httptest.NewRecorder()
		h.Decide(rec, easmRequest(http.MethodPost, "/api/v1/easm/candidates/decisions",
			`{"asset_ids":`+jsonOf(ids)+`,"state":"confirmed"}`, tenant))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		if len(rv.ids) != limit {
			t.Fatalf("service got %d ids, want %d", len(rv.ids), limit)
		}
	})

	t.Run("duplicates reach the service once", func(t *testing.T) {
		rv := &fakeReviewer{res: &easmapp.DecisionResult{}}
		h := NewEASMHandler(nil, logger.NewNop()).SetReview(rv, nil)
		a := shared.NewID().String()
		rec := httptest.NewRecorder()
		h.Decide(rec, easmRequest(http.MethodPost, "/api/v1/easm/candidates/decisions",
			`{"asset_ids":["`+a+`","`+a+`"],"state":"confirmed"}`, tenant))
		if rec.Code != http.StatusOK || len(rv.ids) != 1 {
			t.Fatalf("status %d, ids %v", rec.Code, rv.ids)
		}
	})

	t.Run("over the limit is a 400", func(t *testing.T) {
		rv := &fakeReviewer{res: &easmapp.DecisionResult{}}
		h := NewEASMHandler(nil, logger.NewNop()).SetReview(rv, nil)
		rec := httptest.NewRecorder()
		h.Decide(rec, easmRequest(http.MethodPost, "/api/v1/easm/candidates/decisions",
			`{"asset_ids":`+jsonOf(distinctIDs(limit+1))+`,"state":"confirmed"}`, tenant))
		assertTooManyIDs(t, rec, limit)
		if rv.ids != nil {
			t.Fatal("the service must not run for a refused request")
		}
	})
}

// Bulk lead acts take up to explorationapp.MaxBulk ids.
func TestExplorationLeadBulk_IDListCeiling(t *testing.T) {
	h := NewExplorationLeadHandler(nil, logger.NewNop())
	run := func(ids []string) (*httptest.ResponseRecorder, []string) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/exploration/leads/bulk", strings.NewReader(idsJSON("ids", ids)))
		req = req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, shared.NewID().String()))
		rec := httptest.NewRecorder()
		var got []string
		h.bulk(rec, req, func(_ context.Context, _ shared.ID, _ explorationapp.Person, r LeadBulkRequest) ([]explorationapp.BulkResult, error) {
			got = r.IDs
			return []explorationapp.BulkResult{}, nil
		})
		return rec, got
	}

	rec, got := run(distinctIDs(explorationapp.MaxBulk))
	if rec.Code != http.StatusOK || len(got) != explorationapp.MaxBulk {
		t.Fatalf("at the limit: status %d, %d ids: %s", rec.Code, len(got), rec.Body.String())
	}

	rec, got = run(distinctIDs(explorationapp.MaxBulk + 1))
	assertTooManyIDs(t, rec, explorationapp.MaxBulk)
	if got != nil {
		t.Fatal("the act must not run for a refused request")
	}
}

// The link routes refuse an over-long list before they reach the database:
// the handlers are built with a nil database, so reaching it would panic.
func TestLinkRoutes_OverLimitRefusedBeforeDatabase(t *testing.T) {
	withID := func(r *http.Request) *http.Request {
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", shared.NewID().String())
		ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rc)
		return r.WithContext(context.WithValue(ctx, middleware.TenantIDKey, shared.NewID().String()))
	}
	controls := newControlHandlerNoDB()
	cycles := NewCTEMCycleHandler(nil, nil, logger.NewNop())
	for _, c := range []struct {
		name   string
		field  string
		limit  int
		handle http.HandlerFunc
	}{
		{"control assets", "asset_ids", maxBulkRequestIDs, controls.LinkAssets},
		{"control findings", "finding_ids", maxBulkRequestIDs, controls.LinkFindings},
		{"cycle profiles", "profile_ids", maxSettingRequestIDs, cycles.LinkProfile},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c.handle(rec, withID(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(idsJSON(c.field, distinctIDs(c.limit+1))))))
			assertTooManyIDs(t, rec, c.limit)
		})
	}
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestRequestOrderedIDs(t *testing.T) {
	a, b := shared.NewID().String(), shared.NewID().String()
	rec := httptest.NewRecorder()
	got := []string{a, b}
	if !requestOrderedIDs(rec, "ids", &got, 3) || len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("distinct ids = %v, written %s", got, rec.Body.String())
	}
	for _, in := range [][]string{{a, a}, {a, b, " " + a + " "}} {
		rec := httptest.NewRecorder()
		l := in
		if requestOrderedIDs(rec, "ids", &l, 5) || rec.Code != http.StatusBadRequest {
			t.Errorf("repeat %v: code %d, want refused with 400", in, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	over := []string{a, b, "c", "d"}
	if requestOrderedIDs(rec, "ids", &over, 3) {
		t.Fatal("over the limit must be refused")
	}
	assertTooManyIDs(t, rec, 3)
}

// An order is not a set: a repeated id in a reorder is refused with 400
// before the service runs (the handler is built with no service, so reaching
// it would panic).
func TestReorderRoutes_RepeatedIDRefused(t *testing.T) {
	a := shared.NewID().String()
	h := &UserDashboardHandler{}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/api/v1/organization/dashboards/order",
		strings.NewReader(idsJSON("ids", []string{a, a})))
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, shared.NewID().String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, shared.NewID().String())
	rec := httptest.NewRecorder()
	h.ReorderOrg(rec, req.WithContext(ctx))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("repeated dashboard id = %d %s, want 400", rec.Code, rec.Body.String())
	}
}
