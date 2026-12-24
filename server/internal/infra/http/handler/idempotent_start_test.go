package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// memKeys is an in-memory idempotency.Store keyed by the whole scope.
type memKeys struct {
	mu   sync.Mutex
	recs map[idempotency.Scope]*idempotency.Record
	err  error
}

func newMemKeys() *memKeys { return &memKeys{recs: map[idempotency.Scope]*idempotency.Record{}} }

func (m *memKeys) Claim(_ context.Context, s idempotency.Scope, _ time.Duration) (*idempotency.Claim, *idempotency.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, nil, m.err
	}
	if rec, ok := m.recs[s]; ok {
		return nil, rec, nil
	}
	m.recs[s] = &idempotency.Record{State: idempotency.StatePending}
	return &idempotency.Claim{Scope: s, Token: shared.NewID()}, nil, nil
}

func (m *memKeys) Complete(_ context.Context, c *idempotency.Claim, fp string, status int, resp []byte, _ *shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs[c.Scope] = &idempotency.Record{State: idempotency.StateDone, RequestSHA256: fp, Status: status, Response: resp}
	return nil
}

func (m *memKeys) Release(_ context.Context, c *idempotency.Claim) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.recs, c.Scope)
	return nil
}

type startCall struct {
	tenant, user, key string
	body              string
}

// startFixture drives idempotentStart as a caller would: it counts the runs
// started and the re-checks made before a replay.
type startFixture struct {
	t                *testing.T
	store            *memKeys
	runs             int
	startErr         error
	recheckErr       error
	rechecks         int
	give             func(answer []byte) []byte // what the caller may see of an answer, nil for all
	given            []string                   // the answers give was asked about
	tenantA, tenantB string
	userA, userB     string
}

func newStartFixture(t *testing.T) *startFixture {
	return &startFixture{
		t: t, store: newMemKeys(),
		tenantA: shared.NewID().String(), tenantB: shared.NewID().String(),
		userA: shared.NewID().String(), userB: shared.NewID().String(),
	}
}

func (f *startFixture) call(c startCall, s idempotency.Store) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(f.t.Context(), http.MethodPost, "/api/v1/scans/x/trigger", nil)
	ctx := context.WithValue(r.Context(), middleware.TenantIDKey, c.tenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, c.user)
	r = r.WithContext(ctx)
	if c.key != "" {
		r.Header.Set(idempotency.Header, c.key)
	}
	w := httptest.NewRecorder()
	idempotentStart(w, r, s, logger.NewNop(), triggerScanRoute, []byte(c.body), func() (int, any, error) {
		if f.startErr != nil {
			return 0, nil, f.startErr
		}
		f.runs++
		return http.StatusCreated, map[string]int{"run": f.runs}, nil
	}, func([]byte) error {
		f.rechecks++
		return f.recheckErr
	}, func(status int, answer []byte) {
		f.given = append(f.given, string(answer))
		if f.give != nil {
			answer = f.give(answer)
		}
		giveAsIs(w)(status, answer)
	}, func(err error) {
		if errors.Is(err, shared.ErrValidation) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusConflict)
	})
	return w
}

// A double click on "Run now" or a client retry starts one run: the
// repeat with the same key and body gets the first answer back.
func TestIdempotentStart(t *testing.T) {
	t.Run("no key starts every time", func(t *testing.T) {
		f := newStartFixture(t)
		f.call(startCall{tenant: f.tenantA, user: f.userA}, f.store)
		f.call(startCall{tenant: f.tenantA, user: f.userA}, f.store)
		if f.runs != 2 {
			t.Fatalf("runs without a key = %d, want 2", f.runs)
		}
	})

	t.Run("replay returns the first answer and starts nothing", func(t *testing.T) {
		f := newStartFixture(t)
		first := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k1", body: "a"}, f.store)
		again := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k1", body: "a"}, f.store)
		if f.runs != 1 || first.Code != http.StatusCreated || again.Code != http.StatusCreated ||
			again.Header().Get("Idempotent-Replayed") != "true" || again.Body.String() != first.Body.String() {
			t.Fatalf("repeat: runs %d, codes %d/%d, replayed %q, bodies %q / %q",
				f.runs, first.Code, again.Code, again.Header().Get("Idempotent-Replayed"), first.Body.String(), again.Body.String())
		}
	})

	t.Run("a reused key with another body is 422", func(t *testing.T) {
		f := newStartFixture(t)
		f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k1", body: "a"}, f.store)
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k1", body: "b"}, f.store); w.Code != http.StatusUnprocessableEntity || f.runs != 1 {
			t.Fatalf("reused key: %d, runs %d", w.Code, f.runs)
		}
	})

	t.Run("another member runs again", func(t *testing.T) {
		f := newStartFixture(t)
		f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k1", body: "a"}, f.store)
		w := f.call(startCall{tenant: f.tenantA, user: f.userB, key: "k1", body: "a"}, f.store)
		if f.runs != 2 || w.Header().Get("Idempotent-Replayed") != "" {
			t.Fatalf("another member: runs %d, replayed %q", f.runs, w.Header().Get("Idempotent-Replayed"))
		}
	})

	t.Run("another organization runs again", func(t *testing.T) {
		f := newStartFixture(t)
		f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k1", body: "a"}, f.store)
		w := f.call(startCall{tenant: f.tenantB, user: f.userA, key: "k1", body: "a"}, f.store)
		if f.runs != 2 || w.Header().Get("Idempotent-Replayed") != "" {
			t.Fatalf("another organization: runs %d, replayed %q", f.runs, w.Header().Get("Idempotent-Replayed"))
		}
	})

	t.Run("a refused start frees the key", func(t *testing.T) {
		f := newStartFixture(t)
		f.startErr = errors.New("refused")
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k2", body: "a"}, f.store); w.Code != http.StatusConflict {
			t.Fatalf("refused start answered %d", w.Code)
		}
		f.startErr = nil
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k2", body: "a"}, f.store); w.Code != http.StatusCreated || f.runs != 1 {
			t.Fatalf("retry after a refusal: %d, runs %d", w.Code, f.runs)
		}
	})

	t.Run("a key in flight is 409", func(t *testing.T) {
		f := newStartFixture(t)
		pending, _ := idempotency.NewScope(shared.MustIDFromString(f.tenantA), "user:"+f.userA, triggerScanRoute, "k3")
		f.store.recs[pending] = &idempotency.Record{State: idempotency.StatePending}
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k3", body: "a"}, f.store); w.Code != http.StatusConflict || f.runs != 0 {
			t.Fatalf("key in flight: %d, runs %d", w.Code, f.runs)
		}
	})

	t.Run("a bad key is 400", func(t *testing.T) {
		f := newStartFixture(t)
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "bad key", body: "a"}, f.store); w.Code != http.StatusBadRequest || f.runs != 0 {
			t.Fatalf("invalid key: %d, runs %d", w.Code, f.runs)
		}
	})

	t.Run("a key with no store is 503", func(t *testing.T) {
		f := newStartFixture(t)
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k4", body: "a"}, nil); w.Code != http.StatusServiceUnavailable || f.runs != 0 {
			t.Fatalf("no store: %d, runs %d", w.Code, f.runs)
		}
	})

	t.Run("a key with the store down is 503", func(t *testing.T) {
		f := newStartFixture(t)
		f.store.err = errors.New("db down")
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k5", body: "a"}, f.store); w.Code != http.StatusServiceUnavailable || f.runs != 0 {
			t.Fatalf("store down: %d, runs %d", w.Code, f.runs)
		}
	})

	// R9: the key store matters only to a request that carries the header.
	t.Run("no key and the store down still starts", func(t *testing.T) {
		f := newStartFixture(t)
		f.store.err = errors.New("db down")
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA}, f.store); w.Code != http.StatusCreated || f.runs != 1 {
			t.Fatalf("no header, store down: %d, runs %d", w.Code, f.runs)
		}
		if w := f.call(startCall{tenant: f.tenantA, user: f.userA}, nil); w.Code != http.StatusCreated || f.runs != 2 {
			t.Fatalf("no header, no store: %d, runs %d", w.Code, f.runs)
		}
	})

	// R8: a replay is allowed only while the caller may still start the run.
	t.Run("a replay refused by the re-check returns the refusal, not the stored answer", func(t *testing.T) {
		f := newStartFixture(t)
		first := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k6", body: "a"}, f.store)
		f.recheckErr = shared.ErrValidation // the caller lost the run's assets from their data scope
		again := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k6", body: "a"}, f.store)
		if again.Code != http.StatusBadRequest || again.Header().Get("Idempotent-Replayed") != "" ||
			strings.Contains(again.Body.String(), first.Body.String()) || f.runs != 1 {
			t.Fatalf("replay after losing scope: %d, replayed %q, body %q, runs %d",
				again.Code, again.Header().Get("Idempotent-Replayed"), again.Body.String(), f.runs)
		}
	})

	t.Run("the re-check runs only on a replay", func(t *testing.T) {
		f := newStartFixture(t)
		f.recheckErr = shared.ErrValidation
		// A first request, no key, another body, another member or organization:
		// none is a replay, so none is re-checked (and none is blocked by it).
		f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k7", body: "a"}, f.store)
		f.call(startCall{tenant: f.tenantA, user: f.userA}, f.store)
		f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k7", body: "b"}, f.store)
		f.call(startCall{tenant: f.tenantA, user: f.userB, key: "k7", body: "a"}, f.store)
		w := f.call(startCall{tenant: f.tenantB, user: f.userA, key: "k7", body: "a"}, f.store)
		if f.rechecks != 0 || f.runs != 4 || w.Code != http.StatusCreated {
			t.Fatalf("rechecks %d, runs %d, last %d", f.rechecks, f.runs, w.Code)
		}
	})

	t.Run("a replay still allowed passes the re-check", func(t *testing.T) {
		f := newStartFixture(t)
		f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k8", body: "a"}, f.store)
		again := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k8", body: "a"}, f.store)
		if f.rechecks != 1 || again.Header().Get("Idempotent-Replayed") != "true" || f.runs != 1 {
			t.Fatalf("rechecks %d, replayed %q, runs %d", f.rechecks, again.Header().Get("Idempotent-Replayed"), f.runs)
		}
	})

	// The stored answer is complete; each request decides what is given out.
	t.Run("an answer is limited when it is given out, never when it is stored", func(t *testing.T) {
		f := newStartFixture(t)
		first := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k9", body: "a"}, f.store)
		f.give = func([]byte) []byte { return []byte(`{"run":"limited"}`) }
		limited := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k9", body: "a"}, f.store)
		if strings.TrimSpace(limited.Body.String()) != `{"run":"limited"}` || limited.Header().Get("Idempotent-Replayed") != "true" {
			t.Fatalf("limited replay: %s", limited.Body.String())
		}
		f.give = nil
		if again := f.call(startCall{tenant: f.tenantA, user: f.userA, key: "k9", body: "a"}, f.store); again.Body.String() != first.Body.String() {
			t.Fatalf("the limited answer was stored: %s", again.Body.String())
		}
		f.call(startCall{tenant: f.tenantA, user: f.userA}, f.store) // no key: asked too
		if f.runs != 2 || len(f.given) != 4 || f.given[0] != f.given[1] || f.given[1] != f.given[2] {
			t.Fatalf("runs %d, given %q", f.runs, f.given)
		}
	})
}

// A stored answer names nothing when the caller's data scope cannot be read,
// or when it is not a run.
func TestGiveRun_FailsClosed(t *testing.T) {
	stored := `{"id":"r1","tenant_id":"not-an-id","status":"running","error_message":"about left.example.com",` +
		`"dispatch":{"resolved_targets":2,"excluded_targets":1,"excluded":[{"target":"left.example.com"}]}}`
	h := &ScanHandler{logger: logger.NewNop(), readerNames: NewReaderNames(noScope{}, nil)}
	for _, answer := range []string{stored, `{}`, `["left.example.com"]`} {
		w := httptest.NewRecorder()
		h.giveRun(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), http.StatusCreated, []byte(answer))
		if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "left.example.com") {
			t.Errorf("%s gave %d %s", answer, w.Code, w.Body.String())
		}
		if answer == stored && !strings.Contains(w.Body.String(), `"names_hidden":1`) {
			t.Errorf("does not say a name is left out: %s", w.Body.String())
		}
	}
}

// A rule that chooses assets names nothing either, in a scan, a run and the
// three places of an approval, when the data scope cannot be read.
func TestReaderNames_RuleFailsClosed(t *testing.T) {
	const rule = `{"v":1,"filter":{"any":[{"field":"tag","op":"in","value":["env:prod"]},{"field":"name","op":"in","value":["left.example.com"]}]}}`
	doc := func() map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(rule), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	n := NewReaderNames(noScope{}, nil)
	tenant := shared.NewID().String()

	sc := &ScanDetailResponse{Targets: []string{"left.example.com"}, AssetSelection: json.RawMessage(rule)}
	if err := n.forScans(t.Context(), tenant, sc); err == nil {
		t.Error("scan: a data scope that cannot be read is no limit")
	}
	sc.nameNothing()
	run := &RunResponse{ID: "r1", TenantID: tenant, Selection: &RunSelectionResponse{Rule: json.RawMessage(rule), Matched: 2}}
	w := httptest.NewRecorder()
	(&ScanHandler{logger: logger.NewNop(), readerNames: n}).writeRun(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), run)

	stored := scangov.Definition{AssetSelection: doc()}
	request := &ScanApprovalRequestResponse{Definition: stored, Changes: []scangov.Change{{Field: "asset_selection", Before: doc(), After: doc()}}}
	status := &ScanApprovalStatusResponse{Changes: []scangov.Change{{Field: "asset_selection", Before: nil, After: doc()}}}
	ctx := context.WithValue(t.Context(), middleware.TenantIDKey, tenant)
	(&ScanApprovalHandler{logger: logger.NewNop(), readerNames: n}).limitNames(httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), status, request)

	for where, v := range map[string]any{"scan": sc, "run": json.RawMessage(w.Body.Bytes()), "approval": request, "approval state": status} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "left.example.com") {
			t.Errorf("%s names an asset: %s", where, raw)
		}
		if where != "approval state" && (!strings.Contains(string(raw), `"value_hidden":true`) || !strings.Contains(string(raw), "env:prod")) {
			t.Errorf("%s does not keep the rest of the rule: %s", where, raw)
		}
	}
	if raw, _ := json.Marshal(stored); !strings.Contains(string(raw), "left.example.com") {
		t.Errorf("the stored definition was changed: %s", raw)
	}
}

// A rule built in Go, not read from the database, holds other types: the
// version as an int and values as a []string. It is limited the same way.
func TestReaderNames_RuleBuiltInGo(t *testing.T) {
	rule := func() map[string]any {
		return map[string]any{"v": 1, "filter": map[string]any{"any": []map[string]any{
			{"field": "tag", "op": "in", "value": []string{"env:prod"}},
			{"field": "name", "op": "in", "value": []string{"in.example.com"}},
			{"field": "domain", "op": "in", "value": []string{"in.example.com", "left.example.com"}},
		}}}
	}
	const want = `{"filter":{"any":[{"field":"tag","op":"in","value":["env:prod"]},{"field":"name","op":"in","value":["in.example.com"]},{"field":"domain","op":"in","value_hidden":true}]},"v":1}`
	n, _ := limitedNames(&fakeNames{in: []string{"in.example.com"}})
	stored := rule()
	request := &ScanApprovalRequestResponse{Definition: scangov.Definition{AssetSelection: stored}, Changes: []scangov.Change{{Field: "asset_selection", Before: rule(), After: rule()}}}
	status := &ScanApprovalStatusResponse{Changes: []scangov.Change{{Field: "asset_selection", Before: map[string]any(nil), After: rule()}}}
	if err := n.forApprovals(t.Context(), shared.NewID().String(), status, request); err != nil {
		t.Fatal(err)
	}
	for where, v := range map[string]any{"definition": request.Definition.AssetSelection, "before": request.Changes[0].Before,
		"after": request.Changes[0].After, "status": status.Changes[0].After} {
		if raw, err := json.Marshal(v); err != nil || string(raw) != want {
			t.Errorf("%s: %s, %v\nwant %s", where, raw, err, want)
		}
	}
	if status.Changes[0].Before != nil {
		t.Errorf("no rule before reads as %v", status.Changes[0].Before)
	}
	if raw, _ := json.Marshal(stored); !strings.Contains(string(raw), "left.example.com") {
		t.Errorf("the rule it was given was changed: %s", raw)
	}
}

// noScope cannot read a data scope.
type noScope struct{}

func (noScope) Resolve(context.Context, shared.ID) (*shared.DataScope, error) {
	return nil, errors.New("db down")
}
