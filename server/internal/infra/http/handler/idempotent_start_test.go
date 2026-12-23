package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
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
}
