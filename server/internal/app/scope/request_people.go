package scope

import (
	"context"
	"sync"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Which assets a person sees is read once per request, however many entries,
// answers and notices ask for it. A context without the memo reads each time.

type peopleKey struct{}

type personKey struct{ tenant, user shared.ID }

type requestPeople struct {
	mu  sync.Mutex
	got map[personKey]*requesterScope
}

// WithRequestPeople returns a context that remembers the data scopes read
// with it. It must not outlive one request.
func WithRequestPeople(ctx context.Context) context.Context {
	if _, ok := ctx.Value(peopleKey{}).(*requestPeople); ok {
		return ctx
	}
	return context.WithValue(ctx, peopleKey{}, &requestPeople{got: map[personKey]*requesterScope{}})
}

func personScope(ctx context.Context, people personScopes, tenantID, userID shared.ID) (*shared.DataScope, error) {
	m, ok := ctx.Value(peopleKey{}).(*requestPeople)
	if !ok {
		return people.ForUser(ctx, tenantID, userID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := personKey{tenantID, userID}
	if r, ok := m.got[k]; ok {
		return r.ds, r.err
	}
	r := &requesterScope{}
	r.ds, r.err = people.ForUser(ctx, tenantID, userID)
	m.got[k] = r
	return r.ds, r.err
}
