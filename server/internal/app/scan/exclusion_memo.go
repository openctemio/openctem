package scan

// One read of the tenant's excluded addresses per trigger
// (docs/architecture/job-dispatch.md, "Creating a run's jobs"): the range
// gate and every job's exclusions (JobExclusions) of one trigger or one
// workflow step use the same set, instead of reading it again per job. The
// memo lives in the request's context only, belongs to one tenant, and is
// read again after exclusionMemoTTL, so a long-lived context never keeps an
// old set. The claim re-checks scope with the current rules either way.

import (
	"context"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// exclusionMemoTTL bounds how long one read is reused.
const exclusionMemoTTL = 30 * time.Second

type exclusionMemoKey struct{}

type exclusionMemo struct {
	mu       sync.Mutex
	tenantID shared.ID
	loadedAt time.Time
	set      ipset.Set
	loads    int // reads of the source, for tests

	derived *scope.DerivedAddresses
}

// WithExclusionMemo returns ctx in which the excluded addresses of
// tenantID are read at most once (per exclusionMemoTTL). A context that
// already has a memo for that tenant is returned as it is.
func WithExclusionMemo(ctx context.Context, tenantID shared.ID) context.Context {
	if m, ok := ctx.Value(exclusionMemoKey{}).(*exclusionMemo); ok && m.tenantID == tenantID {
		return ctx
	}
	return context.WithValue(ctx, exclusionMemoKey{}, &exclusionMemo{tenantID: tenantID})
}

// excludedAddressSet reads the tenant's excluded addresses, through the
// context's memo when it has one for this tenant. A failed read is never
// kept (fail closed: the caller refuses, and a retry reads again).
func excludedAddressSet(ctx context.Context, src ExclusionAddressSource, tenantID shared.ID) (ipset.Set, error) {
	m, ok := ctx.Value(exclusionMemoKey{}).(*exclusionMemo)
	if !ok || m.tenantID != tenantID {
		return src.ExcludedAddressSet(ctx, tenantID.String())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loads > 0 && time.Since(m.loadedAt) < exclusionMemoTTL {
		return m.set, nil
	}
	set, err := src.ExcludedAddressSet(ctx, tenantID.String())
	if err != nil {
		return ipset.Set{}, err
	}
	m.set, m.loadedAt = set, time.Now()
	m.loads++
	return set, nil
}

// derivedAddresses reads the addresses left out because an excluded name
// resolves to them, through the context's memo like excludedAddressSet. A
// failed read is never kept.
func derivedAddresses(ctx context.Context, src DerivedAddressSource, tenantID shared.ID) (*scope.DerivedAddresses, error) {
	m, ok := ctx.Value(exclusionMemoKey{}).(*exclusionMemo)
	if !ok || m.tenantID != tenantID {
		return src.DerivedAddresses(ctx, tenantID.String())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.derived.Fresh() { // counted from the read, also when it was shared
		return m.derived, nil
	}
	d, err := src.DerivedAddresses(ctx, tenantID.String())
	if err != nil {
		return nil, err
	}
	m.derived = d
	return d, nil
}
