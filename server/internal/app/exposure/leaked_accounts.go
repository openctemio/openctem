package exposure

// Leaked accounts in the exposure register. They are exposures of one kind
// with permissions of their own (findings:credentials:read and :write). The
// register gives them only to a caller who holds those, on every read and
// every write, so it is not a way around the leaked accounts page.

import (
	"context"
	"fmt"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// LeakedAccounts is what the caller may do with leaked accounts.
type LeakedAccounts struct {
	Read  bool
	Write bool
}

type leakedAccountsKey struct{}

// WithLeakedAccounts puts the caller's rights on leaked accounts in ctx. A
// context without them gives none.
func WithLeakedAccounts(ctx context.Context, a LeakedAccounts) context.Context {
	return context.WithValue(ctx, leakedAccountsKey{}, a)
}

func leakedAccounts(ctx context.Context) LeakedAccounts {
	a, _ := ctx.Value(leakedAccountsKey{}).(LeakedAccounts)
	return a
}

const noLeakedWrite = "you may not add or change leaked accounts"

// assertLeakedWrite refuses to add or change an exposure of this type when it
// is a leaked account and the caller does not hold the write right.
func assertLeakedWrite(ctx context.Context, t exposuredom.EventType) error {
	if t == exposuredom.EventTypeCredentialLeaked && !leakedAccounts(ctx).Write {
		return fmt.Errorf("%w: %s", shared.ErrForbidden, noLeakedWrite)
	}
	return nil
}

// assertExposureRead returns ErrNotFound unless the caller may see the
// exposure: its asset is in the caller's scope and, for a leaked account, the
// caller holds the read right. Both refusals look the same.
func (s *ExposureService) assertExposureRead(ctx context.Context, tenantID shared.ID, event *exposuredom.ExposureEvent) error {
	if event.IsLeakedCredential() && !leakedAccounts(ctx).Read {
		return shared.ErrNotFound
	}
	return s.assertExposureScope(ctx, tenantID, event)
}

// assertExposureWrite is assertExposureRead plus, for a leaked account, the
// write right.
func (s *ExposureService) assertExposureWrite(ctx context.Context, tenantID shared.ID, event *exposuredom.ExposureEvent) error {
	if err := s.assertExposureRead(ctx, tenantID, event); err != nil {
		return err
	}
	return assertLeakedWrite(ctx, event.EventType())
}

// withoutLeaked narrows a list or a count to what the caller may see.
func withoutLeaked(ctx context.Context, f exposuredom.Filter) exposuredom.Filter {
	if !leakedAccounts(ctx).Read {
		f.ExcludeEventTypes = []exposuredom.EventType{exposuredom.EventTypeCredentialLeaked}
	}
	return f
}

// itemsWithoutLeaked is withoutLeaked for a filter of the items view. The
// caller's spec is not modified.
func itemsWithoutLeaked(ctx context.Context, spec *filterspec.Spec) *filterspec.Spec {
	if spec == nil || leakedAccounts(ctx).Read {
		return spec
	}
	out := *spec
	not := &filterspec.Node{Leaf: &filterspec.Leaf{Field: "event_type", Op: filterspec.OpNotIn,
		Values: []any{exposuredom.EventTypeCredentialLeaked.String()}}}
	out.Root = not
	if spec.Root != nil {
		out.Root = &filterspec.Node{All: []*filterspec.Node{not, spec.Root}}
	}
	return &out
}
