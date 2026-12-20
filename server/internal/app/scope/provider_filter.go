package scope

// The shared provider filter of the scope entry list: which entries sit on
// a provider's shared addresses (published front-end ranges), whatever their
// status, so a person can select them all and act on them at once.
// Tenant-scoped reads only.

import (
	"context"
	"fmt"
	"sort"
	"strings"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// maxProviderScan bounds the entries the provider filter reads.
const maxProviderScan = 20000

// ProviderCount is one provider with entries on its shared addresses.
type ProviderCount struct {
	Provider string
	// Class: the kind of shared front end (cdn, cloud, saas, ...).
	Class   string
	Entries int
}

// providerEntriesAll reads every entry of the tenant (every status), page by
// page, and keeps those on a provider's shared addresses. Program entries are
// another organization's scope and never listed.
func (s *Service) providerEntriesAll(ctx context.Context, tenantID string) ([]providerEntry, error) {
	if _, err := shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	const size = 100
	var out []providerEntry
	read := 0
	for page := 1; read < maxProviderScan; page++ {
		res, err := s.targetRepo.List(ctx, scopedom.TargetFilter{TenantID: &tenantID}, pagination.New(page, size))
		if err != nil {
			return nil, fmt.Errorf("list scope targets: %w", err)
		}
		read += len(res.Data)
		for _, t := range res.Data {
			if t == nil || t.ProgramID() != nil || t.IsProgramEntry() {
				continue
			}
			if r, ok := scopedom.SharedProviderEntry(t.TargetType(), t.Pattern()); ok {
				out = append(out, providerEntry{t: t, r: r})
			}
		}
		if len(res.Data) < size || (res.Total > 0 && int64(read) >= res.Total) {
			break
		}
	}
	return out, nil
}

// ProviderEntryIDs are the ids of the tenant's entries on this provider's
// shared addresses (nil when there are none).
func (s *Service) ProviderEntryIDs(ctx context.Context, tenantID, provider string) ([]string, error) {
	provider = strings.TrimSpace(provider)
	all, err := s.providerEntriesAll(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range all {
		if e.r.Provider == provider {
			ids = append(ids, e.t.ID().String())
		}
	}
	return ids, nil
}

// ProviderCounts lists the providers whose shared addresses the tenant's
// entries name, with how many entries each, by name.
func (s *Service) ProviderCounts(ctx context.Context, tenantID string) ([]ProviderCount, error) {
	all, err := s.providerEntriesAll(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	by := map[string]*ProviderCount{}
	for _, e := range all {
		c := by[e.r.Provider]
		if c == nil {
			c = &ProviderCount{Provider: e.r.Provider, Class: string(e.r.Class)}
			by[e.r.Provider] = c
		}
		c.Entries++
	}
	out := make([]ProviderCount, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Provider < out[j].Provider })
	return out, nil
}
