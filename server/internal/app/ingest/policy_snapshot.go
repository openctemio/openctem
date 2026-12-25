package ingest

// Versioned per-tenant policy snapshots (docs/rfcs/RFC-122-ingest-receipts.md,
// "Dispositions").
//
// Every write to a policy table ingest applies (suppression rules, scope
// exclusions) bumps the tenant's ingest_policy_versions row in the same
// statement (trigger). Ingest reads the version (one indexed row) and reuses
// its in-memory snapshot of the policies while the version is unchanged.
// The snapshot is loaded before anything is written: a snapshot that cannot
// load fails the ingest, which the worker retries. Ingest never proceeds
// without its policies (the suppression lookup used to fail open). Rules
// whose time runs out while cached stop matching on their own
// (suppression.Rule.Matches re-checks expiry).

import (
	"context"
	"fmt"
	"sync"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourceretire"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
)

// RetiredSourceReader reads the sources a tenant stopped using
// (postgres.SourceRetirementRepository); a write to them bumps the policy
// version.
type RetiredSourceReader interface {
	Live(ctx context.Context, tenantID shared.ID) ([]sourceretire.Selector, error)
}

// SetRetiredSources makes ingest refuse the reports of retired sources.
func (s *Service) SetRetiredSources(r RetiredSourceReader) { s.retiredSources = r }

// PolicyVersionReader reads a tenant's ingest policy version
// (postgres.IngestPolicyVersions); 0 when no policy was ever written.
type PolicyVersionReader interface {
	PolicyVersion(ctx context.Context, tenantID shared.ID) (int64, error)
}

// PolicySnapshot is the policies one ingest applies, at one version.
type PolicySnapshot struct {
	Version     int64
	Suppression []*suppression.Rule
	// Retired: the sources the tenant stopped using; their reports are
	// refused (counted on the receipt as source_retired).
	Retired []sourceretire.Selector
	// needs: how many people the exceptions need today, read with this ingest
	// (the levels are the organization's settings, not versioned here); nil
	// when there are no active rules or no approval policy.
	needs *approvalpolicy.RuleNeeds
	// loaded: the suppression rules were read (a checker is wired).
	loaded bool
}

// maxPolicySnapshots bounds the cached snapshots (one per tenant).
const maxPolicySnapshots = 10_000

type policyCache struct {
	mu sync.Mutex
	m  map[shared.ID]*PolicySnapshot
}

// SetPolicyVersions enables the snapshot cache: without it the policies are
// read on every ingest (still before anything is written).
func (s *Service) SetPolicyVersions(r PolicyVersionReader) { s.policyVersions = r }

// loadPolicySnapshot returns the policies this ingest applies: the tenant's
// snapshot, and the organization's approval levels as they are now when it has
// active exceptions. An error means ingest must not proceed.
func (s *Service) loadPolicySnapshot(ctx context.Context, tenantID shared.ID) (*PolicySnapshot, error) {
	snap, err := s.cachedPolicySnapshot(ctx, tenantID)
	if err != nil || len(snap.Suppression) == 0 {
		return snap, err
	}
	needs, err := exceptionNeeds(ctx, s.findingProcessor.suppressionChecker, tenantID)
	if err != nil {
		return nil, err
	}
	// The cached snapshot is shared: this ingest gets its own copy.
	own := *snap
	own.needs = needs
	return &own, nil
}

// cachedPolicySnapshot returns the tenant's policy snapshot, from the cache
// while its version is current.
func (s *Service) cachedPolicySnapshot(ctx context.Context, tenantID shared.ID) (*PolicySnapshot, error) {
	var version int64
	if s.policyVersions != nil {
		v, err := s.policyVersions.PolicyVersion(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("read the ingest policy version: %w", err)
		}
		version = v
		s.policies.mu.Lock()
		cached := s.policies.m[tenantID]
		s.policies.mu.Unlock()
		if cached != nil && cached.Version == version {
			return cached, nil
		}
	}
	snap := &PolicySnapshot{Version: version}
	if checker := s.findingProcessor.suppressionChecker; checker != nil {
		rules, err := checker.ListActiveRules(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("load the suppression rules: %w", err)
		}
		snap.Suppression, snap.loaded = rules, true
	}
	if s.retiredSources != nil {
		retired, err := s.retiredSources.Live(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("load the retired sources: %w", err)
		}
		snap.Retired = retired
	}
	if s.policyVersions != nil {
		s.policies.mu.Lock()
		if s.policies.m == nil || len(s.policies.m) >= maxPolicySnapshots {
			s.policies.m = map[shared.ID]*PolicySnapshot{}
		}
		s.policies.m[tenantID] = snap
		s.policies.mu.Unlock()
	}
	return snap, nil
}

// retiredSource reports whether a report comes from a source the tenant
// stopped using.
func (p *PolicySnapshot) retiredSource(r sourceretire.Report) bool {
	if p == nil {
		return false
	}
	for _, sel := range p.Retired {
		if sel.Matches(r) {
			return true
		}
	}
	return false
}
