package cirun

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// policiesRepo answers the policies of a repository.
type policiesRepo struct {
	cirun.Repository
	ps []cirun.GatePolicy
}

func (r policiesRepo) GatePoliciesFor(context.Context, shared.ID, shared.ID) ([]cirun.GatePolicy, error) {
	return r.ps, nil
}

// builtinReader answers GateBuiltinEnforce and counts the reads.
type builtinReader struct {
	keeps  bool
	err    error
	reads  int
	tenant shared.ID
}

func (r *builtinReader) GateBuiltinEnforce(_ context.Context, tenantID shared.ID) (bool, error) {
	r.reads++
	r.tenant = tenantID
	return r.keeps, r.err
}

// The built-in mode of the effective policy: warn, enforce for the frozen set, enforce when the reader
// is missing or fails (never a silent switch to warn); a saved organization
// mode wins and the verdicts are then not read.
func TestResolveRepositoryPolicy_BuiltinMode(t *testing.T) {
	ctx := context.Background()
	tenant, repoID := shared.NewID(), shared.NewID()
	mode := func(ps []cirun.GatePolicy, r *builtinReader) string {
		t.Helper()
		s := &Service{repo: policiesRepo{ps: ps}, log: logger.NewNop(), now: time.Now}
		if r != nil {
			s.SetBuiltinVerdicts(r)
		}
		res, err := s.ResolveRepositoryPolicy(ctx, tenant, repoID)
		if err != nil {
			t.Fatal(err)
		}
		return res.Policy.Mode
	}
	if got := mode(nil, nil); got != cirun.ModeEnforce {
		t.Errorf("no reader: %q", got)
	}
	never := &builtinReader{}
	if got := mode(nil, never); got != cirun.ModeWarn || never.reads != 1 || !never.tenant.Equals(tenant) {
		t.Errorf("not in the frozen set: %q (reads %d, tenant %v)", got, never.reads, never.tenant)
	}
	if got := mode(nil, &builtinReader{keeps: true}); got != cirun.ModeEnforce {
		t.Errorf("frozen set: %q", got)
	}
	if got := mode(nil, &builtinReader{err: errors.New("db down")}); got != cirun.ModeEnforce {
		t.Errorf("reader failed: %q", got)
	}
	org := cirun.DefaultGatePolicy()
	org.ID, org.ScopeType, org.Mode = shared.NewID(), cirun.ScopeTenant, cirun.ModeEnforce
	unread := &builtinReader{}
	if got := mode([]cirun.GatePolicy{org}, unread); got != cirun.ModeEnforce || unread.reads != 0 {
		t.Errorf("saved organization mode: %q (reads %d)", got, unread.reads)
	}
	// A disabled organization policy does not set the mode.
	org.Enabled = false
	if got := mode([]cirun.GatePolicy{org}, &builtinReader{}); got != cirun.ModeWarn {
		t.Errorf("disabled organization policy: %q", got)
	}
	if got := (&Service{repo: policiesRepo{}, log: logger.NewNop(), now: time.Now, builtinVerdicts: &builtinReader{}}).
		BuiltinGatePolicy(ctx, tenant).Mode; got != cirun.ModeWarn {
		t.Errorf("BuiltinGatePolicy not in the frozen set: %q", got)
	}
}

// perAssetRepo answers the policies stored for each repository asset.
type perAssetRepo struct {
	cirun.Repository
	byAsset map[shared.ID][]cirun.GatePolicy
}

func (r perAssetRepo) GatePoliciesFor(_ context.Context, _, asset shared.ID) ([]cirun.GatePolicy, error) {
	return r.byAsset[asset], nil
}

// Blocking on for repository A makes only A block; B keeps the built-in
// warn default, and the frozen set keeps enforce for repositories with no
// policy. The built-in reader answers the same whatever A's policy says.
func TestResolveRepositoryPolicy_RepositoryBlockingDoesNotSpread(t *testing.T) {
	ctx := context.Background()
	tenant, a, b := shared.NewID(), shared.NewID(), shared.NewID()
	pol := cirun.DefaultGatePolicy()
	pol.ID, pol.ScopeType, pol.ScopeID, pol.Mode = shared.NewID(), cirun.ScopeRepository, &a, cirun.ModeEnforce
	pol.Fields = []string{cirun.FieldMode}
	repo := perAssetRepo{byAsset: map[shared.ID][]cirun.GatePolicy{a: {pol}}}
	mode := func(keeps bool, asset shared.ID) string {
		s := &Service{repo: repo, log: logger.NewNop(), now: time.Now, builtinVerdicts: &builtinReader{keeps: keeps}}
		res, err := s.ResolveRepositoryPolicy(ctx, tenant, asset)
		if err != nil {
			t.Fatal(err)
		}
		return res.Policy.Mode
	}
	if got := mode(false, a); got != cirun.ModeEnforce {
		t.Errorf("repository A: %q", got)
	}
	if got := mode(false, b); got != cirun.ModeWarn {
		t.Errorf("repository B must stay on warn: %q", got)
	}
	if got := mode(true, b); got != cirun.ModeEnforce {
		t.Errorf("frozen set, repository B: %q", got)
	}
}
