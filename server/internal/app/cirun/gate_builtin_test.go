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

// judgedReader answers GateJudgedUnderBuiltin and counts the reads.
type judgedReader struct {
	judged bool
	err    error
	reads  int
	tenant shared.ID
}

func (r *judgedReader) GateJudgedUnderBuiltin(_ context.Context, tenantID shared.ID) (bool, error) {
	r.reads++
	r.tenant = tenantID
	return r.judged, r.err
}

// The built-in mode of the effective policy: warn for an organization the
// gate never judged under it, enforce once it has, enforce when the reader
// is missing or fails (never a silent switch to warn); a saved organization
// mode wins and the verdicts are then not read.
func TestResolveRepositoryPolicy_BuiltinMode(t *testing.T) {
	ctx := context.Background()
	tenant, repoID := shared.NewID(), shared.NewID()
	mode := func(ps []cirun.GatePolicy, r *judgedReader) string {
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
	never := &judgedReader{}
	if got := mode(nil, never); got != cirun.ModeWarn || never.reads != 1 || !never.tenant.Equals(tenant) {
		t.Errorf("never judged: %q (reads %d, tenant %v)", got, never.reads, never.tenant)
	}
	if got := mode(nil, &judgedReader{judged: true}); got != cirun.ModeEnforce {
		t.Errorf("judged: %q", got)
	}
	if got := mode(nil, &judgedReader{err: errors.New("db down")}); got != cirun.ModeEnforce {
		t.Errorf("reader failed: %q", got)
	}
	org := cirun.DefaultGatePolicy()
	org.ID, org.ScopeType, org.Mode = shared.NewID(), cirun.ScopeTenant, cirun.ModeEnforce
	unread := &judgedReader{}
	if got := mode([]cirun.GatePolicy{org}, unread); got != cirun.ModeEnforce || unread.reads != 0 {
		t.Errorf("saved organization mode: %q (reads %d)", got, unread.reads)
	}
	// A disabled organization policy does not set the mode.
	org.Enabled = false
	if got := mode([]cirun.GatePolicy{org}, &judgedReader{}); got != cirun.ModeWarn {
		t.Errorf("disabled organization policy: %q", got)
	}
	if got := (&Service{repo: policiesRepo{}, log: logger.NewNop(), now: time.Now, builtinVerdicts: &judgedReader{}}).
		BuiltinGatePolicy(ctx, tenant).Mode; got != cirun.ModeWarn {
		t.Errorf("BuiltinGatePolicy never judged: %q", got)
	}
}
