package cirun

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func layer(scope string, fields []string, set func(*GatePolicy)) GatePolicy {
	p := DefaultGatePolicy()
	p.ID = shared.NewID()
	p.ScopeType = scope
	p.Fields = fields
	if scope != ScopeTenant {
		id := shared.NewID()
		p.ScopeID = &id
	}
	if set != nil {
		set(&p)
	}
	return p
}

func TestResolve_PerFieldInheritance(t *testing.T) {
	now := time.Now()
	org := layer(ScopeTenant, PolicyFields, func(p *GatePolicy) { p.FailOnSeverity = "medium"; p.FailOnKEV = false })
	// The repository sets only the severity; KEV keeps following the org.
	repo := layer(ScopeRepository, []string{FieldFailOnSeverity}, func(p *GatePolicy) { p.FailOnSeverity = "low"; p.FailOnKEV = true })
	res := Resolve([]GatePolicy{org, repo}, now)
	if res.Policy.FailOnSeverity != "low" || res.Field(FieldFailOnSeverity).Source != ScopeRepository {
		t.Fatalf("severity %s from %s", res.Policy.FailOnSeverity, res.Field(FieldFailOnSeverity).Source)
	}
	if res.Policy.FailOnKEV || res.Field(FieldFailOnKEV).Source != ScopeTenant {
		t.Fatalf("an unset field was not inherited: kev=%v from %s", res.Policy.FailOnKEV, res.Field(FieldFailOnKEV).Source)
	}
	if res.Source != ScopeRepository || res.Inherited.FailOnSeverity != "medium" {
		t.Fatalf("source %s inherited %s", res.Source, res.Inherited.FailOnSeverity)
	}
	// No policy at all: the built-in default.
	if d := Resolve(nil, now); d.Source != ScopeDefault || d.Policy.FailOnSeverity != "high" {
		t.Fatalf("default: %+v", d)
	}
}

func TestResolve_LockIsAFloor(t *testing.T) {
	now := time.Now()
	org := layer(ScopeTenant, PolicyFields, func(p *GatePolicy) { p.LockedFields = []string{FieldFailOnSeverity, FieldMode} })
	looser := layer(ScopeRepository, []string{FieldFailOnSeverity, FieldMode, FieldFailOnKEV}, func(p *GatePolicy) {
		p.FailOnSeverity, p.Mode, p.FailOnKEV = "critical", ModeWarn, false
	})
	res := Resolve([]GatePolicy{org, looser}, now)
	if res.Policy.FailOnSeverity != "high" || res.Policy.Mode != ModeEnforce {
		t.Fatalf("a locked field was loosened: %s %s", res.Policy.FailOnSeverity, res.Policy.Mode)
	}
	if fr := res.Field(FieldFailOnSeverity); !fr.Ignored || fr.LockedBy != ScopeTenant || fr.Source != ScopeTenant {
		t.Fatalf("severity resolution %+v", fr)
	}
	// An unlocked field is the repository's.
	if res.Policy.FailOnKEV || res.Field(FieldFailOnKEV).Source != ScopeRepository {
		t.Fatal("unlocked field not overridden")
	}
	// Tightening a locked field is allowed.
	stricter := layer(ScopeRepository, []string{FieldFailOnSeverity}, func(p *GatePolicy) { p.FailOnSeverity = "low" })
	if res := Resolve([]GatePolicy{org, stricter}, now); res.Policy.FailOnSeverity != "low" || res.Field(FieldFailOnSeverity).Ignored {
		t.Fatalf("tightening a locked field: %s", res.Policy.FailOnSeverity)
	}
	// A business unit lock binds the repository too, and a business unit
	// cannot loosen what the organization locks.
	unit := layer(ScopeBusinessUnit, []string{FieldFailOnSeverity, FieldNewFindingsOnly}, func(p *GatePolicy) {
		p.FailOnSeverity, p.NewFindingsOnly, p.LockedFields = "critical", false, []string{FieldNewFindingsOnly}
	})
	repoAll := layer(ScopeRepository, []string{FieldNewFindingsOnly}, func(p *GatePolicy) { p.NewFindingsOnly = true })
	res = Resolve([]GatePolicy{org, unit, repoAll}, now)
	if res.Policy.FailOnSeverity != "high" || !res.Field(FieldFailOnSeverity).Ignored {
		t.Fatalf("business unit loosened an org lock: %s", res.Policy.FailOnSeverity)
	}
	if res.Policy.NewFindingsOnly || res.Field(FieldNewFindingsOnly).LockedBy != ScopeBusinessUnit {
		t.Fatalf("business unit lock: %+v", res.Field(FieldNewFindingsOnly))
	}
}

func TestResolve_ExpiredAndDisabledRepositoryPolicy(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Minute)
	repo := layer(ScopeRepository, []string{FieldFailOnSeverity}, func(p *GatePolicy) { p.FailOnSeverity = "critical"; p.ExpiresAt = &past })
	res := Resolve([]GatePolicy{repo}, now)
	if res.Policy.FailOnSeverity != "high" || !res.RepositoryExpired || res.Repository == nil {
		t.Fatalf("expired override applied: %s expired=%v", res.Policy.FailOnSeverity, res.RepositoryExpired)
	}
	repo.ExpiresAt, repo.Enabled = nil, false
	if res := Resolve([]GatePolicy{repo}, now); res.Policy.FailOnSeverity != "high" || res.RepositoryExpired {
		t.Fatalf("disabled override applied: %+v", res.Policy)
	}
}

func TestResolve_BusinessUnitsStrictestPerField(t *testing.T) {
	now := time.Now()
	a := layer(ScopeBusinessUnit, []string{FieldFailOnSeverity}, func(p *GatePolicy) { p.FailOnSeverity = "medium" })
	b := layer(ScopeBusinessUnit, []string{FieldFailOnSeverity, FieldFailOnKEV}, func(p *GatePolicy) { p.FailOnSeverity = "low"; p.FailOnKEV = false })
	res := Resolve([]GatePolicy{a, b}, now)
	if res.Policy.FailOnSeverity != "low" || res.Policy.FailOnKEV {
		t.Fatalf("strictest per field: %s kev=%v", res.Policy.FailOnSeverity, res.Policy.FailOnKEV)
	}
}

func TestValidateLayer(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		p    GatePolicy
	}{
		{"unknown field", layer(ScopeRepository, []string{"nope"}, nil)},
		{"partial org", layer(ScopeTenant, []string{FieldMode}, nil)},
		{"repo lock", layer(ScopeRepository, nil, func(p *GatePolicy) { p.LockedFields = []string{FieldMode} })},
		{"org expiry", layer(ScopeTenant, PolicyFields, func(p *GatePolicy) { t := now.Add(time.Hour); p.ExpiresAt = &t })},
		{"past expiry", layer(ScopeRepository, nil, func(p *GatePolicy) { t := now.Add(-time.Hour); p.ExpiresAt = &t })},
		{"far expiry", layer(ScopeRepository, nil, func(p *GatePolicy) { t := now.AddDate(2, 0, 0); p.ExpiresAt = &t })},
	}
	for _, c := range cases {
		if err := c.p.ValidateLayer(now); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	ok := layer(ScopeRepository, []string{FieldModes, FieldMode, FieldMode}, func(p *GatePolicy) { t := now.AddDate(0, 1, 0); p.ExpiresAt = &t })
	if err := ok.ValidateLayer(now); err != nil || !slices.Equal(ok.Fields, []string{FieldMode, FieldModes}) {
		t.Fatalf("valid layer: %v %v", err, ok.Fields)
	}
}

// The repository file never loosens, whatever the resolved policy is.
func TestTighten_NeverLoosensResolvedPolicy(t *testing.T) {
	no, yes := false, true
	base := Resolve([]GatePolicy{layer(ScopeTenant, PolicyFields, func(p *GatePolicy) {
		p.FailOnSeverity, p.NewFindingsOnly = "medium", false
	})}, time.Now()).Policy
	got := base.Tighten(&RepoPolicy{FailOnSeverity: "critical", NewFindingsOnly: &yes, FailOnKEV: &no})
	if len(Loosens(base, got)) > 0 {
		t.Fatalf("file loosened: %v", Loosens(base, got))
	}
}

// Blocking switched on for one repository applies to that repository only:
// the policies of another repository are never part of a resolution, so a
// repository whose only policy says nothing about the mode keeps the
// built-in warn default, and the built-in mode itself is unchanged.
func TestResolve_RepositoryBlockingStaysInItsRepository(t *testing.T) {
	now := time.Now()
	builtin := BuiltinGatePolicy(false)
	repoA := layer(ScopeRepository, []string{FieldMode}, func(p *GatePolicy) { p.Mode = ModeEnforce })

	a := ResolveOn(builtin, []GatePolicy{repoA}, now)
	if a.Policy.Mode != ModeEnforce || a.Source != ScopeRepository {
		t.Fatalf("repository A: %s from %s", a.Policy.Mode, a.Source)
	}
	// Repository B has no policy of its own: only the built-in applies.
	b := ResolveOn(builtin, nil, now)
	if b.Policy.Mode != ModeWarn || b.Source != ScopeDefault {
		t.Fatalf("repository B: %s from %s", b.Policy.Mode, b.Source)
	}
	// A repository policy that sets only a severity does not turn blocking on.
	sev := layer(ScopeRepository, []string{FieldFailOnSeverity}, func(p *GatePolicy) { p.FailOnSeverity = "low" })
	if c := ResolveOn(builtin, []GatePolicy{sev}, now); c.Policy.Mode != ModeWarn {
		t.Fatalf("severity-only repository policy: %s", c.Policy.Mode)
	}
	// The frozen set keeps enforce for its repositories without a policy.
	if d := ResolveOn(BuiltinGatePolicy(true), nil, now); d.Policy.Mode != ModeEnforce {
		t.Fatalf("frozen set: %s", d.Policy.Mode)
	}
	// Defaults stay non-blocking.
	if BuiltinGatePolicy(false).Mode != ModeWarn {
		t.Fatal("built-in default is not warn")
	}
}

// FieldFailOnOutage (docs/specs/ci-fail-on-outage.md): off by default, and it
// counts only where the policy blocks.
func TestFailOnOutage_DefaultAndMode(t *testing.T) {
	for _, p := range []GatePolicy{DefaultGatePolicy(), BuiltinGatePolicy(true), BuiltinGatePolicy(false), Resolve(nil, time.Now()).Policy} {
		if p.FailOnOutage || p.FailsOnOutage() {
			t.Fatalf("on by default: %+v", p)
		}
	}
	on := layer(ScopeTenant, PolicyFields, func(p *GatePolicy) { p.Mode = ModeEnforce; p.FailOnOutage = true })
	if !Resolve([]GatePolicy{on}, time.Now()).Policy.FailsOnOutage() {
		t.Fatal("enforce and on: want a job to fail")
	}
	on.Mode = ModeWarn
	if Resolve([]GatePolicy{on}, time.Now()).Policy.FailsOnOutage() {
		t.Fatal("a policy that does not block never fails a job for an outage")
	}
}

func TestFailOnOutage_Layers(t *testing.T) {
	now := time.Now()
	only := []string{FieldFailOnOutage}
	org := layer(ScopeTenant, PolicyFields, func(p *GatePolicy) { p.FailOnOutage = true })
	off := layer(ScopeRepository, only, nil)
	if res := Resolve([]GatePolicy{org, off}, now); res.Policy.FailOnOutage || res.Field(FieldFailOnOutage).Source != ScopeRepository {
		t.Fatalf("a repository may turn it off without a lock: %+v", res.Field(FieldFailOnOutage))
	}
	org.LockedFields = only
	if res := Resolve([]GatePolicy{org, off}, now); !res.Policy.FailOnOutage || !res.Field(FieldFailOnOutage).Ignored {
		t.Fatalf("a locked setting was turned off: %+v", res.Field(FieldFailOnOutage))
	}
	// Two business units: the stricter one wins.
	a := layer(ScopeBusinessUnit, only, nil)
	b := layer(ScopeBusinessUnit, only, func(p *GatePolicy) { p.FailOnOutage = true })
	if !Resolve([]GatePolicy{a, b}, now).Policy.FailOnOutage {
		t.Fatal("strictest business unit")
	}
	before, after := DefaultGatePolicy(), DefaultGatePolicy()
	before.FailOnOutage = true
	if l := Loosens(before, after); !slices.Equal(l, only) {
		t.Fatalf("turning it off loosens: %v", l)
	}
	if l := Loosens(after, before); len(l) != 0 {
		t.Fatalf("turning it on loosens nothing: %v", l)
	}
}

// An organization policy saved before the setting existed names every other
// field. It stays valid, with the setting off, and can be saved again.
func TestFailOnOutage_OrganizationPolicyOfAnEarlierRelease(t *testing.T) {
	earlier := slices.DeleteFunc(slices.Clone(PolicyFields), func(f string) bool { return f == FieldFailOnOutage })
	org := layer(ScopeTenant, earlier, nil)
	if res := Resolve([]GatePolicy{org}, time.Now()); res.Policy.FailOnOutage {
		t.Fatal("an earlier policy turned the setting on")
	}
	if err := org.ValidateLayer(time.Now()); err != nil {
		t.Fatalf("saving an earlier policy: %v", err)
	}
	if !slices.Equal(org.Fields, PolicyFields) {
		t.Fatalf("fields: %v", org.Fields)
	}
}
