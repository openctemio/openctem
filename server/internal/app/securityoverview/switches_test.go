package securityoverview

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func switchByID(t *testing.T, list []Switch, id string) Switch {
	t.Helper()
	for _, s := range list {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("switch %s missing from %+v", id, list)
	return Switch{}
}

// An organization that never chose anything has no tightened switch; one
// that turned rules on sees them tightened with who changed the setting.
func TestSwitches_DefaultsAndTightened(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	defaults := tenant.DefaultSettings()
	for _, s := range Switches(defaults, nil, false, "quarantine", nil, now) {
		if s.Tightened {
			t.Errorf("never chosen: %s is tightened (%s)", s.ID, s.State)
		}
		if s.Link == "" || s.Group == "" {
			t.Errorf("%s has no link or group", s.ID)
		}
		if s.ChangedBy != "" || s.ChangedAt != nil {
			t.Errorf("%s names a change nobody made", s.ID)
		}
	}

	tight := tenant.DefaultSettings()
	tight.FindingApprovals.FPApproval = "all"
	tight.Closure.Mode = tenant.ClosingModeReview
	tight.Closure.ProofToClose = tenant.ProofCritical
	tight.Security.AllowSensorCustomTemplates = false
	tight.Scope.ReviewBeforeInventory = true
	tight.APIKeys.MaxLifetimeDays = 90
	tight.Security.HighRiskSecondApprover = true
	at := now.Add(-time.Hour)
	changes := map[string]LastChange{
		string(audit.ActionFindingApprovalSettingsChanged): {Actor: "owner@example.com", At: at},
	}
	list := Switches(tight, nil, true, "quarantine", changes, now)
	for _, id := range []string{SwitchFPLevel, SwitchClosingMode, SwitchProofToClose, SwitchReviewBeforeInv, SwitchAPIKeyLifetime, SwitchSecondApprover, SwitchResultsQuarantine} {
		if !switchByID(t, list, id).Tightened {
			t.Errorf("%s: want tightened", id)
		}
	}
	fp := switchByID(t, list, SwitchFPLevel)
	if fp.State != "all" || fp.ChangedBy != "owner@example.com" || fp.ChangedAt == nil || !fp.ChangedAt.Equal(at) {
		t.Errorf("fp level = %+v, want all, changed by the owner", fp)
	}
	if switchByID(t, list, SwitchAcceptLevel).Tightened {
		t.Error("accept level untouched must not read tightened")
	}
}

type scanMode struct {
	mode   scangov.Mode
	source string
	err    error
}

func (m scanMode) EffectiveMode(context.Context, shared.ID) (scangov.Mode, string, scangov.PlatformPolicy, error) {
	return m.mode, m.source, "", m.err
}

type mfaFloor struct{}

func (mfaFloor) ApplyMFAFloor(_ context.Context, in *tenant.Settings) (*tenant.Settings, tenant.MFAFloor) {
	out := *in
	out.Security.MFARequired = true
	return &out, tenant.MFAFloorNone
}

func overviewUnder(t *testing.T, scans ScanModeReader, floor MFAFloorApplier) (*Overview, error) {
	t.Helper()
	org, err := tenant.NewTenant("Example", "example", shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	s := NewService(oneTenant{org}, nil)
	s.SetPlatformPolicies(scans, floor)
	return s.Get(context.Background(), org.ID())
}

type oneTenant struct{ t *tenant.Tenant }

func (o oneTenant) GetTenant(context.Context, string) (*tenant.Tenant, error) { return o.t, nil }

// The platform enforces Strict while the organization chose nothing: the
// overview shows Strict, set by the platform, never "off".
func TestOverview_ShowsWhatThePlatformEnforces(t *testing.T) {
	o, err := overviewUnder(t, scanMode{mode: scangov.ModeStrict, source: scangov.SourcePlatform}, mfaFloor{})
	if err != nil {
		t.Fatal(err)
	}
	sw := switchByID(t, o.Switches, SwitchScanApproval)
	if sw.State != "strict" || !sw.Tightened || sw.Source != SwitchSourcePlatform {
		t.Errorf("scan approval = %+v, want strict set by the platform", sw)
	}
	if got := find(t, o, CheckMFAAdminsRequired).Status; got != StatusPass {
		t.Errorf("two-factor under the platform floor = %s, want pass", got)
	}

	o, err = overviewUnder(t, scanMode{mode: scangov.ModeOff, source: scangov.SourceOrganization}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sw := switchByID(t, o.Switches, SwitchScanApproval); sw.State != "off" || sw.Source != "" {
		t.Errorf("own setting = %+v", sw)
	}
}

func TestOverview_UnreadableModeIsNotOff(t *testing.T) {
	if _, err := overviewUnder(t, scanMode{err: errors.New("db down")}, nil); err == nil {
		t.Fatal("an unreadable policy must fail the overview, not read as off")
	}
}

// The leaked key check is listed with a link to its one switch. Off is the
// default and only "on" reads as changed from it; a server that forbids it
// shows off, set by the platform, whatever the organization stored.
func TestSwitches_LeakedKeyCheck(t *testing.T) {
	keyCheckListed = true
	defer func() { keyCheckListed = false }()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	s := tenant.DefaultSettings()
	for _, want := range []string{"off", "on"} {
		s.Security.CheckLeakedKeys = want == "on"
		sw := switchByID(t, Switches(s, nil, false, "", nil, now), SwitchLeakedKeyCheck)
		if sw.State != want || sw.Tightened != (want == "on") || sw.Source != "" || sw.Link != "/settings/leaked-credentials" {
			t.Errorf("stored %s: %+v", want, sw)
		}
	}

	org, err := tenant.NewTenant("Example", "example", shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	stored := org.TypedSettings()
	stored.Security.CheckLeakedKeys = true
	// Stored on, then forbidden by the server.
	if err := org.UpdateSecuritySettings(stored.Security); err != nil {
		t.Fatal(err)
	}
	svc := NewService(oneTenant{org}, nil)
	svc.SetKeyCheckForbidden(true)
	o, err := svc.Get(context.Background(), org.ID())
	if err != nil {
		t.Fatal(err)
	}
	if sw := switchByID(t, o.Switches, SwitchLeakedKeyCheck); sw.State != "off" || sw.Tightened || sw.Source != SwitchSourcePlatform {
		t.Errorf("forbidden by the server: %+v", sw)
	}
}

// No scan checks a key yet, so the overview does not offer the switch.
func TestSwitches_LeakedKeyCheckNotListedYet(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, sw := range Switches(tenant.DefaultSettings(), nil, false, "", nil, now) {
		if sw.ID == SwitchLeakedKeyCheck {
			t.Errorf("listed: %+v", sw)
		}
	}
}
