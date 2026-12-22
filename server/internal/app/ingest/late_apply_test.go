package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// holderCommands is a command store that also records lease holders.
type holderCommands struct {
	cmds    map[shared.ID]*command.Command
	holders map[string]shared.ID // command|epoch -> sensor
	err     error
}

func holderKey(id shared.ID, epoch int) string { return id.String() + "|" + string(rune('0'+epoch)) }

func (h *holderCommands) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*command.Command, error) {
	if c, ok := h.cmds[id]; ok && c.TenantID == tenantID {
		return c, nil
	}
	return nil, shared.ErrNotFound
}

func (h *holderCommands) LeaseHolder(_ context.Context, tenantID, commandID shared.ID, epoch int) (shared.ID, error) {
	if h.err != nil {
		return shared.ID{}, h.err
	}
	if c, ok := h.cmds[commandID]; !ok || c.TenantID != tenantID {
		return shared.ID{}, shared.ErrNotFound
	}
	if s, ok := h.holders[holderKey(commandID, epoch)]; ok {
		return s, nil
	}
	return shared.ID{}, shared.ErrNotFound
}

func lateFixture() (h *holderCommands, tenant, me, them shared.ID, cmd *command.Command) {
	tenant, me, them = shared.NewID(), shared.NewID(), shared.NewID()
	cmd = &command.Command{ID: shared.NewID(), TenantID: tenant, SensorID: &them, LeaseEpoch: 3,
		Type: command.CommandTypeScan, Payload: json.RawMessage(`{"scanner":"nuclei","targets":["app.example.com"]}`)}
	h = &holderCommands{cmds: map[shared.ID]*command.Command{cmd.ID: cmd}, holders: map[string]shared.ID{
		holderKey(cmd.ID, 1): me,   // this sensor ran epoch 1 and lost it
		holderKey(cmd.ID, 2): them, // another sensor of the tenant ran epoch 2
		holderKey(cmd.ID, 3): them, // and holds epoch 3 now
	}}
	return h, tenant, me, them, cmd
}

func lateRep(tenant, sensorID, cmdID shared.ID, epoch int) *ingestreport.Report {
	return &ingestreport.Report{ID: shared.NewID(), TenantID: tenant, SensorID: sensorID, ReportID: "r",
		LateCommandID: &cmdID, LateLeaseEpoch: &epoch}
}

// The worker applies a late report only for the recorded holder of the
// stated epoch, in the report's own tenant.
func TestLateBinding_OnlyTheHolderOfTheStatedEpoch(t *testing.T) {
	h, tenant, me, them, cmd := lateFixture()
	s := &Service{logger: logger.NewNop(), commands: h}
	ctx := context.Background()

	b, reason, err := s.lateBinding(ctx, lateRep(tenant, me, cmd.ID, 1))
	if err != nil || reason != "" || b == nil {
		t.Fatalf("holder of epoch 1: %v %q %v", b, reason, err)
	}
	if b.Kind != BindingLate || b.CommandID != nil || b.LateCommandID == nil || *b.LateCommandID != cmd.ID ||
		b.LateLeaseEpoch != 1 || b.Tool != "nuclei" || len(b.Targets) != 1 || b.StepRunID != nil {
		t.Fatalf("late binding = %+v", b)
	}

	for name, rep := range map[string]*ingestreport.Report{
		"another sensor's epoch (forged)": lateRep(tenant, me, cmd.ID, 2),
		"the current epoch of another":    lateRep(tenant, me, cmd.ID, 3),
		"an epoch never held":             lateRep(tenant, me, cmd.ID, 7),
		"epoch zero":                      lateRep(tenant, me, cmd.ID, 0),
		"another sensor claims epoch 1":   lateRep(tenant, them, cmd.ID, 1),
	} {
		if b, reason, err := s.lateBinding(ctx, rep); err != nil || b != nil || reason != reasonLateNotHeld {
			t.Errorf("%s: %v %q %v, want dropped as not held", name, b, reason, err)
		}
	}
	// Another tenant's report naming this command: not found there.
	if b, reason, _ := s.lateBinding(ctx, lateRep(shared.NewID(), me, cmd.ID, 1)); b != nil || reason != reasonCommandGone {
		t.Fatalf("cross-tenant: %v %q", b, reason)
	}
	// A shared job is never applied late.
	cmd.IsPlatformJob = true
	if b, reason, _ := s.lateBinding(ctx, lateRep(tenant, me, cmd.ID, 1)); b != nil || reason != reasonLateNotHeld {
		t.Fatalf("shared job: %v %q", b, reason)
	}
	cmd.IsPlatformJob = false
	// A lookup failure is retried, never taken as held.
	h.err = errors.New("db down")
	if b, _, err := s.lateBinding(ctx, lateRep(tenant, me, cmd.ID, 1)); b != nil || err == nil {
		t.Fatalf("lookup failure: %v %v", b, err)
	}
	// No command store: dropped (fail closed).
	if b, reason, _ := (&Service{logger: logger.NewNop()}).lateBinding(ctx, lateRep(tenant, me, cmd.ID, 1)); b != nil || reason != reasonLateUnchecked {
		t.Fatalf("no store: %v %q", b, reason)
	}
}

// A command store without holder records never applies a late report.
func TestHeldEpoch_NoReaderIsNotHeld(t *testing.T) {
	type plain struct{ commandReader }
	if held, err := heldEpoch(context.Background(), plain{}, shared.NewID(), shared.NewID(), shared.NewID(), 1); held || err != nil {
		t.Fatalf("held %v %v", held, err)
	}
}

func lateNucleiReport() *ctis.Report {
	return &ctis.Report{
		Metadata: ctis.ReportMetadata{ID: "r1"},
		Tool:     &ctis.Tool{Name: "nuclei"},
		Assets: []ctis.Asset{
			{ID: "in", Type: ctis.AssetTypeDomainName, Value: "app.example.com"},
			{ID: "sub", Type: ctis.AssetTypeDomainName, Value: "api.app.example.com"},
			{ID: "out", Type: ctis.AssetTypeDomainName, Value: "victim.example.org"},
			{ID: "ip", Type: ctis.AssetTypeIPAddress, Value: "198.51.100.7"},
		},
		Findings: []ctis.Finding{
			{Title: "on the target", AssetRef: "in"},
			{Title: "under the target", AssetRef: "sub"},
			{Title: "outside the run", AssetRef: "out"},
			{Title: "on an address nothing vouches for", AssetRef: "ip"},
		},
	}
}

// Items of a late report outside the lost run's targets are held (reason
// late_run) whatever the tenant's mode, and counted; the rest is applied.
func TestBindOutputTypes_LateHoldsOutsideTargets(t *testing.T) {
	for _, mode := range []sensorresult.Mode{sensorresult.ModeWarn, sensorresult.ModeQuarantine} {
		res := &policyResults{mode: mode}
		s := &Service{logger: logger.NewNop(), results: res}
		cid := shared.NewID()
		b := Binding{Kind: BindingLate, Tool: "nuclei", Targets: []string{"app.example.com"}, CommandType: command.CommandTypeScan,
			LateCommandID: &cid, LateLeaseEpoch: 1}
		in := lateNucleiReport()
		got, held, lost, holds := s.bindOutputTypesHolds(context.Background(), &sensor.Sensor{ID: shared.NewID()}, shared.NewID(), b, in, Options{})
		if held != 2 || lost != 0 {
			t.Fatalf("%s: held %d lost %d, want 2 held", mode, held, lost)
		}
		if len(got.Assets) != 2 || len(got.Findings) != 2 {
			t.Fatalf("%s: applied %d assets, %d findings", mode, len(got.Assets), len(got.Findings))
		}
		for _, a := range got.Assets {
			if a.ID == "out" || a.ID == "ip" {
				t.Fatalf("%s: %s outside the run was applied", mode, a.ID)
			}
		}
		if holds == nil || !holds.assetRefs["out"] || !holds.assetRefs["ip"] {
			t.Fatalf("%s: holds = %+v", mode, holds)
		}
		if len(res.items) != 1 || res.items[0].Reason != sensorresult.ReasonLateRun ||
			res.items[0].AssetsCount != 2 || res.items[0].FindingsCount != 2 {
			t.Fatalf("%s: quarantined = %+v", mode, res.items)
		}
	}
}

// An address-only run covers assets that name one of its addresses.
func TestLateOutside_AddressOnlyRun(t *testing.T) {
	b := Binding{Kind: BindingLate, Targets: []string{"192.0.2.0/28"}}
	r := &ctis.Report{Assets: []ctis.Asset{
		{ID: "in", Type: ctis.AssetTypeIPAddress, Value: "192.0.2.5"},
		{ID: "out", Type: ctis.AssetTypeIPAddress, Value: "192.0.2.200"},
		{ID: "name", Type: ctis.AssetTypeDomainName, Value: "host.example.com"},
		{ID: "repo", Type: ctis.AssetTypeRepository, Value: "github.com/example/repo"},
	}}
	outside := lateOutside(b, r)
	want := map[string]bool{"in": false, "out": true, "name": true, "repo": false}
	for i := range r.Assets {
		if got := outside(&r.Assets[i]); got != want[r.Assets[i].ID] {
			t.Errorf("%s: outside %v, want %v", r.Assets[i].ID, got, want[r.Assets[i].ID])
		}
	}
}

// A late binding changes no existing asset, reopens nothing and keeps a
// finding's scan identity (evidence only).
func TestNewAlterScope_LateIsEvidenceOnly(t *testing.T) {
	cid := shared.NewID()
	sc := newAlterScope(Binding{Kind: BindingLate, Targets: []string{"app.example.com"}, LateCommandID: &cid})
	if !sc.evidenceOnly || sc.commandBound || sc.all || len(sc.targets) != 0 {
		t.Fatalf("late scope = %+v", sc)
	}
	if sc.mayReopen(shared.NewID()) {
		t.Fatal("a late report may reopen a resolved finding")
	}
	if (Binding{Kind: BindingLate}).String() != "late" {
		t.Fatal("binding label")
	}
}
