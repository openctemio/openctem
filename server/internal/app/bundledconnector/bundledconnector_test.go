package bundledconnector

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memSettings struct {
	mu      sync.Mutex
	m       map[string]platformsetting.State
	readErr error
}

func (s *memSettings) Get(_ context.Context, key string) (platformsetting.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil {
		return platformsetting.State{}, s.readErr
	}
	st, ok := s.m[key]
	if !ok {
		return platformsetting.State{}, platformsetting.ErrNotFound
	}
	return st, nil
}

func (s *memSettings) CreateIfAbsent(_ context.Context, key string, st platformsetting.State) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; ok {
		return false, nil
	}
	s.m[key] = st
	return true, nil
}

func (s *memSettings) Update(_ context.Context, key string, v json.RawMessage, expected int, by shared.ID, at time.Time) (platformsetting.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.m[key]
	if !ok || st.Version != expected {
		return platformsetting.State{}, platformsetting.ErrVersionConflict
	}
	st = platformsetting.State{Value: v, Version: expected + 1, Source: platformsetting.SourceConsole, UpdatedBy: &by, UpdatedAt: at}
	s.m[key] = st
	return st, nil
}

type fakePairings struct{ enrolled map[string]shared.ID } // tenant/token -> sensor

func (f *fakePairings) SensorEnrolledWithToken(_ context.Context, tenantID, tokenID shared.ID) (*shared.ID, error) {
	if id, ok := f.enrolled[tenantID.String()+"/"+tokenID.String()]; ok {
		return &id, nil
	}
	return nil, nil
}

type fakeSensors struct {
	rows map[shared.ID]*sensordom.Sensor
}

func (f *fakeSensors) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error) {
	s, ok := f.rows[id]
	if !ok || s.TenantID == nil || !s.TenantID.Equals(tenantID) {
		return nil, shared.ErrNotFound
	}
	return s, nil
}

type fakeGrants struct {
	rows    map[shared.ID]*sensordom.Grant
	updates int
}

func (f *fakeGrants) Get(_ context.Context, tenantID, sensorID shared.ID) (*sensordom.Grant, error) {
	g, ok := f.rows[sensorID]
	if !ok || !g.TenantID.Equals(tenantID) {
		return nil, shared.ErrNotFound
	}
	cp := *g
	return &cp, nil
}

func (f *fakeGrants) Update(_ context.Context, g *sensordom.Grant) (bool, error) {
	f.updates++
	cp := *g
	f.rows[g.SensorID] = &cp
	return true, nil
}

type fakeOrgs struct {
	rows map[shared.ID]tenant.OrganizationState
	err  error
}

func (f *fakeOrgs) OrganizationState(_ context.Context, id shared.ID) (tenant.OrganizationState, error) {
	if f.err != nil {
		return tenant.OrganizationState{}, f.err
	}
	st, ok := f.rows[id]
	if !ok {
		return tenant.OrganizationState{}, shared.ErrNotFound
	}
	return st, nil
}

// add creates an active organization.
func (f *fakeOrgs) add(id shared.ID, name string) {
	f.rows[id] = tenant.OrganizationState{Name: name, Status: tenant.OrganizationActive}
}

type fakeAudit struct{ events []auditapp.AuditEvent }

func (f *fakeAudit) LogEvent(_ context.Context, _ auditapp.AuditContext, ev auditapp.AuditEvent) error {
	f.events = append(f.events, ev)
	return nil
}

type rig struct {
	svc      *Service
	settings *memSettings
	pairings *fakePairings
	sensors  *fakeSensors
	grants   *fakeGrants
	orgs     *fakeOrgs
	audit    *fakeAudit
	tenant   shared.ID
	token    shared.ID
	sensor   *sensordom.Sensor
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{settings: &memSettings{m: map[string]platformsetting.State{}}, pairings: &fakePairings{enrolled: map[string]shared.ID{}},
		sensors: &fakeSensors{rows: map[shared.ID]*sensordom.Sensor{}}, grants: &fakeGrants{rows: map[shared.ID]*sensordom.Grant{}},
		orgs: &fakeOrgs{rows: map[shared.ID]tenant.OrganizationState{}}, audit: &fakeAudit{}, tenant: shared.NewID(), token: shared.NewID()}
	tid := r.tenant
	r.orgs.add(tid, "Org A")
	r.sensor = &sensordom.Sensor{ID: shared.NewID(), TenantID: &tid, Name: "platform-tenable-sc", Status: sensordom.SensorStatusActive}
	r.sensor.Reported.Tools = []sensordom.ReportedTool{{Name: ToolName, Installed: true}}
	r.sensors.rows[r.sensor.ID] = r.sensor
	g, err := sensordom.NewGrantFromProfile(tid, r.sensor.ID, sensordom.ProfileScanConnector+":tenable", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.grants.rows[r.sensor.ID] = g
	r.svc = NewService(r.settings, r.pairings, r.sensors, r.grants, r.orgs, r.audit, logger.NewNop())
	return r
}

func (r *rig) install(t *testing.T) {
	t.Helper()
	if err := RegisterToken(context.Background(), r.settings, r.tenant, r.token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) enroll() { r.pairings.enrolled[r.tenant.String()+"/"+r.token.String()] = r.sensor.ID }

func (r *rig) reason(t *testing.T, tenantID shared.ID) string {
	t.Helper()
	a, err := r.svc.Availability(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return a.Reason
}

func TestAvailability_Lifecycle(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	if got := r.reason(t, r.tenant); got != ReasonNotInstalled {
		t.Fatalf("before the installer: %q", got)
	}
	r.install(t)
	if got := r.reason(t, r.tenant); got != ReasonNotEnrolled {
		t.Fatalf("before the connector enrolls: %q", got)
	}
	r.enroll()
	a, err := r.svc.Availability(ctx, r.tenant)
	if err != nil || !a.Available || a.SensorID != r.sensor.ID.String() {
		t.Fatalf("after enrollment: %+v %v", a, err)
	}
	// Designation: the connector grant, once, audited critical.
	g := r.grants.rows[r.sensor.ID]
	if g.TrustLevel != sensordom.TrustTrusted || !g.AllowCredentials || g.AllowPushIngest ||
		len(g.Tools) != 1 || g.Tools[0] != ToolName || len(g.JobTypes) != 2 || g.Profile != sensordom.ProfileCustom {
		t.Fatalf("connector grant %+v", g)
	}
	if _, err := r.svc.Availability(ctx, r.tenant); err != nil {
		t.Fatal(err)
	}
	if r.grants.updates != 1 || len(r.audit.events) != 1 {
		t.Fatalf("designated %d times, %d audit events: want once", r.grants.updates, len(r.audit.events))
	}
	// Offline: the sensor stops reporting the connector.
	r.sensor.Status = sensordom.SensorStatusDisabled
	if got := r.reason(t, r.tenant); got != ReasonOffline {
		t.Fatalf("offline: %q", got)
	}
}

// running installs the connector for the rig's organization and designates it.
func (r *rig) running(t *testing.T) {
	t.Helper()
	r.install(t)
	r.enroll()
	if _, err := r.svc.Sensor(context.Background(), r.tenant); err != nil {
		t.Fatal(err)
	}
}

// closed fails unless tenantID is refused with reason and gets no key.
func (r *rig) closed(t *testing.T, tenantID shared.ID, reason string) {
	t.Helper()
	if got := r.reason(t, tenantID); got != reason {
		t.Fatalf("reason %q, want %q", got, reason)
	}
	if r.svc.IsBundled(context.Background(), tenantID, r.sensor.ID) {
		t.Fatal("the key gate is open")
	}
}

// SECURITY: only the named organization may use "This platform", and a
// second organization changes nothing for it.
func TestNamedOrganization_Only(t *testing.T) {
	r := newRig(t)
	r.running(t)
	other := shared.NewID()
	r.orgs.add(other, "Org B")
	if got := r.reason(t, r.tenant); got != "" {
		t.Fatalf("the named organization with a second one: %q", got)
	}
	if !r.svc.IsBundled(context.Background(), r.tenant, r.sensor.ID) {
		t.Fatal("the named organization lost its key")
	}
	r.closed(t, other, ReasonNotOffered)
}

// SECURITY: a recorded connector that no organization is named for serves
// nobody, and another token cannot name one once several exist.
func TestNamedOrganization_NoneNamed(t *testing.T) {
	r := newRig(t)
	other := shared.NewID()
	r.orgs.add(other, "Org B")
	raw, err := json.Marshal(Setting{TokenID: r.token.String(), TenantID: r.tenant.String(), SensorID: r.sensor.ID.String()})
	if err != nil {
		t.Fatal(err)
	}
	r.settings.m[SettingKey] = platformsetting.State{Value: raw, Version: 1, Source: platformsetting.SourceConsole}
	r.closed(t, r.tenant, ReasonNotOffered)
	r.closed(t, other, ReasonNotOffered)
}

// SECURITY: a setting or an organization that cannot be read opens nothing.
func TestNamedOrganization_Unreadable(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	r.running(t)
	r.orgs.err = errors.New("database is down")
	if _, err := r.svc.Sensor(ctx, r.tenant); err == nil || r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) {
		t.Fatal("an unreadable organization opened the connector")
	}
	r.orgs.err = nil
	r.settings.readErr = errors.New("database is down")
	if _, err := r.svc.Sensor(ctx, r.tenant); err == nil || r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) {
		t.Fatal("an unreadable setting opened the connector")
	}
}

// SECURITY: a suspended or deleted organization gets no key, and its place
// is not handed to another organization.
func TestNamedOrganization_SuspendedAndDeleted(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	r.running(t)
	other := shared.NewID()
	r.orgs.add(other, "Org B")

	r.orgs.rows[r.tenant] = tenant.OrganizationState{Name: "Org A", Status: "suspended"}
	r.closed(t, r.tenant, ReasonNotOffered)
	r.orgs.add(r.tenant, "Org A")
	if !r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) {
		t.Fatal("the resumed organization did not get its connector back")
	}

	delete(r.orgs.rows, r.tenant)
	r.closed(t, r.tenant, ReasonNotOffered)
	r.closed(t, other, ReasonNotOffered)
	err := RegisterToken(ctx, r.settings, other, shared.NewID(), time.Now().Add(time.Hour))
	if !errors.Is(err, ErrNotNamed) {
		t.Fatalf("the installer named another organization by itself: %v", err)
	}
}

// SECURITY: only the designated sensor, in its own organization, is the
// bundled connector; another organization or another sensor never is, and
// a sensor enrolled with a token of another organization is not designated.
func TestIsBundled_Negatives(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	r.install(t)
	r.enroll()
	if _, err := r.svc.Sensor(ctx, r.tenant); err != nil {
		t.Fatal(err)
	}
	other := shared.NewID()
	if r.svc.IsBundled(ctx, other, r.sensor.ID) {
		t.Fatal("another organization's view of the sensor")
	}
	tid := r.tenant
	second := &sensordom.Sensor{ID: shared.NewID(), TenantID: &tid, Status: sensordom.SensorStatusActive}
	r.sensors.rows[second.ID] = second
	if r.svc.IsBundled(ctx, r.tenant, second.ID) {
		t.Fatal("another sensor of the organization")
	}
	if got := r.reason(t, other); got != ReasonNotOffered {
		t.Fatalf("another organization's availability: %q", got)
	}
	var nilSvc *Service
	if nilSvc.IsBundled(ctx, r.tenant, r.sensor.ID) {
		t.Fatal("an unwired service opened the gate")
	}
}

// A new installer token keeps the designated connector until a sensor
// enrolls with the new one, which is then designated in its place.
func TestRegisterToken_Rotation(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	r.install(t)
	r.enroll()
	if _, err := r.svc.Sensor(ctx, r.tenant); err != nil {
		t.Fatal(err)
	}
	r.token = shared.NewID()
	r.install(t)
	if !r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) {
		t.Fatal("a new token dropped the designated connector before its replacement enrolled")
	}
	tid := r.tenant
	next := &sensordom.Sensor{ID: shared.NewID(), TenantID: &tid, Name: "platform-tenable-sc-2", Status: sensordom.SensorStatusActive}
	next.Reported.Tools = []sensordom.ReportedTool{{Name: ToolName, Installed: true}}
	r.sensors.rows[next.ID] = next
	g, _ := sensordom.NewGrantFromProfile(tid, next.ID, sensordom.ProfileScanConnector, nil)
	r.grants.rows[next.ID] = g
	r.pairings.enrolled[r.tenant.String()+"/"+r.token.String()] = next.ID
	a, err := r.svc.Availability(ctx, r.tenant)
	if err != nil || a.SensorID != next.ID.String() {
		t.Fatalf("after re-enrollment: %+v %v", a, err)
	}
	if r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) || !r.svc.IsBundled(ctx, r.tenant, next.ID) {
		t.Fatal("the old connector kept the key gate")
	}
}
