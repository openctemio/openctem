package edgesync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// --- fakes ---------------------------------------------------------------

type memLinks struct {
	mu      sync.Mutex // Get and Update run in parallel in the approval tests
	rows    map[shared.ID]edgelink.Link
	objects map[shared.ID][]edgelink.Object // by command
	objTen  map[shared.ID]shared.ID
}

func newMemLinks() *memLinks {
	return &memLinks{rows: map[shared.ID]edgelink.Link{}, objects: map[shared.ID][]edgelink.Object{}, objTen: map[shared.ID]shared.ID{}}
}

func (m *memLinks) Create(_ context.Context, l *edgelink.Link) error {
	l.CreatedAt, l.UpdatedAt = time.Now(), time.Now()
	m.rows[l.ID] = *l
	return nil
}

func (m *memLinks) Get(_ context.Context, tenantID, id shared.ID) (*edgelink.Link, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.rows[id]
	if !ok || !l.TenantID.Equals(tenantID) {
		return nil, edgelink.ErrNotFound
	}
	return &l, nil
}

func (m *memLinks) List(_ context.Context, tenantID shared.ID) ([]*edgelink.Link, error) {
	var out []*edgelink.Link
	for _, l := range m.rows {
		if l.TenantID.Equals(tenantID) {
			c := l
			out = append(out, &c)
		}
	}
	return out, nil
}

// Update mirrors the repository: the write needs the version the link was
// read at, and an ended link never changes again.
func (m *memLinks) Update(_ context.Context, l *edgelink.Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.rows[l.ID]
	if !ok || !old.TenantID.Equals(l.TenantID) {
		return edgelink.ErrNotFound
	}
	if old.Version != l.Version || old.Status == edgelink.StatusRevoked || old.Status == edgelink.StatusFailed {
		return edgelink.ErrStale
	}
	l.Version++
	m.rows[l.ID] = *l
	return nil
}

func (m *memLinks) CreateLimited(ctx context.Context, l *edgelink.Link, maxLive, maxPerHour int, _ time.Time) error {
	live, _ := m.CountLive(ctx, l.TenantID)
	recent, _ := m.CountCreatedSince(ctx, l.TenantID, time.Time{})
	if live >= maxLive || recent >= maxPerHour {
		return edgelink.ErrLimit
	}
	return m.Create(ctx, l)
}

func (m *memLinks) CountLive(_ context.Context, tenantID shared.ID) (int, error) {
	n := 0
	for _, l := range m.rows {
		if l.TenantID.Equals(tenantID) && l.Status != edgelink.StatusRevoked && l.Status != edgelink.StatusFailed {
			n++
		}
	}
	return n, nil
}

func (m *memLinks) CountCreatedSince(_ context.Context, tenantID shared.ID, _ time.Time) (int, error) {
	n := 0
	for _, l := range m.rows {
		if l.TenantID.Equals(tenantID) {
			n++
		}
	}
	return n, nil
}

func (m *memLinks) ListDue(context.Context, time.Time, int) ([]*edgelink.Link, error) {
	return nil, nil
}

func (m *memLinks) ClaimSyncDue(_ context.Context, tenantID, id shared.ID, _ *time.Time, next time.Time) (bool, error) {
	l, ok := m.rows[id]
	if !ok || !l.TenantID.Equals(tenantID) {
		return false, nil
	}
	l.NextSyncAt = &next
	m.rows[id] = l
	return true, nil
}

func (m *memLinks) GetByOpenCommand(_ context.Context, tenantID, commandID shared.ID) (*edgelink.Link, error) {
	for _, l := range m.rows {
		if l.TenantID.Equals(tenantID) && l.OpenCommandID != nil && l.OpenCommandID.Equals(commandID) {
			c := l
			return &c, nil
		}
	}
	return nil, edgelink.ErrNotFound
}

func (m *memLinks) PutObject(_ context.Context, tenantID, linkID, commandID shared.ID, o edgelink.Object, maxObjects int) error {
	if l, ok := m.rows[linkID]; !ok || l.OpenCommandID == nil || !l.OpenCommandID.Equals(commandID) {
		return edgelink.ErrJobClosed
	}
	if len(m.objects[commandID]) >= maxObjects {
		return edgelink.ErrObjectExists
	}
	for _, x := range m.objects[commandID] {
		if x.Kind == o.Kind && x.Seq == o.Seq {
			return edgelink.ErrObjectExists
		}
	}
	m.objects[commandID] = append(m.objects[commandID], o)
	m.objTen[commandID] = tenantID
	return nil
}

func (m *memLinks) Objects(_ context.Context, tenantID, commandID shared.ID) ([]edgelink.Object, error) {
	if t, ok := m.objTen[commandID]; ok && !t.Equals(tenantID) {
		return nil, nil
	}
	return m.objects[commandID], nil
}

func (m *memLinks) DeleteObjects(_ context.Context, _, commandID shared.ID) error {
	delete(m.objects, commandID)
	return nil
}

type memSensors map[shared.ID]*sensordom.Sensor

func (m memSensors) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error) {
	s, ok := m[id]
	if !ok || s.TenantID == nil || !s.TenantID.Equals(tenantID) {
		return nil, shared.ErrNotFound
	}
	return s, nil
}

func (m memSensors) List(_ context.Context, f sensordom.Filter, p pagination.Pagination) (pagination.Result[*sensordom.Sensor], error) {
	var out []*sensordom.Sensor
	for _, s := range m {
		if f.TenantID != nil && (s.TenantID == nil || !s.TenantID.Equals(*f.TenantID)) {
			continue
		}
		out = append(out, s)
	}
	return pagination.NewResult(out, int64(len(out)), p), nil
}

type memGrants map[shared.ID]*sensordom.Grant

func (m memGrants) Get(_ context.Context, _, sensorID shared.ID) (*sensordom.Grant, error) {
	return m[sensorID], nil
}

type memCommands map[shared.ID]*command.Command

func (m memCommands) Create(_ context.Context, c *command.Command) error {
	m[c.ID] = c
	return nil
}

func (m memCommands) Update(_ context.Context, c *command.Command) error {
	m[c.ID] = c
	return nil
}

func (m memCommands) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*command.Command, error) {
	c, ok := m[id]
	if !ok || !c.TenantID.Equals(tenantID) {
		return nil, shared.ErrNotFound
	}
	return c, nil
}

type recIngester struct{ inputs []ingest.Input }

func (r *recIngester) Ingest(_ context.Context, agt *sensordom.Sensor, in ingest.Input) (*ingest.Output, error) {
	if !agt.ID.IsZero() {
		return nil, errors.New("edge reports are ingested by the platform, not a sensor")
	}
	r.inputs = append(r.inputs, in)
	return &ingest.Output{}, nil
}

type recStale struct{ gone, notSeen int }

func (r *recStale) MarkEdgeSourceGone(context.Context, shared.ID, string, []string, []string, string, time.Time) (int64, error) {
	r.gone++
	return 0, nil
}

func (r *recStale) MarkEdgeSourceNotSeenSince(context.Context, shared.ID, string, time.Time, time.Time) (int64, error) {
	r.notSeen++
	return 0, nil
}

type memScope struct {
	targets  []*scopedom.Target
	excl     []*scopedom.Exclusion
	verified []string
}

func (m *memScope) ActiveTargets(context.Context, shared.ID) ([]*scopedom.Target, error) {
	return m.targets, nil
}

func (m *memScope) ActiveExclusions(context.Context, shared.ID) ([]*scopedom.Exclusion, error) {
	return m.excl, nil
}

func (m *memScope) VerifiedDomainNames(context.Context, shared.ID) ([]string, error) {
	return m.verified, nil
}

type recAudit struct {
	mu      sync.Mutex
	actions []string
}

func (r *recAudit) LogEvent(_ context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.actions = append(r.actions, string(e.Action))
	return nil
}

// --- rig -----------------------------------------------------------------

type rig struct {
	t        *testing.T
	svc      *Service
	links    *memLinks
	sensors  memSensors
	grants   memGrants
	commands memCommands
	ing      *recIngester
	stale    *recStale
	scope    *memScope
	audit    *recAudit
	tenant   shared.ID
	relay    *sensordom.Sensor
}

func newRelay(t *testing.T, tenant shared.ID, grants memGrants, profile string) *sensordom.Sensor {
	t.Helper()
	tid := tenant
	sn := &sensordom.Sensor{ID: shared.NewID(), TenantID: &tid, Status: sensordom.SensorStatusActive,
		Reported: sensordom.CapabilityReport{Tools: []sensordom.ReportedTool{{Name: ToolName, Installed: true}}}}
	if profile != "" {
		g, err := sensordom.NewGrantFromProfile(tenant, sn.ID, profile, nil)
		if err != nil {
			t.Fatal(err)
		}
		grants[sn.ID] = g
	}
	return sn
}

func newRig(t *testing.T) *rig {
	t.Helper()
	key := sha256.Sum256([]byte("edge sync test key"))
	enc, err := crypto.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, links: newMemLinks(), sensors: memSensors{}, grants: memGrants{}, commands: memCommands{},
		ing: &recIngester{}, stale: &recStale{}, audit: &recAudit{}, tenant: shared.NewID()}
	r.scope = &memScope{verified: []string{"example.com"}}
	r.relay = newRelay(t, r.tenant, r.grants, "collector:"+ToolName)
	r.sensors[r.relay.ID] = r.relay
	r.svc = NewService(Deps{Links: r.links, Sensors: r.sensors, Grants: r.grants, Commands: r.commands,
		Ingester: r.ing, Stale: r.stale, Scope: r.scope, Enc: enc, Audit: r.audit, CodePepper: "pepper", Log: logger.NewNop()})
	r.svc.jitter = func(d time.Duration) time.Duration { return d }
	return r
}

func (r *rig) create() (*CreateResult, *edgelink.Link) {
	r.t.Helper()
	res, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "eu-west", Mailbox: "bucket-a",
		RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{})
	if err != nil {
		r.t.Fatal(err)
	}
	return res, r.link(res.Link.ID)
}

func (r *rig) link(id string) *edgelink.Link {
	r.t.Helper()
	lid, _ := shared.IDFromString(id)
	l, err := r.links.Get(context.Background(), r.tenant, lid)
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

// sync runs one controller pass and returns the job it queued (nil: none).
func (r *rig) sync(l *edgelink.Link) *command.Command {
	r.t.Helper()
	fresh := r.link(l.ID.String())
	fresh.NextSyncAt = nil
	if fresh.Status.Live() {
		if err := r.links.Update(context.Background(), fresh); err != nil {
			r.t.Fatal(err)
		}
	}
	queued, err := r.svc.ScheduledSync(context.Background(), fresh)
	if err != nil {
		r.t.Fatal(err)
	}
	if !queued {
		return nil
	}
	return r.commands[*r.link(l.ID.String()).OpenCommandID]
}

// finish uploads objects as the relay and completes the job.
func (r *rig) finish(l *edgelink.Link, cmd *command.Command, put []string, objs ...edgelink.Object) *edgelink.Link {
	r.t.Helper()
	cmd.Status = command.CommandStatusRunning
	for _, o := range objs {
		if err := r.upload(r.relay, cmd.ID.String(), o.Kind, o.Seq, o.Data); err != nil {
			r.t.Fatalf("upload %s %d: %v", o.Kind, o.Seq, err)
		}
	}
	res, _ := json.Marshal(ferryResult{Put: put})
	cmd.Status, cmd.Result = command.CommandStatusCompleted, res
	cur := r.link(l.ID.String())
	if _, err := r.svc.ScheduledSync(context.Background(), cur); err != nil {
		r.t.Fatal(err)
	}
	return r.link(l.ID.String())
}

func (r *rig) upload(sn *sensordom.Sensor, cmdID, kind string, seq uint64, data []byte) error {
	sum := sha256.Sum256(data)
	return r.svc.Receive(context.Background(), Upload{Sensor: sn, KeyBound: true, CommandID: cmdID, Kind: kind,
		Seq: strconv.FormatUint(seq, 10), Body: bytes.NewReader(data), Size: int64(len(data)), Digest: hex.EncodeToString(sum[:])})
}

// edge plays the edge sensor: it reads the offer with the code and writes
// signed, sealed objects.
type edge struct {
	t       *testing.T
	sign    *syncfeed.Signer
	dec     *syncfeed.DecryptionKey
	offer   *syncfeed.OpenedOffer
	prev    [32]byte
	seq     uint64
	version string
}

func newEdge(t *testing.T, code string, offer []byte) *edge {
	t.Helper()
	off, err := syncfeed.OpenOffer(code, offer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sign, err := syncfeed.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := syncfeed.GenerateDecryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	return &edge{t: t, sign: sign, dec: dec, offer: off, version: "0.1.0"}
}

func (e *edge) hello() []byte {
	b, err := syncfeed.SealHello(e.sign, e.dec.Public(), e.version, e.offer, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *edge) check() string {
	return syncfeed.PairingCheck(e.offer.Link, e.offer.SignKey, e.offer.EncKey, e.sign.Public(), e.dec.Public())
}

func (e *edge) page(p *syncfeed.Page) edgelink.Object {
	e.t.Helper()
	body, err := syncfeed.EncodePage(p)
	if err != nil {
		e.t.Fatal(err)
	}
	e.seq++
	obj, dig, err := syncfeed.SealChained(e.sign, e.offer.EncKey, syncfeed.SealInput{
		Addr: syncfeed.Address{Kind: syncfeed.KindPage, Link: e.offer.Link, Seq: e.seq}, IssuedAt: time.Now(), Prev: e.prev, Body: body})
	if err != nil {
		e.t.Fatal(err)
	}
	e.prev = dig
	return edgelink.Object{Kind: edgelink.ObjectPage, Seq: e.seq, Data: obj}
}

func reportJSON(t *testing.T, assets ...ctis.Asset) json.RawMessage {
	t.Helper()
	r := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "subfinder"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Channel: ctis.Channel("scanner")},
		Assets:   assets}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func deltaPage(reports ...json.RawMessage) *syncfeed.Page {
	return &syncfeed.Page{Rev: 1, Mode: "delta", Reports: reports, Source: syncfeed.SourceInfo{ID: "openctem.sensor", Version: "0.1.0"}}
}

// activeLink pairs and approves a link; it returns the link and its edge.
func (r *rig) activeLink() (*edgelink.Link, *edge) {
	r.t.Helper()
	res, l := r.create()
	e := newEdge(r.t, res.PairingCode, l.OfferObject)
	cmd := r.sync(l)
	if cmd == nil {
		r.t.Fatal("no pairing job queued")
	}
	l = r.finish(l, cmd, []string{"created"}, edgelink.Object{Kind: edgelink.ObjectHello, Seq: 1, Data: e.hello()})
	if l.Status != edgelink.StatusAwaitingApproval {
		r.t.Fatalf("after hello: status %s (%s)", l.Status, l.LastError)
	}
	if _, err := r.svc.Approve(context.Background(), r.tenant, l.ID, e.check(), nil, auditapp.AuditContext{}); err != nil {
		r.t.Fatal(err)
	}
	return r.link(l.ID.String()), e
}

// --- tests ---------------------------------------------------------------

func TestCreate_RelayOfAnotherTenantIsRefused(t *testing.T) {
	r := newRig(t)
	other := newRelay(t, shared.NewID(), r.grants, "collector:"+ToolName)
	r.sensors[other.ID] = other
	_, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "x", Mailbox: "m",
		RelaySensorID: other.ID.String()}, auditapp.AuditContext{})
	if !errors.Is(err, ErrRelay) {
		t.Fatalf("relay of another tenant: got %v, want ErrRelay", err)
	}
}

func TestCreate_RelayGrantMustAdmitEdgeSync(t *testing.T) {
	r := newRig(t)
	for _, profile := range []string{"", "collector:tenable_sc"} {
		sn := newRelay(t, r.tenant, r.grants, profile)
		r.sensors[sn.ID] = sn
		_, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "x" + profile, Mailbox: "m",
			RelaySensorID: sn.ID.String()}, auditapp.AuditContext{})
		if !errors.Is(err, ErrRelay) {
			t.Errorf("grant %q: got %v, want ErrRelay", profile, err)
		}
	}
}

func TestCreate_LimitAndMailboxName(t *testing.T) {
	r := newRig(t)
	for _, mb := range []string{"https://bucket.example.com/x?sig=1", "../etc", "A B", ""} {
		_, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "n", Mailbox: mb,
			RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{})
		if !errors.Is(err, edgelink.ErrInvalid) {
			t.Errorf("mailbox %q accepted: %v", mb, err)
		}
	}
	for i := 0; i < edgelink.MaxLinksPerTenant; i++ {
		if _, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "n" + strconv.Itoa(i), Mailbox: "m",
			RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: "one more", Mailbox: "m",
		RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{}); !errors.Is(err, edgelink.ErrLimit) {
		t.Fatalf("sixth link: got %v, want ErrLimit", err)
	}
}

// No response ever carries key material: not the seed, not the decryption
// key, not their ciphertext, not the code hash, not a sealed object. The
// pairing code appears once, in the create response only.
func TestNoKeyMaterialInResponses(t *testing.T) {
	r := newRig(t)
	res, l := r.create()
	k, err := r.svc.keys(l)
	if err != nil {
		t.Fatal(err)
	}
	decBytes, _ := k.dec.Bytes()
	secrets := map[string][]byte{
		"seed": k.sign.Seed(), "decryption key": decBytes,
		"seed ciphertext": []byte(l.SignSeedEnc), "key ciphertext": []byte(l.DecryptKeyEnc),
		"code hash": []byte(l.PairingCodeHash), "offer": l.OfferObject,
	}
	check := func(name string, v any) {
		b, _ := json.Marshal(v)
		for what, s := range secrets {
			if len(s) == 0 {
				continue
			}
			enc, _ := json.Marshal(s) // a []byte in JSON is base64
			if bytes.Contains(b, s) || bytes.Contains(b, bytes.Trim(enc, `"`)) || bytes.Contains(b, []byte(hex.EncodeToString(s))) {
				t.Errorf("%s carries the %s", name, what)
			}
		}
	}
	check("create response", res)
	if res.PairingCode == "" || !strings.Contains(res.InstallCommand, res.PairingCode) {
		t.Error("the create response must carry the code and the install command once")
	}
	v, _ := r.svc.Get(context.Background(), r.tenant, l.ID)
	check("get", v)
	if b, _ := json.Marshal(v); bytes.Contains(b, []byte(res.PairingCode)) {
		t.Error("get repeats the pairing code")
	}
	list, _ := r.svc.List(context.Background(), r.tenant)
	check("list", list)

	al, _ := r.activeLink()
	v2, _ := r.svc.Get(context.Background(), r.tenant, al.ID)
	k2, _ := r.svc.keys(al)
	secrets = map[string][]byte{"seed": k2.sign.Seed(), "pending scope": al.PendingScope}
	check("active get", v2)
}

func TestEdgeLink_OtherTenantGetsNotFound(t *testing.T) {
	r := newRig(t)
	_, l := r.create()
	if _, err := r.svc.Get(context.Background(), shared.NewID(), l.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant read the link: %v", err)
	}
	if _, err := r.svc.Revoke(context.Background(), shared.NewID(), l.ID, auditapp.AuditContext{}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant revoked the link: %v", err)
	}
	if _, err := r.svc.Approve(context.Background(), shared.NewID(), l.ID, "0000-0000-0000", nil, auditapp.AuditContext{}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another tenant approved the link: %v", err)
	}
}

func TestPairing_HelloNeedsApprovalAndTheRightCheck(t *testing.T) {
	r := newRig(t)
	res, l := r.create()
	e := newEdge(t, res.PairingCode, l.OfferObject)
	cmd := r.sync(l)
	var p SyncPayload
	if err := json.Unmarshal(cmd.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if !p.Ferry.Hello || len(p.Ferry.Put) != 1 || !strings.HasPrefix(p.Ferry.Put[0].Name, "p/") || p.Scanner != ToolName ||
		p.Ferry.Token != syncfeed.LinkToken(syncfeed.LinkID(l.LinkID)) || cmd.SensorID == nil || !cmd.SensorID.Equals(r.relay.ID) {
		t.Fatalf("pairing job payload: %+v", p)
	}
	if bytes.Contains(cmd.Payload, []byte(syncfeed.LinkID(l.LinkID).String())) {
		t.Error("the relay job names the link id (it must carry only the token)")
	}
	if r.sync(r.link(l.ID.String())) != nil {
		t.Fatal("a second job was queued while one is open")
	}
	l = r.finish(l, cmd, []string{"created"}, edgelink.Object{Kind: edgelink.ObjectHello, Seq: 1, Data: e.hello()})
	if l.Status != edgelink.StatusAwaitingApproval {
		t.Fatalf("status %s, want awaiting_approval (never automatic)", l.Status)
	}
	v, _ := r.svc.Get(context.Background(), r.tenant, l.ID)
	if v.Status != string(edgelink.StatusAwaitingApproval) {
		t.Fatalf("view status %q", v.Status)
	}
	if _, err := r.svc.Approve(context.Background(), r.tenant, l.ID, "1111-2222-3333", nil, auditapp.AuditContext{}); !errors.Is(err, edgelink.ErrCheckMismatch) {
		t.Fatalf("wrong check: %v", err)
	}
	if got := r.link(l.ID.String()); got.Status != edgelink.StatusAwaitingApproval || len(got.EdgeSignPub) != 0 {
		t.Fatal("a wrong check pinned the edge")
	}
	if _, err := r.svc.Approve(context.Background(), r.tenant, l.ID, e.check(), nil, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	l = r.link(l.ID.String())
	if l.Status != edgelink.StatusActive || len(l.PendingScope) == 0 || l.ScopeSeq != 1 {
		t.Fatalf("after approve: %s seq %d pending %d", l.Status, l.ScopeSeq, len(l.PendingScope))
	}
	// The edge opens scope #1 with its own key and the platform's pinned key.
	plat, _ := syncfeed.NewPeer(e.offer.SignKey)
	op, err := syncfeed.Open([]*syncfeed.DecryptionKey{e.dec}, plat,
		syncfeed.Address{Kind: syncfeed.KindScope, Link: e.offer.Link, Seq: 1}, l.PendingScope)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := syncfeed.DecodeScope(op.Body, time.Now())
	if err != nil || len(doc.Roots) != 1 || doc.Roots[0] != "example.com" {
		t.Fatalf("scope #1: %+v %v", doc, err)
	}
	want := []string{"edge_link.created", "edge_link.hello_received", "edge_link.approve_refused", "edge_link.approved"}
	if strings.Join(r.audit.actions, ",") != strings.Join(want, ",") {
		t.Errorf("audit %v, want %v", r.audit.actions, want)
	}
}

// The scope document never carries an internal address or name, whatever
// the tenant's scope holds; the console lists what was left out.
func TestScopeLeavesOutInternal(t *testing.T) {
	r := newRig(t)
	mk := func(typ scopedom.TargetType, p string) *scopedom.Target {
		tg, err := scopedom.NewTarget(r.tenant, typ, p, "", "")
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	r.scope.targets = []*scopedom.Target{
		mk(scopedom.TargetTypeCIDR, "10.0.0.0/8"), mk(scopedom.TargetTypeCIDR, "192.168.1.0/24"),
		mk(scopedom.TargetTypeIPAddress, "172.16.4.4"), mk(scopedom.TargetTypeDomain, "corp.example.corp"),
		mk(scopedom.TargetTypeHost, "fileserver"), mk(scopedom.TargetTypeDomain, "intranet.local"),
		mk(scopedom.TargetTypeDomain, "app.example.org"), mk(scopedom.TargetTypeCIDR, "198.51.100.0/24"),
	}
	r.scope.verified = []string{"example.com", "dc01.internal"}
	_, l := r.create()
	l.Status = edgelink.StatusActive
	b, err := r.svc.BuildScope(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(b.Scope)
	for _, bad := range []string{"10.0.0.0", "192.168.", "172.16.", "corp", "fileserver", "intranet", ".local", "dc01", ".internal"} {
		if bytes.Contains(doc, []byte(bad)) {
			t.Errorf("scope document carries %q: %s", bad, doc)
		}
	}
	if b.Counts["roots"] != 2 || b.Counts["ranges"] != 1 || len(b.Dropped) < 7 {
		t.Errorf("counts %v, left out %d: %+v", b.Counts, len(b.Dropped), b.Dropped)
	}
	if err := b.Scope.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestPages_ForgedReplayedAndGapAreRefused(t *testing.T) {
	r := newRig(t)
	l, e := r.activeLink()

	// A page signed by a key the platform did not pin.
	mitm := &edge{t: t, offer: e.offer}
	mitm.sign, _ = syncfeed.GenerateSigner()
	forged := mitm.page(deltaPage(reportJSON(t, ctis.Asset{ID: "a", Type: ctis.AssetTypeDomainName, Value: "evil.example.com"})))
	cmd := r.sync(l)
	l = r.finish(l, cmd, []string{"created"}, forged)
	if l.PageSeq != 0 || l.LastError != ErrClassSignature || len(r.ing.inputs) != 0 {
		t.Fatalf("forged page: seq %d error %q ingests %d", l.PageSeq, l.LastError, len(r.ing.inputs))
	}

	// The real page 1, with an internal asset that is dropped.
	p1 := e.page(deltaPage(reportJSON(t,
		ctis.Asset{ID: "a", Type: ctis.AssetTypeDomainName, Value: "www.example.com"},
		ctis.Asset{ID: "b", Type: ctis.AssetTypeIPAddress, Value: "10.1.2.3"})))
	cmd = r.sync(l)
	l = r.finish(l, cmd, nil, p1)
	if l.PageSeq != 1 || len(r.ing.inputs) != 1 {
		t.Fatalf("page 1: seq %d ingests %d error %q", l.PageSeq, len(r.ing.inputs), l.LastError)
	}
	in := r.ing.inputs[0]
	if in.Options.Binding.Kind != ingest.BindingEdge || in.Report.Tool.Name != "edge:openctem.sensor" ||
		in.Report.Metadata.Channel != ctis.ChannelIntegration || in.CoverageType != ingest.CoverageTypePartial {
		t.Fatalf("ingest input: binding %v tool %q channel %q", in.Options.Binding.Kind, in.Report.Tool.Name, in.Report.Metadata.Channel)
	}
	if len(in.Report.Assets) != 1 || l.DroppedCounts[DropInternalAsset] != 1 {
		t.Fatalf("internal asset kept: %d assets, dropped %v", len(in.Report.Assets), l.DroppedCounts)
	}

	// The relay replays page 1: refused at upload (outside the window) and
	// never ingested again.
	cmd = r.sync(l)
	cmd.Status = command.CommandStatusRunning
	if err := r.upload(r.relay, cmd.ID.String(), edgelink.ObjectPage, 1, p1.Data); !errors.Is(err, ErrObject) {
		t.Fatalf("replayed page upload: %v", err)
	}
	l = r.finish(l, cmd, nil)

	// A hole: page 3 arrives without page 2.
	e.page(deltaPage()) // page 2, never delivered
	p3 := e.page(deltaPage())
	cmd = r.sync(l)
	l = r.finish(l, cmd, nil, p3)
	if l.PageSeq != 1 || !l.Resync || l.LastError != ErrClassGap {
		t.Fatalf("gap: seq %d resync %v error %q", l.PageSeq, l.Resync, l.LastError)
	}
	// The next scope document asks the edge for a snapshot.
	cmd = r.sync(l)
	var p SyncPayload
	_ = json.Unmarshal(cmd.Payload, &p)
	if len(p.Ferry.Put) != 1 || !strings.Contains(p.Ferry.Put[0].Name, "/s/") {
		t.Fatalf("no scope document queued after the gap: %+v", p.Ferry.Put)
	}
}

func TestPages_RolledBackPageWithValidSignatureIsRefused(t *testing.T) {
	r := newRig(t)
	l, e := r.activeLink()
	p1 := e.page(deltaPage())
	p2 := e.page(deltaPage())
	cmd := r.sync(l)
	l = r.finish(l, cmd, nil, p1, p2)
	if l.PageSeq != 2 {
		t.Fatalf("seq %d", l.PageSeq)
	}
	// Even if a page at an applied sequence reached the processor, the
	// cursor refuses it.
	k, _ := r.svc.keys(l)
	peer, _ := syncfeed.NewPeer(e.sign.Public())
	r.svc.applyPages(context.Background(), l, k, peer, syncfeed.LinkID(l.LinkID), []edgelink.Object{p1})
	if l.PageSeq != 2 || l.LastError != ErrClassReplay {
		t.Fatalf("rollback: seq %d error %q", l.PageSeq, l.LastError)
	}
}

func TestEdgeSyncUpload_OnlyTheAssignedSensorOfTheTenant(t *testing.T) {
	r := newRig(t)
	l, e := r.activeLink()
	cmd := r.sync(l)
	cmd.Status = command.CommandStatusRunning
	p1 := e.page(deltaPage())

	other := newRelay(t, shared.NewID(), r.grants, "collector:"+ToolName) // another tenant
	same := newRelay(t, r.tenant, r.grants, "collector:"+ToolName)        // same tenant, not assigned
	for name, sn := range map[string]*sensordom.Sensor{"other tenant": other, "not assigned": same} {
		if err := r.upload(sn, cmd.ID.String(), edgelink.ObjectPage, 1, p1.Data); !errors.Is(err, ErrNotOpen) {
			t.Errorf("%s: %v, want ErrNotOpen", name, err)
		}
	}
	sum := sha256.Sum256(p1.Data)
	if err := r.svc.Receive(context.Background(), Upload{Sensor: r.relay, KeyBound: false, CommandID: cmd.ID.String(),
		Kind: "page", Seq: "1", Body: bytes.NewReader(p1.Data), Size: int64(len(p1.Data)), Digest: hex.EncodeToString(sum[:])}); !errors.Is(err, ErrNotOpen) {
		t.Errorf("unsigned upload: %v", err)
	}
	if err := r.upload(r.relay, shared.NewID().String(), edgelink.ObjectPage, 1, p1.Data); !errors.Is(err, ErrNotOpen) {
		t.Errorf("unknown command: %v", err)
	}
	for _, kind := range []string{"hello", "scope", "../x"} {
		if err := r.upload(r.relay, cmd.ID.String(), kind, 1, p1.Data); !errors.Is(err, ErrObject) {
			t.Errorf("kind %q: %v", kind, err)
		}
	}
	if err := r.upload(r.relay, cmd.ID.String(), edgelink.ObjectPage, MaxPagesPerSync+1, p1.Data); !errors.Is(err, ErrObject) {
		t.Errorf("page past the window: %v", err)
	}
	if err := r.svc.Receive(context.Background(), Upload{Sensor: r.relay, KeyBound: true, CommandID: cmd.ID.String(),
		Kind: "page", Seq: "1", Body: bytes.NewReader(p1.Data), Size: int64(len(p1.Data)), Digest: strings.Repeat("0", 64)}); !errors.Is(err, ErrObject) {
		t.Errorf("digest mismatch: %v", err)
	}
	if err := r.upload(r.relay, cmd.ID.String(), edgelink.ObjectPage, 1, p1.Data); err != nil {
		t.Fatalf("assigned relay: %v", err)
	}
	// A finished job takes no more uploads.
	cmd.Status = command.CommandStatusCompleted
	if err := r.upload(r.relay, cmd.ID.String(), edgelink.ObjectPage, 2, p1.Data); !errors.Is(err, ErrNotOpen) {
		t.Errorf("upload after completion: %v", err)
	}
}

func TestRevoke_StopsSchedulingAndWipesKeys(t *testing.T) {
	r := newRig(t)
	l, _ := r.activeLink()
	// Deliver scope #1 first.
	cmd := r.sync(l)
	l = r.finish(l, cmd, []string{"created"})
	if len(l.PendingScope) != 0 {
		t.Fatal("scope #1 still pending after it was created")
	}
	if _, err := r.svc.Revoke(context.Background(), r.tenant, l.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	l = r.link(l.ID.String())
	if l.Status != edgelink.StatusRevoking || len(l.PendingScope) == 0 {
		t.Fatalf("revoking: %s pending %d", l.Status, len(l.PendingScope))
	}
	// The revoked document carries revoked=true for the edge.
	cmd = r.sync(l)
	l = r.finish(l, cmd, []string{"created"})
	if l.Status != edgelink.StatusRevoked || l.SignSeedEnc != "" || l.DecryptKeyEnc != "" || l.NextSyncAt != nil {
		t.Fatalf("after delivery: %s keys %q/%q next %v", l.Status, l.SignSeedEnc, l.DecryptKeyEnc, l.NextSyncAt)
	}
	if r.sync(l) != nil {
		t.Fatal("a revoked link was scheduled")
	}
}

func TestRevoke_StopsAfterThreeUndeliveredAttempts(t *testing.T) {
	r := newRig(t)
	l, _ := r.activeLink()
	if _, err := r.svc.Revoke(context.Background(), r.tenant, l.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxRevokeAttempts; i++ {
		l = r.link(l.ID.String())
		cmd := r.sync(l)
		if cmd == nil {
			t.Fatalf("attempt %d not queued", i+1)
		}
		l = r.finish(l, cmd, []string{"failed"})
	}
	if l.Status != edgelink.StatusRevoked || l.SignSeedEnc != "" {
		t.Fatalf("after %d failed deliveries: %s", MaxRevokeAttempts, l.Status)
	}
}

func TestRevoke_BeforeApprovalWipesAtOnce(t *testing.T) {
	r := newRig(t)
	_, l := r.create()
	if _, err := r.svc.Revoke(context.Background(), r.tenant, l.ID, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	l = r.link(l.ID.String())
	if l.Status != edgelink.StatusRevoked || l.SignSeedEnc != "" || len(l.OfferObject) != 0 {
		t.Fatalf("revoked during pairing: %s", l.Status)
	}
}

func TestSnapshotLastPartMarksNotSeenAndGoneMarksStale(t *testing.T) {
	const snapID = "0123456789abcdef0123456789abcdef"
	r := newRig(t)
	l, e := r.activeLink()
	p1 := e.page(&syncfeed.Page{Rev: 1, Mode: "snapshot", Snapshot: &syncfeed.SnapshotPart{ID: snapID, Part: 1},
		Source: syncfeed.SourceInfo{ID: "openctem.sensor"}})
	p2 := e.page(&syncfeed.Page{Rev: 1, Mode: "snapshot", Snapshot: &syncfeed.SnapshotPart{ID: snapID, Part: 2, Last: true},
		Gone:   []syncfeed.Gone{{Kind: "asset", Key: "old.example.com", Reason: "not_seen", At: time.Now()}},
		Source: syncfeed.SourceInfo{ID: "openctem.sensor"}})
	cmd := r.sync(l)
	l = r.finish(l, cmd, nil, p1, p2)
	if l.PageSeq != 2 || r.stale.notSeen != 1 || r.stale.gone != 1 || l.SnapshotID != "" {
		t.Fatalf("snapshot: seq %d notSeen %d gone %d", l.PageSeq, r.stale.notSeen, r.stale.gone)
	}
}

func TestPairing_ExpiredOfferFailsAndWipes(t *testing.T) {
	r := newRig(t)
	_, l := r.create()
	past := time.Now().Add(-time.Hour)
	l.OfferExpiresAt = &past
	if err := r.links.Update(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	if r.sync(l) != nil {
		t.Fatal("an expired pairing was scheduled")
	}
	l = r.link(l.ID.String())
	if l.Status != edgelink.StatusFailed || l.SignSeedEnc != "" || l.LastError != ErrClassPairingExpired {
		t.Fatalf("expired pairing: %s %q", l.Status, l.LastError)
	}
}

func TestKeysBoundToTheirRow(t *testing.T) {
	r := newRig(t)
	_, a := r.create()
	_, b := r.create2("other")
	b.SignSeedEnc = a.SignSeedEnc // a ciphertext copied to another row
	if _, err := r.svc.keys(b); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a copied key opened on another row: %v", err)
	}
}

func (r *rig) create2(name string) (*CreateResult, *edgelink.Link) {
	r.t.Helper()
	res, err := r.svc.Create(context.Background(), CreateInput{TenantID: r.tenant, Name: name, Mailbox: "bucket-a",
		RelaySensorID: r.relay.ID.String()}, auditapp.AuditContext{})
	if err != nil {
		r.t.Fatal(err)
	}
	return res, r.link(res.Link.ID)
}

func TestInternal(t *testing.T) {
	for v, want := range map[string]bool{
		"10.1.2.3": true, "192.168.0.0/16": true, "fd00::1": true, "100.64.1.1": true, "fileserver": true,
		"db.corp": true, "x.internal": true, "printer.local": true, "https://intranet.lan/x": true, "": true,
		"www.example.com": false, "198.51.100.7": false, "203.0.113.0/24": false, "api.example.org:443": false,
	} {
		if got := Internal(v); got != want {
			t.Errorf("Internal(%q) = %v, want %v", v, got, want)
		}
	}
}
