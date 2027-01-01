package ownersso_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

const (
	clientA     = "aaaaaaaa-1111-4222-8333-444444444444"
	clientB     = "bbbbbbbb-1111-4222-8333-444444444444"
	directoryY  = "99999999-2222-4333-8444-555555555555"
	typedSecret = "typed-client-secret-Qz81"
	googleID    = "1234-abc.apps.googleusercontent.com"
)

type fakeSealer struct{}

func (fakeSealer) EncryptString(s string) (string, error) { return "sealed:" + fmt.Sprint(len(s)), nil }

type fakeTester struct {
	started, asked int
	draft          shared.ID
}

func (f *fakeTester) StartDraftTest(_ context.Context, _ shared.ID, _, _ string, draft shared.ID, _ int) (*authapp.SSOTestStart, error) {
	f.started++
	f.draft = draft
	return &authapp.SSOTestStart{TestID: "t1"}, nil
}

// DraftTestResult answers any caller: the check of the draft is what is tested.
func (f *fakeTester) DraftTestResult(context.Context, shared.ID, string, string) (*authapp.SSOTestResult, shared.ID, error) {
	return &authapp.SSOTestResult{}, f.draft, nil
}

type fakeAdmissions struct {
	domains []string
	role    string
	same    bool
	room    error
	// Set by a test to see or act on a question; they may run concurrently.
	onNew  func(ctx context.Context, workspaceDomain string) error
	onRoom func()
}

func (f *fakeAdmissions) NewPeople(ctx context.Context, _ shared.ID, _ *ssodraft.Replaced, workspaceDomain string) ([]string, string, error) {
	if f.onNew != nil {
		if err := f.onNew(ctx, workspaceDomain); err != nil {
			return nil, "", err
		}
	}
	return f.domains, f.role, nil
}

func (f *fakeAdmissions) SameWorkspace(context.Context, shared.ID, *ssodraft.Replaced, string) (bool, error) {
	return f.same, nil
}

func (f *fakeAdmissions) RoomForConnection(context.Context, shared.ID) error {
	if f.onRoom != nil {
		f.onRoom()
	}
	return f.room
}

func entraInput() ownersso.DraftInput {
	return ownersso.DraftInput{Provider: "entra_id", ClientID: clientA, ClientSecret: typedSecret, DirectoryID: directoryX}
}

func googleInput() ownersso.DraftInput {
	return ownersso.DraftInput{Provider: "google_workspace", ClientID: googleID, ClientSecret: typedSecret}
}

func idOf(t *testing.T, s string) shared.ID {
	t.Helper()
	id, err := shared.IDFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (w *world) prepare(a ownersso.Actor, in ownersso.DraftInput) *ownersso.Draft {
	w.t.Helper()
	d, err := w.service(w.store()).Prepare(w.ctx, a, in, audit(a))
	if err != nil {
		w.t.Fatalf("prepare: %v", err)
	}
	return d
}

// passed records a passed test of the draft, age ago.
func (w *world) passed(a ownersso.Actor, d *ownersso.Draft, age time.Duration) {
	w.t.Helper()
	t := ssodraft.Test{By: a.UserID, Account: "someone@example.com", At: time.Now().Add(-age)}
	if d.Provider == "google_workspace" {
		t.WorkspaceDomain = "example.com"
	}
	ok, err := postgres.NewSSODraftRepository(w.db).RecordPass(w.ctx, a.TenantID, idOf(w.t, d.ID), d.Revision, t)
	if err != nil || !ok {
		w.t.Fatalf("record pass: %v %v", ok, err)
	}
}

func (w *world) tested(a ownersso.Actor, in ownersso.DraftInput) (*ownersso.Draft, *ssodraft.Review) {
	w.t.Helper()
	d := w.prepare(a, in)
	w.passed(a, d, time.Minute)
	return d, w.review(a, d)
}

func (w *world) review(a ownersso.Actor, d *ownersso.Draft) *ssodraft.Review {
	w.t.Helper()
	r, err := w.service(w.store()).Review(w.ctx, a, idOf(w.t, d.ID))
	if err != nil {
		w.t.Fatalf("review: %v", err)
	}
	return r
}

func (w *world) turnOn(a ownersso.Actor, d *ownersso.Draft, r *ssodraft.Review) (*ownersso.Connection, error) {
	out, err := w.service(w.store()).TurnOn(w.ctx, a, idOf(w.t, d.ID),
		ownersso.TurnOnInput{Revision: r.Revision, Seen: r.Seen(), TOTP: goodCode}, audit(a))
	if err != nil {
		return nil, err
	}
	return out.Connection, nil
}

func (w *world) organizationWithOwner(label string) (shared.ID, ownersso.Actor) {
	w.t.Helper()
	org := w.organization(label)
	return org, w.owner(org)
}

func (w *world) drafts(org shared.ID) int {
	return w.count(`SELECT count(*) FROM tenant_sso_drafts WHERE tenant_id = $1`, org.String())
}

func (w *world) connections(org shared.ID) int {
	return w.count(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1`, org.String())
}

func (w *world) noSecretIn(what string, v any) {
	w.t.Helper()
	if s := fmt.Sprintf("%+v", v); strings.Contains(s, typedSecret) || strings.Contains(s, "sealed:") {
		w.t.Fatalf("%s carries the client secret: %s", what, s)
	}
}

func TestOwnerSetup_DraftSecretNeverReturned(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("secret")
	d := w.prepare(a, entraInput())
	w.noSecretIn("the draft", *d)
	o, err := w.service(w.store()).Overview(w.ctx, a)
	if err != nil || len(o.Drafts) != 1 {
		t.Fatalf("overview: %+v %v", o, err)
	}
	w.noSecretIn("the overview", o.Drafts)
	w.noSecretIn("the audit log", w.rec.events)
	if n := w.count(`SELECT count(*) FROM tenant_sso_drafts WHERE tenant_id = $1 AND client_secret_encrypted LIKE 'sealed:%'`, org.String()); n != 1 {
		t.Fatalf("the secret is not stored sealed (%d)", n)
	}
	if len(w.rec.events) != 1 || string(w.rec.events[0].Action) != "sso.draft_saved" || w.rec.events[0].Severity != auditdom.SeverityMedium {
		t.Fatalf("audit: %+v", w.rec.events)
	}
}

func TestDraft_OnePerProvider(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("one")
	w.prepare(a, entraInput())
	_, err := w.service(w.store()).Prepare(w.ctx, a, entraInput(), audit(a))
	if !errors.Is(err, ssodraft.ErrExists) || w.drafts(org) != 1 {
		t.Fatalf("second draft: %v (%d drafts)", err, w.drafts(org))
	}
}

func TestOwnerSetup_OnlyShippedKinds(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("kinds")
	mutate := map[string]func(*ownersso.DraftInput){
		"okta":                 func(in *ownersso.DraftInput) { in.Provider = "okta" },
		"oidc":                 func(in *ownersso.DraftInput) { in.Provider = "oidc" },
		"no directory":         func(in *ownersso.DraftInput) { in.DirectoryID = "" },
		"common":               func(in *ownersso.DraftInput) { in.DirectoryID = "common" },
		"a domain":             func(in *ownersso.DraftInput) { in.DirectoryID = "example.com" },
		"personal accounts":    func(in *ownersso.DraftInput) { in.DirectoryID = "9188040d-6c67-4c5b-b112-36a304b66dad" },
		"client id":            func(in *ownersso.DraftInput) { in.ClientID = "my-app" },
		"long client id":       func(in *ownersso.DraftInput) { in.ClientID = strings.Repeat("a", 501) },
		"no secret":            func(in *ownersso.DraftInput) { in.ClientSecret = "" },
		"long secret":          func(in *ownersso.DraftInput) { in.ClientSecret = strings.Repeat("s", 1001) },
		"newline in secret":    func(in *ownersso.DraftInput) { in.ClientSecret = "abc\ndef" },
		"control in client id": func(in *ownersso.DraftInput) { in.ClientID = clientA + "\x00" },
		"google id": func(in *ownersso.DraftInput) {
			in.Provider, in.ClientID, in.DirectoryID = "google_workspace", "my-app", ""
		},
		"google with directory": func(in *ownersso.DraftInput) {
			in.Provider, in.ClientID = "google_workspace", googleID
		},
	}
	for name, m := range mutate {
		in := entraInput()
		m(&in)
		if _, err := w.service(w.store()).Prepare(w.ctx, a, in, audit(a)); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if w.drafts(org) != 0 {
		t.Fatal("a refused value was stored")
	}
	w.prepare(a, googleInput())
}

func TestDraft_SecondEditorIsTold(t *testing.T) {
	w := newWorld(t)
	_, a := w.organizationWithOwner("editor")
	svc := w.service(w.store())
	d := w.prepare(a, entraInput())
	id := idOf(t, d.ID)
	w.passed(a, d, time.Minute)

	// The same values again, without the secret: still a new version, untested.
	in := entraInput()
	in.ClientSecret = ""
	saved, err := svc.Edit(w.ctx, a, id, 1, in, audit(a))
	if err != nil || saved.Revision != 2 || saved.Test != nil || saved.State != "draft" {
		t.Fatalf("edit: %+v %v", saved, err)
	}
	if _, err := svc.Edit(w.ctx, a, id, 1, entraInput(), audit(a)); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("stale edit: %v", err)
	}
	for name, m := range map[string]func(*ownersso.DraftInput){
		"other client":    func(in *ownersso.DraftInput) { in.ClientID = clientB },
		"other directory": func(in *ownersso.DraftInput) { in.DirectoryID = directoryY },
	} {
		in := entraInput()
		in.ClientSecret = ""
		m(&in)
		if _, err := svc.Edit(w.ctx, a, id, 2, in, audit(a)); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s without the secret: %v", name, err)
		}
	}
}

func TestDraft_OldTabNeverMatches(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("oldtab")
	svc := w.service(w.store())
	d := w.prepare(a, entraInput())
	id := idOf(t, d.ID)
	if err := svc.Discard(w.ctx, a, id, 2, audit(a)); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("discard of another revision: %v", err)
	}
	if err := svc.Discard(w.ctx, a, id, 1, audit(a)); err != nil {
		t.Fatal(err)
	}
	w.prepare(a, entraInput())
	if _, err := svc.Edit(w.ctx, a, id, 1, entraInput(), audit(a)); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Fatalf("edit of the discarded draft: %v", err)
	}
	if w.drafts(org) != 1 {
		t.Fatal("drafts")
	}
}

// draftOps runs every operation that names a draft.
func (w *world) draftOps(a ownersso.Actor, d *ownersso.Draft, r *ssodraft.Review) map[string]func() error {
	svc := w.service(w.store())
	id := idOf(w.t, d.ID)
	return map[string]func() error{
		"edit": func() error {
			_, err := svc.Edit(w.ctx, a, id, d.Revision, entraInput(), audit(a))
			return err
		},
		"test": func() error {
			_, err := svc.StartTest(w.ctx, a, id, d.Revision, appURL)
			return err
		},
		"send back": func() error {
			_, err := svc.SendBack(w.ctx, a, id, d.Revision, audit(a))
			return err
		},
		"turn on": func() error {
			_, err := w.turnOn(a, d, r)
			return err
		},
	}
}

func TestOwnerSetup_SwitchOffStopsChanges(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("switch")
	d, r := w.tested(a, entraInput())
	svc := w.service(w.store())
	w.setup.err = organizationsetup.ErrSetByPlatform
	for name, op := range w.draftOps(a, d, r) {
		if err := op(); !errors.Is(err, ownersso.ErrSetByPlatform) {
			t.Errorf("%s with the switch off: %v", name, err)
		}
	}
	if _, err := svc.Prepare(w.ctx, a, googleInput(), audit(a)); !errors.Is(err, ownersso.ErrSetByPlatform) {
		t.Errorf("prepare with the switch off: %v", err)
	}
	if w.proofs.used() != 0 || w.tester.started != 0 || w.drafts(org) != 1 || w.connections(org) != 0 {
		t.Fatalf("something happened: codes %d, tests %d", w.proofs.used(), w.tester.started)
	}
	if err := svc.Discard(w.ctx, a, idOf(t, d.ID), 1, audit(a)); err != nil {
		t.Fatalf("discard with the switch off: %v", err)
	}
}

func TestEmergencyOff_LockedRefusesDraftWrites(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("locked")
	d, r := w.tested(a, entraInput())
	w.exec(`INSERT INTO tenant_sso_locks (tenant_id, reason, locked_by) VALUES ($1, 'incident', $2)`, org.String(), a.UserID.String())
	for name, op := range w.draftOps(a, d, r) {
		if err := op(); !errors.Is(err, ssolock.ErrLocked) {
			t.Errorf("%s while locked: %v", name, err)
		}
	}
	if w.proofs.used() != 0 || w.connections(org) != 0 {
		t.Fatal("something happened while locked")
	}
	if err := w.service(w.store()).Discard(w.ctx, a, idOf(t, d.ID), 1, audit(a)); err != nil {
		t.Fatalf("discard while locked: %v", err)
	}
}

func TestSSOSettings_CrossTenantDrafts(t *testing.T) {
	w := newWorld(t)
	_, a := w.organizationWithOwner("mine")
	_, other := w.organizationWithOwner("theirs")
	d, r := w.tested(a, entraInput())
	svc := w.service(w.store())
	id := idOf(t, d.ID)
	w.tester.draft = id
	ops := w.draftOps(other, d, r)
	ops["discard"] = func() error { return svc.Discard(w.ctx, other, id, 1, audit(other)) }
	ops["review"] = func() error {
		_, err := svc.Review(w.ctx, other, id)
		return err
	}
	ops["test result"] = func() error {
		_, err := svc.TestResult(w.ctx, other, "t1")
		if errors.Is(err, authapp.ErrSSOTestNotFound) {
			return ssodraft.ErrNotFound // the same 404 as an unknown id
		}
		return err
	}
	for name, op := range ops {
		if err := op(); !errors.Is(err, ssodraft.ErrNotFound) {
			t.Errorf("%s on another organization's draft: %v", name, err)
		}
	}
	if w.tester.started+w.tester.asked+w.proofs.used() != 0 {
		t.Fatal("another organization's draft was reached")
	}
}

func TestOwnerSetup_AdministratorOnlyPrepares(t *testing.T) {
	w := newWorld(t)
	_, a := w.organizationWithOwner("admin")
	d, r := w.tested(a, entraInput())
	admin := a
	admin.Owner = false
	svc := w.service(w.store())
	id := idOf(t, d.ID)
	_, reviewErr := svc.Review(w.ctx, admin, id)
	_, backErr := svc.SendBack(w.ctx, admin, id, 1, audit(admin))
	_, onErr := w.turnOn(admin, d, r)
	for name, err := range map[string]error{"review": reviewErr, "send back": backErr, "turn on": onErr} {
		if !errors.Is(err, ownersso.ErrOwnerOnly) {
			t.Errorf("%s by an administrator: %v", name, err)
		}
	}
	o, err := svc.Overview(w.ctx, admin)
	if err != nil || o.TurnOn != nil {
		t.Fatalf("an administrator is offered to turn on: %+v %v", o, err)
	}
	if _, err := svc.StartTest(w.ctx, admin, id, 1, appURL); err != nil {
		t.Fatalf("an administrator cannot test: %v", err)
	}
}

func TestApproval_SendBack(t *testing.T) {
	w := newWorld(t)
	_, a := w.organizationWithOwner("sendback")
	d, _ := w.tested(a, entraInput())
	got, err := w.service(w.store()).SendBack(w.ctx, a, idOf(t, d.ID), 1, audit(a))
	if err != nil || got.Revision != 2 || got.Test != nil || got.SentBackAt == nil || got.State != "draft" {
		t.Fatalf("send back: %+v %v", got, err)
	}
	last := w.rec.events[len(w.rec.events)-1]
	if string(last.Action) != "sso.draft_sent_back" || last.Severity != auditdom.SeverityMedium {
		t.Fatalf("audit: %+v", last)
	}
}

func TestTurnOn_CheapRefusalsReadNoCode(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("cheap")
	svc := w.service(w.store())
	d := w.prepare(a, entraInput())
	id := idOf(t, d.ID)
	try := func(want error, rev int, seen string) {
		t.Helper()
		_, err := svc.TurnOn(w.ctx, a, id, ownersso.TurnOnInput{Revision: rev, Seen: seen, TOTP: goodCode}, audit(a))
		if !errors.Is(err, want) {
			t.Errorf("want %v, got %v", want, err)
		}
	}
	try(ssodraft.ErrTestNeeded, 1, "x")
	w.passed(a, d, 8*24*time.Hour) // TestTurnOn_TestTooOld
	try(ssodraft.ErrTestNeeded, 1, w.review(a, d).Seen())
	w.passed(a, d, time.Minute)
	try(ssodraft.ErrChanged, 2, w.review(a, d).Seen())
	try(ssodraft.ErrChanged, 1, "not what was shown")
	w.admissions.room = identityprovider.ErrAlreadyExists // any refusal of the plan
	try(identityprovider.ErrAlreadyExists, 1, w.review(a, d).Seen())
	w.admissions.room = nil
	w.exec(`UPDATE tenant_sso_drafts SET client_secret_expires_on = CURRENT_DATE - 2 WHERE tenant_id = $1`, org.String())
	try(ssodraft.ErrSecretExpired, 1, w.review(a, d).Seen()) // TestTurnOn_ExpiredSecret
	if w.proofs.used() != 0 || w.connections(org) != 0 {
		t.Fatalf("codes read %d, connections %d", w.proofs.used(), w.connections(org))
	}
}

func TestTurnOnConnection_NeedsSecondFactor(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("factor")
	d, r := w.tested(a, entraInput())
	w.proofs.method = authapp.StepUpPassword
	_, err := w.turnOn(a, d, r)
	var needed *ownersso.TwoFactorNeeded
	if !errors.As(err, &needed) || needed.Way.Way != ownersso.WaySetUp || needed.Way.First != ownersso.FirstPassword {
		t.Fatalf("owner without an authenticator: %v", err)
	}
	if w.proofs.used() != 0 || w.connections(org) != 0 {
		t.Fatal("something was proved or written")
	}
}

// An authenticator the account already had returns no recovery codes; once
// it counts here the turn-on finishes although the request ends.
func TestTurnOn_AddedAuthenticatorOutlivesRequest(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("added")
	d, r := w.tested(a, entraInput())
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	w.proofs.method, w.proofs.add = authapp.StepUpFreshSignIn, cancel
	out, err := w.service(w.store()).TurnOn(ctx, a, idOf(t, d.ID),
		ownersso.TurnOnInput{Revision: r.Revision, Seen: r.Seen(), TOTP: goodCode, SetUp: true}, audit(a))
	if err != nil || out.Connection == nil || !out.Activated || len(out.RecoveryCodes) != 0 {
		t.Fatalf("turn on: %+v %v", out, err)
	}
	if w.connections(org) != 1 {
		t.Fatal("not turned on")
	}
}

func TestTrustChange_NeedsProofDespiteOpenStepUp(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("proof")
	d, r := w.tested(a, entraInput())
	// The session just stepped up: it does not count here.
	w.exec(`UPDATE sessions SET step_up_at = NOW() WHERE id = $1`, a.SessionID)
	_, err := w.service(w.store()).TurnOn(w.ctx, a, idOf(t, d.ID),
		ownersso.TurnOnInput{Revision: 1, Seen: r.Seen()}, audit(a))
	if !errors.Is(err, authapp.ErrStepUpRequired) || w.connections(org) != 0 || w.drafts(org) != 1 {
		t.Fatalf("turn on without a code: %v", err)
	}
}

func TestApproval_TurnsOnWhatWasShown(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("shown")
	w.admissions.domains, w.admissions.role = []string{"example.com"}, "viewer"
	d, r := w.tested(a, entraInput())
	if r.ClientID != clientA || r.DirectoryID != directoryX || r.Replaces != "" || r.PreparedBy != "u" ||
		r.PreparedByRole != "owner" || r.Test.Account != "someone@example.com" || r.Test.By != "u" {
		t.Fatalf("review: %+v", r)
	}
	c, err := w.turnOn(a, d, r)
	if err != nil {
		t.Fatalf("turn on: %v", err)
	}
	w.noSecretIn("the connection", *c)
	if !c.On || c.SetBy != ownersso.SetByOrganization || c.ClientID != clientA || c.DirectoryID != directoryX || c.Provider != "entra_id" {
		t.Fatalf("connection: %+v", c)
	}
	if n := w.count(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1 AND is_active AND issuer_url IS NULL
		AND default_role = 'viewer' AND auto_provision AND client_secret_encrypted LIKE 'sealed:%'
		AND set_up_by_organization_at IS NOT NULL`, org.String()); n != 1 {
		t.Fatal("the connection is not the draft")
	}
	if w.drafts(org) != 0 {
		t.Fatal("the draft is still there")
	}
	// TestTurnOn_Once
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrNotFound) {
		t.Fatalf("turn on twice: %v", err)
	}
	last := w.rec.events[len(w.rec.events)-1]
	m := last.Metadata
	if string(last.Action) != "sso.identity_provider_created" || last.Severity != auditdom.SeverityCritical ||
		m["second_factor"] != "totp" || m["client_id"] != clientA ||
		m["directory_id"] != directoryX || m["prepared_by"] == nil || m["tested_by"] == nil || m["tested_at"] == nil {
		t.Fatalf("audit: %+v", last)
	}
	w.noSecretIn("the audit log", w.rec.events)
	if len(w.rec.notices) != 1 || w.rec.notices[0].Action != authapp.ConnectionAdded {
		t.Fatalf("owners told: %+v", w.rec.notices)
	}
}

// What the review says is what is stored: with no domain that admits new
// people, the new connection admits nobody by itself.
func TestTurnOn_NobodyNewStoresNoAutoProvision(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("nobodynew")
	d, r := w.tested(a, entraInput())
	if len(r.NewPeopleDomains) != 0 {
		t.Fatalf("review: %+v", r)
	}
	if _, err := w.turnOn(a, d, r); err != nil {
		t.Fatal(err)
	}
	if n := w.count(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1 AND NOT auto_provision`, org.String()); n != 1 {
		t.Fatal("the connection admits new people the review did not name")
	}
}

// replaced is a connection with its own admission values.
func (w *world) replaced(org shared.ID, on bool) shared.ID {
	w.t.Helper()
	id := w.entra(org, directoryX, on)
	w.exec(`UPDATE tenant_identity_providers SET default_role = 'member', auto_provision = FALSE,
		display_name = 'Sign in at Example', allowed_domains = '{example.com,example.org}' WHERE id = $1`, id.String())
	return id
}

func TestTurnOn_ReplaceKeepsAdmission(t *testing.T) {
	for _, on := range []bool{true, false} {
		w := newWorld(t)
		org, a := w.organizationWithOwner("replace")
		id := w.replaced(org, on)
		if on {
			w.require(org) // TestTurnOn_ReplaceWhileRequired
		}
		d, r := w.tested(a, entraInput())
		if r.Replaces != "client-id" || r.SSORequired != on {
			t.Fatalf("review: %+v", r)
		}
		c, err := w.turnOn(a, d, r)
		if err != nil || c.ID != id.String() || !c.On {
			t.Fatalf("replace: %+v %v", c, err)
		}
		if n := w.count(`SELECT count(*) FROM tenant_identity_providers WHERE id = $1 AND client_id = $2 AND default_role = 'member'
			AND NOT auto_provision AND display_name = 'Sign in at Example' AND allowed_domains = '{example.com,example.org}'
			AND is_active AND set_up_by_organization_at IS NOT NULL AND client_secret_encrypted LIKE 'sealed:%'`, id.String(), clientA); n != 1 {
			t.Fatal("the connection lost its own values, or did not take the new ones")
		}
		want := authapp.ConnectionChanged
		if !on {
			want = authapp.ConnectionTurnedOn
		}
		if len(w.rec.notices) != 1 || w.rec.notices[0].Action != want {
			t.Fatalf("owners told: %+v", w.rec.notices)
		}
		last := w.rec.events[len(w.rec.events)-1]
		if string(last.Action) != "sso.identity_provider_updated" || last.Metadata["replaces"] != "client-id" {
			t.Fatalf("audit: %+v", last)
		}
	}
}

func TestTurnOn_OtherDirectoryRefused(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("otherdir")
	w.entra(org, directoryY, true)
	d, r := w.tested(a, entraInput())
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrOtherDirectory) || w.proofs.used() != 0 {
		t.Fatalf("other directory: %v (codes %d)", err, w.proofs.used())
	}
}

func (w *world) google(org shared.ID) {
	w.t.Helper()
	w.exec(`INSERT INTO tenant_identity_providers (id, tenant_id, provider, display_name, client_id, client_secret_encrypted, allowed_domains, is_active)
		VALUES ($1, $2, 'google_workspace', 'Google', $3, 'x', '{other.example.com}', TRUE)`, shared.NewID().String(), org.String(), googleID)
}

func TestTurnOn_OtherWorkspaceRefused(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("otherws")
	w.google(org)
	d, r := w.tested(a, googleInput())
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrOtherDirectory) {
		t.Fatalf("other workspace: %v", err)
	}
	w.admissions.same = true
	if _, err := w.turnOn(a, d, w.review(a, d)); err != nil {
		t.Fatalf("same workspace: %v", err)
	}
}

func TestTurnOn_NewGoogleConnectionAdmitsItsWorkspaceOnly(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("googlenew")
	d, r := w.tested(a, googleInput())
	if r.Test.WorkspaceDomain != "example.com" { // TestReview_ShowsWorkspaceOfTheTest
		t.Fatalf("review: %+v", r.Test)
	}
	if _, err := w.turnOn(a, d, r); err != nil {
		t.Fatal(err)
	}
	if n := w.count(`SELECT count(*) FROM tenant_identity_providers WHERE tenant_id = $1 AND allowed_domains = '{example.com}'`, org.String()); n != 1 {
		t.Fatal("allowed domains are not the workspace of the test")
	}
}

func TestDirectory_NotExclusive(t *testing.T) {
	w := newWorld(t)
	_, a := w.organizationWithOwner("first")
	orgB, b := w.organizationWithOwner("second")
	d, r := w.tested(a, entraInput())
	if _, err := w.turnOn(a, d, r); err != nil {
		t.Fatal(err)
	}
	d, r = w.tested(b, entraInput())
	if _, err := w.turnOn(b, d, r); err != nil || w.connections(orgB) != 1 {
		t.Fatalf("a second organization with the same directory: %v", err)
	}
}

func TestTurnOn_WaitingPlatformChange(t *testing.T) {
	for _, kind := range []string{"idp_create", "idp_update"} {
		w := newWorld(t)
		org, a := w.organizationWithOwner("waiting")
		var target any
		payload := `{"provider":"entra_id"}`
		if kind == "idp_update" {
			target = w.entra(org, directoryX, true).String()
			payload = `{}`
		}
		d, r := w.tested(a, entraInput())
		w.exec(`INSERT INTO sso_pending_changes (id, tenant_id, kind, target_id, payload, expires_at)
			VALUES ($1, $2, $3, $4, $5::jsonb, NOW() + INTERVAL '1 day')`, shared.NewID().String(), org.String(), kind, target, payload)
		if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrChangeWaiting) || w.drafts(org) != 1 {
			t.Fatalf("%s waiting: %v", kind, err)
		}
		w.exec(`UPDATE sso_pending_changes SET expires_at = NOW() - INTERVAL '1 minute' WHERE tenant_id = $1`, org.String())
		if _, err := w.turnOn(a, d, r); err != nil {
			t.Fatalf("%s expired: %v", kind, err)
		}
	}
}

func TestReview_FormerPreparer(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("former")
	admin := w.owner(org)
	d, _ := w.tested(admin, entraInput())
	w.exec(`DELETE FROM tenant_members WHERE user_id = $1`, admin.UserID.String())
	r := w.review(a, d)
	if r.PreparedBy != "" || r.PreparedByRole != "" {
		t.Fatalf("a former member is still named: %+v", r)
	}
	o, err := w.service(w.store()).Overview(w.ctx, a)
	if err != nil || len(o.Drafts) != 1 || o.Drafts[0].PreparedBy != "" {
		t.Fatalf("overview: %+v %v", o, err)
	}
}

func TestOverview_DraftStates(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("states")
	admin := w.user("hash")
	w.join(admin, org, "admin")
	d := w.prepare(a, entraInput())
	state := func() ownersso.Draft {
		t.Helper()
		o, err := w.service(w.store()).Overview(w.ctx, a)
		if err != nil || len(o.Drafts) != 1 {
			t.Fatalf("overview: %v", err)
		}
		if o.ReturnAddresses.EntraID != appURL+"/auth/sso/callback/entra_id" ||
			o.ReturnAddresses.GoogleWorkspace != appURL+"/auth/sso/callback/google_workspace" {
			t.Fatalf("return addresses: %+v", o.ReturnAddresses)
		}
		if o.TurnOn == nil || o.TurnOn.Way != ownersso.WayCode {
			t.Fatalf("turn_on: %+v", o.TurnOn)
		}
		return o.Drafts[0]
	}
	if got := state(); got.State != "draft" || got.Test != nil {
		t.Fatalf("new: %+v", got)
	}
	w.passed(a, d, time.Minute)
	if got := state(); got.State != "tested" || got.Test == nil || got.Test.Status != "passed" {
		t.Fatalf("tested by the owner: %+v", got)
	}
	w.passed(ownersso.Actor{TenantID: org, UserID: admin}, d, time.Minute)
	if got := state(); got.State != "waiting" {
		t.Fatalf("tested by an administrator: %+v", got)
	}
	w.passed(a, d, 8*24*time.Hour)
	if got := state(); got.State != "draft" {
		t.Fatalf("old test: %+v", got)
	}
}

func TestDraftWaiting_OwnersToldOncePerRevision(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("notices")
	admin := w.user("hash")
	w.join(admin, org, "admin")
	preparer := ownersso.Actor{TenantID: org, UserID: admin}
	d := w.prepare(preparer, entraInput())
	id := idOf(t, d.ID)
	finish := func(by shared.ID, revision int, passed bool) {
		t.Helper()
		o := ssodraft.TestOutcome{By: by, Account: "someone@example.com", Passed: passed, At: time.Now().UTC()}
		if err := w.service(w.store()).FinishedTest(w.ctx, org, id, revision, o); err != nil {
			t.Fatal(err)
		}
	}
	finish(admin, 1, false)
	if len(w.rec.waiting) != 0 {
		t.Fatalf("a failed test was announced: %+v", w.rec.waiting)
	}
	finish(admin, 1, true)
	finish(admin, 1, true)
	if len(w.rec.waiting) != 1 {
		t.Fatalf("notices for one revision: %d", len(w.rec.waiting))
	}
	if n := w.rec.waiting[0]; n.TenantID != org || n.Provider != "entra_id" || n.ActorID != admin ||
		n.PreparedBy != admin || n.PreparedByName == "" {
		t.Fatalf("notice: %+v", n)
	}
	in := entraInput()
	in.ClientID = clientB
	if _, err := w.service(w.store()).Edit(w.ctx, preparer, id, 1, in, audit(preparer)); err != nil {
		t.Fatal(err)
	}
	finish(admin, 1, true) // a late result of the old revision
	if len(w.rec.waiting) != 1 {
		t.Fatalf("a late result was announced: %d", len(w.rec.waiting))
	}
	finish(admin, 2, true)
	if len(w.rec.waiting) != 2 {
		t.Fatalf("the new revision was not announced: %d", len(w.rec.waiting))
	}

	if _, err := w.service(w.store()).SendBack(w.ctx, a, id, 2, audit(a)); err != nil {
		t.Fatal(err)
	}
	if len(w.rec.sentBack) != 1 || w.rec.sentBack[0].PreparedBy != admin || w.rec.sentBack[0].ActorID != a.UserID {
		t.Fatalf("sent back: %+v", w.rec.sentBack)
	}

	// A test by an owner leaves nothing waiting. Sending back made revision 3.
	if _, err := w.service(w.store()).Edit(w.ctx, preparer, id, 3, entraInput(), audit(preparer)); err != nil {
		t.Fatal(err)
	}
	finish(a.UserID, 4, true)
	if len(w.rec.waiting) != 2 {
		t.Fatalf("an owner's own test was announced: %d", len(w.rec.waiting))
	}
}
