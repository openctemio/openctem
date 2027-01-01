package ownersso_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// twoConnections is an organization with connections X and Y, both on.
func twoConnections(w *world) (tenant, x, y shared.ID) {
	tenant = w.organization("Own")
	return tenant, w.entra(tenant, directoryX, true), w.okta(tenant, true)
}

func TestDisconnect_NeedsTypedProof(t *testing.T) {
	w := newWorld(t)
	tenant, x, _ := twoConnections(w)
	owner := w.owner(tenant)
	svc := w.service(w.store())

	try := func(proof authapp.StepUpProof) error {
		_, err := svc.Disconnect(w.ctx, owner, x, proof, audit(owner))
		return err
	}

	if err := try(authapp.StepUpProof{}); !errors.Is(err, authapp.ErrStepUpRequired) {
		t.Errorf("no proof: got %v, want ErrStepUpRequired", err)
	}
	if err := try(authapp.StepUpProof{TOTP: "000000"}); !errors.Is(err, authapp.ErrStepUpFailed) {
		t.Errorf("wrong code: got %v, want ErrStepUpFailed", err)
	}

	// An account with neither a code nor a password has nothing to type; a
	// fresh sign-in at a provider never counts.
	w.proofs.method = authapp.StepUpFreshSignIn
	used := w.proofs.used()
	if err := try(authapp.StepUpProof{}); !errors.Is(err, authapp.ErrStepUpUnavailable) {
		t.Errorf("only a fresh sign-in: got %v, want ErrStepUpUnavailable", err)
	}
	if w.proofs.used() != used {
		t.Error("the fresh session was offered as proof")
	}
	w.proofs.method = authapp.StepUpTOTP

	// What refuses anyway is refused before the code is read.
	cheap := func(name string, want error, act func() error) {
		t.Helper()
		used := w.proofs.used()
		if err := act(); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", name, err, want)
		}
		if w.proofs.used() != used {
			t.Errorf("%s: a code was read", name)
		}
	}
	notOwner := owner
	notOwner.Owner = false
	cheap("not an owner", ownersso.ErrOwnerOnly, func() error {
		_, err := svc.Disconnect(w.ctx, notOwner, x, code(), audit(notOwner))
		return err
	})
	w.setup.err = errors.New("switch off")
	cheap("platform switch off", ownersso.ErrSetByPlatform, func() error { return try(code()) })
	w.setup.err = nil
	cheap("unknown connection", identityprovider.ErrNotFound, func() error {
		_, err := svc.Disconnect(w.ctx, owner, shared.NewID(), code(), audit(owner))
		return err
	})
	lone := w.organization("Lone")
	only := w.entra(lone, directoryX, true)
	w.require(lone)
	loneOwner := w.owner(lone)
	cheap("last connection", identityprovider.ErrLastConnection, func() error {
		_, err := svc.Disconnect(w.ctx, loneOwner, only, code(), audit(loneOwner))
		return err
	})

	if !w.connectionExists(x) || !w.connectionExists(only) {
		t.Fatal("a refused disconnect removed a connection")
	}
}

func TestDisconnect_KeepsAWayForAnOwner(t *testing.T) {
	// The owner has no password and signs in through X only.
	setup := func(w *world, on bool, password string) (ownersso.Actor, shared.ID) {
		tenant := w.organization("Way")
		x := w.entra(tenant, directoryX, on)
		u := w.user(password)
		w.join(u, tenant, "owner")
		w.identity(u, entraIssuer(directoryX))
		sid := w.session(u, "password", shared.ID{}, shared.ID{})
		return ownersso.Actor{TenantID: tenant, UserID: u, SessionID: sid.String(), Owner: true}, x
	}

	for _, tc := range []struct {
		name     string
		on       bool
		password string
		refused  bool
	}{
		{"no other way in", true, "", true},
		{"the owner has a password", true, "hash", false},
		{"the connection is off already", false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			owner, x := setup(w, tc.on, tc.password)
			used := w.proofs.used()
			_, err := w.service(w.store()).Disconnect(w.ctx, owner, x, code(), audit(owner))
			if tc.refused {
				if !errors.Is(err, identityprovider.ErrLastWayForOwners) {
					t.Fatalf("got %v, want ErrLastWayForOwners", err)
				}
				if w.proofs.used() != used {
					t.Error("a code was read for a refusal")
				}
			} else if err != nil {
				t.Fatalf("disconnect: %v", err)
			}
			if w.connectionExists(x) != tc.refused {
				t.Fatalf("connection exists = %v, want %v", !tc.refused, tc.refused)
			}
		})
	}
}

func TestLastConnection_CannotBeRemovedWhileRequired(t *testing.T) {
	w := newWorld(t)
	tenant := w.organization("Required")
	x := w.entra(tenant, directoryX, true)
	off := w.okta(tenant, false)
	w.require(tenant)
	owner := w.owner(tenant)
	svc := w.service(w.store())

	if _, err := svc.Disconnect(w.ctx, owner, x, code(), audit(owner)); !errors.Is(err, identityprovider.ErrLastConnection) {
		t.Fatalf("last working connection: got %v, want ErrLastConnection", err)
	}
	if !w.connectionExists(x) {
		t.Fatal("the last working connection was removed")
	}
	if _, err := svc.Disconnect(w.ctx, owner, off, code(), audit(owner)); err != nil {
		t.Fatalf("a connection that is off: %v", err)
	}
}

func TestDisconnect_TwoAtOnce(t *testing.T) {
	for range 5 {
		w := newWorld(t)
		tenant, x, y := twoConnections(w)
		w.require(tenant)
		first, second := w.owner(tenant), w.owner(tenant)
		// Where single sign-on is required, a password counts only with a second step.
		for _, o := range []ownersso.Actor{first, second} {
			w.exec(`INSERT INTO user_mfa (user_id, enabled) VALUES ($1, true)`, o.UserID.String())
		}
		svc := w.service(w.store())

		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, c := range []struct {
			actor ownersso.Actor
			id    shared.ID
		}{{first, x}, {second, y}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = svc.Disconnect(w.ctx, c.actor, c.id, code(), audit(c.actor))
			}()
		}
		wg.Wait()

		done, kept := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				done++
			case errors.Is(err, identityprovider.ErrLastConnection):
				kept++
			default:
				t.Fatalf("unexpected: %v", err)
			}
		}
		if done != 1 || kept != 1 {
			t.Fatalf("done=%d refused=%d, want one of each (%v)", done, kept, errs)
		}
	}
}

func TestDisconnect_EndsOwnSession(t *testing.T) {
	w := newWorld(t)
	tenant, x, _ := twoConnections(w)
	owner := w.owner(tenant)
	own := w.session(owner.UserID, "sso", tenant, x)
	owner.SessionID = own.String()
	member := w.user("hash")
	w.join(member, tenant, "member")
	theirs := w.session(member, "sso", tenant, x)
	password := w.session(member, "password", shared.ID{}, shared.ID{})
	svc := w.service(w.store())

	removal, err := svc.Removal(w.ctx, owner, x)
	if err != nil {
		t.Fatalf("removal: %v", err)
	}
	if !removal.EndsOwnSession || removal.Provider != "entra_id" {
		t.Errorf("removal = %+v", removal)
	}

	done, err := svc.Disconnect(w.ctx, owner, x, code(), audit(owner))
	if err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if !done.OwnSessionEnded || done.SignedOut != 2 {
		t.Errorf("disconnected = %+v, want the own session ended and 2 people signed out", done)
	}
	if w.alive(own) || w.alive(theirs) || !w.alive(password) {
		t.Errorf("alive: own=%v theirs=%v password=%v, want false false true", w.alive(own), w.alive(theirs), w.alive(password))
	}
	if len(w.rec.revoked) != 2 || len(w.rec.sockets) != 1 {
		t.Errorf("cut: revoked=%v sockets=%v", w.rec.revoked, w.rec.sockets)
	}
	if len(w.rec.notices) != 1 || w.rec.notices[0].Action != authapp.ConnectionRemoved || w.rec.notices[0].ActorID != owner.UserID {
		t.Errorf("notices = %+v", w.rec.notices)
	}
	if len(w.rec.events) != 1 || w.rec.events[0].Action != auditdom.ActionSSOIdentityProviderDeleted ||
		w.rec.events[0].Severity != auditdom.SeverityCritical || w.rec.events[0].ResourceID != x.String() {
		t.Fatalf("events = %+v", w.rec.events)
	}
	meta := w.rec.events[0].Metadata
	if meta["provider"] != "entra_id" || meta["sessions_ended"] != 2 || meta["proof"] != "totp" {
		t.Errorf("metadata = %v", meta)
	}
}

// goneAfterCommit cancels the request as soon as the removal is committed.
type goneAfterCommit struct {
	ownersso.Store
	cancel context.CancelFunc
}

func (s goneAfterCommit) Disconnect(ctx context.Context, d identityprovider.Disconnection) (identityprovider.Disconnected, error) {
	out, err := s.Store.Disconnect(ctx, d)
	s.cancel()
	return out, err
}

func TestDisconnect_CutFails(t *testing.T) {
	w := newWorld(t)
	tenant, x, _ := twoConnections(w)
	owner := w.owner(tenant)
	member := w.user("hash")
	w.join(member, tenant, "member")
	sid := w.session(member, "sso", tenant, x)

	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	svc := w.service(goneAfterCommit{Store: w.store(), cancel: cancel})
	if _, err := svc.Disconnect(ctx, owner, x, code(), audit(owner)); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if w.alive(sid) {
		t.Error("the session is not revoked in the database")
	}
	if len(w.rec.revoked) != 1 || len(w.rec.events) != 1 || len(w.rec.notices) != 1 || w.rec.deadCtxs != 0 {
		t.Errorf("after the request was gone: revoked=%v events=%d notices=%d on a canceled context=%d",
			w.rec.revoked, len(w.rec.events), len(w.rec.notices), w.rec.deadCtxs)
	}
}

func TestSSOSettings_CrossTenant(t *testing.T) {
	w := newWorld(t)
	a, x, _ := twoConnections(w)
	b := w.organization("Other")
	intruder := w.owner(b)
	svc := w.service(w.store())
	sid := w.session(w.owner(a).UserID, "sso", a, x)

	if _, err := svc.Removal(w.ctx, intruder, x); !errors.Is(err, identityprovider.ErrNotFound) {
		t.Errorf("removal of another organization's connection: %v", err)
	}
	used := w.proofs.used()
	if _, err := svc.Disconnect(w.ctx, intruder, x, code(), audit(intruder)); !errors.Is(err, identityprovider.ErrNotFound) {
		t.Errorf("disconnect of another organization's connection: %v", err)
	}
	if w.proofs.used() != used {
		t.Error("a code was read for another organization's connection")
	}
	overview, err := svc.Overview(w.ctx, intruder)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if len(overview.Connections) != 0 {
		t.Errorf("another organization's connections are listed: %+v", overview.Connections)
	}
	if !w.connectionExists(x) || !w.alive(sid) {
		t.Error("another organization's connection or session was touched")
	}

	// An owner of B who claims A is not an owner of A in the database.
	forged := intruder
	forged.TenantID = a
	if _, err := svc.Disconnect(w.ctx, forged, x, code(), audit(forged)); err == nil || !w.connectionExists(x) {
		t.Errorf("a person who is no owner of the organization disconnected it (err=%v)", err)
	}
}

func TestSSOSettings_CountsPerConnection(t *testing.T) {
	w := newWorld(t)
	tenant, x, y := twoConnections(w)
	owner := w.owner(tenant)
	x1, y1 := entraIssuer(directoryX), oktaOrg+"/oauth2/default"
	for _, m := range []struct{ password, issuer string }{{"hash", x1}, {"", x1}, {"hash", y1}} {
		u := w.user(m.password)
		w.join(u, tenant, "member")
		w.identity(u, m.issuer)
	}
	svc := w.service(w.store())

	overview, err := svc.Overview(w.ctx, owner)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	counts := map[string][2]int{}
	for _, c := range overview.Connections {
		counts[c.ID] = [2]int{c.CanSignIn, c.Members}
	}
	want := map[string][2]int{x.String(): {2, 4}, y.String(): {1, 4}}
	if len(counts) != 2 || counts[x.String()] != want[x.String()] || counts[y.String()] != want[y.String()] {
		t.Errorf("counts = %v, want %v", counts, want)
	}
	removal, err := svc.Removal(w.ctx, owner, x)
	if err != nil {
		t.Fatalf("removal: %v", err)
	}
	if removal.CanSignIn != 2 || removal.Members != 4 || removal.MayLoseAccess != 1 || removal.EndsOwnSession {
		t.Errorf("removal = %+v", removal)
	}
}

func TestOwnerSetup_SecretNeverReturned(t *testing.T) {
	w := newWorld(t)
	tenant, x, _ := twoConnections(w)
	owner := w.owner(tenant)
	svc := w.service(w.store())

	overview, err := svc.Overview(w.ctx, owner)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if len(overview.Connections) != 2 {
		t.Fatalf("connections = %+v", overview.Connections)
	}
	removal, err := svc.Removal(w.ctx, owner, x)
	if err != nil {
		t.Fatalf("removal: %v", err)
	}
	done, err := svc.Disconnect(w.ctx, owner, x, code(), audit(owner))
	if err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	out, err := json.Marshal([]any{overview, removal, done, w.rec.events, w.rec.notices})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secretMarker) {
		t.Errorf("the client secret is in what the service gives out: %s", out)
	}
}
