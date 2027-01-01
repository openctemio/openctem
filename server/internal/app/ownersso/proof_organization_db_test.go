package ownersso_test

import (
	"slices"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
)

// Which proof disconnecting asks for is judged for the organization of the
// connection: an authenticator may count in one organization only.
func TestDisconnect_ProofIsAskedForThisOrganization(t *testing.T) {
	w := newWorld(t)
	org, x, _ := twoConnections(w)
	owner := w.owner(org)

	if _, err := w.service(w.store()).Disconnect(w.ctx, owner, x, code(), auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.proofs.asked, []string{org.String()}) {
		t.Errorf("asked for %v, want %s", w.proofs.asked, org)
	}
	if !slices.Equal(w.proofs.judged, []string{org.String()}) {
		t.Errorf("judged for %v, want %s", w.proofs.judged, org)
	}
}

// Turning on asks for the proof of the draft's organization and judges it
// there, not wherever the request happens to come from.
func TestTurnOn_ProofIsAskedForThisOrganization(t *testing.T) {
	w := newWorld(t)
	org, owner := w.organizationWithOwner("proofturnon")
	d, r := w.tested(owner, entraInput())
	w.proofs.asked, w.proofs.judged = nil, nil

	if _, err := w.service(w.store()).TurnOn(w.ctx, owner, idOf(t, d.ID),
		ownersso.TurnOnInput{Revision: d.Revision, Seen: r.Seen(), TOTP: goodCode}, auditapp.AuditContext{}); err != nil {
		t.Fatal(err)
	}
	other := func(id string) bool { return id != org.String() }
	if len(w.proofs.asked) == 0 || slices.ContainsFunc(w.proofs.asked, other) {
		t.Errorf("asked for %v, want %s", w.proofs.asked, org)
	}
	if !slices.Equal(w.proofs.judged, []string{org.String()}) {
		t.Errorf("judged for %v, want %s", w.proofs.judged, org)
	}
}
