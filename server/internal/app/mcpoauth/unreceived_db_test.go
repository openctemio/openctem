package mcpoauth_test

// A sign-in that was allowed and never arrived, over a migrated database: only
// the person who allowed it is told, in the organization they allowed it for.

import (
	"context"
	"testing"
	"time"

	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// age moves the requests a person approved d into the past.
func (h *harness) age(user shared.ID, d time.Duration) {
	h.exec(`UPDATE mcp_oauth_requests
	           SET approved_at = approved_at - make_interval(secs => $2), code_expires_at = code_expires_at - make_interval(secs => $2)
	         WHERE user_id = $1 AND approved_at IS NOT NULL`, user.String(), d.Seconds())
}

func (h *harness) unreceived(user shared.ID, tenant string) *mcpoauthdom.Unreceived {
	h.t.Helper()
	u, err := h.svc.LastUnreceived(context.Background(), shared.MustIDFromString(tenant), user)
	if err != nil {
		h.t.Fatal(err)
	}
	return u
}

func TestUnreceivedSignIn(t *testing.T) {
	h := newHarness(t)
	alice := h.member(h.tenant, "member", "findings:read")
	h.join(h.other, alice.String(), "member")
	bob := h.member(h.tenant, "member", "findings:read")
	admin := h.member(h.tenant, "admin")

	code := h.approve(alice, h.tenant, authorizeQuery(nil))
	if u := h.unreceived(alice, h.tenant); u != nil {
		t.Fatalf("told while the code still works: %+v", u)
	}
	h.age(alice, 2*time.Minute)
	u := h.unreceived(alice, h.tenant)
	if u == nil || u.ClientName != "Desk Assistant" || time.Since(u.AllowedAt) < time.Minute || time.Since(u.AllowedAt) > 4*time.Minute {
		t.Fatalf("alice is told %+v", u)
	}
	// Nobody else, not even an administrator, and not in another organization.
	if u := h.unreceived(bob, h.tenant); u != nil {
		t.Fatalf("bob is told of alice's sign-in: %+v", u)
	}
	if u := h.unreceived(admin, h.tenant); u != nil {
		t.Fatalf("an administrator is told of alice's sign-in: %+v", u)
	}
	if u := h.unreceived(alice, h.other); u != nil {
		t.Fatalf("told in another organization: %+v", u)
	}
	// Being told gives nothing back: the code stays dead.
	if _, oerr := h.exchange(code, verifier, nil); oerr == nil {
		t.Fatal("an expired code was accepted")
	}

	// The same application connected later: nothing to say any more.
	if _, oerr := h.exchange(h.approve(alice, h.tenant, authorizeQuery(nil)), verifier, nil); oerr != nil {
		t.Fatal(oerr)
	}
	if u := h.unreceived(alice, h.tenant); u != nil {
		t.Fatalf("told after the application connected: %+v", u)
	}
}

func TestUnreceivedSignInIsRecentAndAllowed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "member", "findings:read")
	tenant := shared.MustIDFromString(h.tenant)

	// Opened and cancelled, or only opened: the person allowed nothing.
	id, aerr := h.svc.StartAuthorization(ctx, authorizeQuery(nil))
	if aerr != nil {
		t.Fatal(aerr)
	}
	if _, err := h.svc.ConsentRequest(ctx, id, user, tenant); err != nil {
		t.Fatal(err)
	}
	if u := h.unreceived(user, h.tenant); u != nil {
		t.Fatalf("told of a sign-in nobody allowed: %+v", u)
	}
	h.approve(user, h.tenant, authorizeQuery(nil))
	h.age(user, 2*time.Hour)
	if u := h.unreceived(user, h.tenant); u != nil {
		t.Fatalf("told of an old sign-in: %+v", u)
	}
}
