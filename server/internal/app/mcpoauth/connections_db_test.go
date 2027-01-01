package mcpoauth_test

// Connected applications (RFC-062 §12) over a migrated database: who sees
// and ends which connection, and the platform view.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestConnectionsMineAllAndRevoke(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(h.tenant)
	alice := h.member(h.tenant, "member", "findings:read")
	bob := h.member(h.tenant, "member", "findings:read")
	admin := h.member(h.tenant, "admin")

	aliceTok, oerr := h.exchange(h.approve(alice, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if _, oerr := h.exchange(h.approve(bob, h.tenant, authorizeQuery(nil)), verifier, nil); oerr != nil {
		t.Fatal(oerr)
	}

	mine, err := h.svc.ListConnections(ctx, tenant, &alice)
	if err != nil || len(mine) != 1 || mine[0].UserID != alice.String() || mine[0].ClientHost != "assistant.example" {
		t.Fatalf("alice's connections %+v %v", mine, err)
	}
	all, err := h.svc.ListConnections(ctx, tenant, nil)
	if err != nil || len(all) != 2 || all[0].UserEmail == "" {
		t.Fatalf("organization connections %+v %v", all, err)
	}
	// Another organization sees none of them.
	if other, _ := h.svc.ListConnections(ctx, shared.MustIDFromString(h.other), nil); len(other) != 0 {
		t.Fatalf("other organization lists %d connections", len(other))
	}

	aliceGrant := shared.MustIDFromString(mine[0].ID)
	// Bob cannot end Alice's connection; nor can anyone from another organization.
	if err := h.svc.RevokeConnection(ctx, tenant, aliceGrant, bob, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("bob revoked alice's connection: %v", err)
	}
	if err := h.svc.RevokeConnection(ctx, shared.MustIDFromString(h.other), aliceGrant, admin, true, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("cross-tenant revoke: %v", err)
	}
	if _, err := h.principal(aliceTok.AccessToken); err != nil {
		t.Fatalf("alice's token broken by refused revocations: %v", err)
	}
	// Alice ends her own.
	if err := h.svc.RevokeConnection(ctx, tenant, aliceGrant, alice, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.principal(aliceTok.AccessToken); err == nil {
		t.Fatal("token survived its owner's revocation")
	}
	// The administrator ends Bob's.
	all, _ = h.svc.ListConnections(ctx, tenant, nil)
	if len(all) != 1 {
		t.Fatalf("after revoke: %d connections", len(all))
	}
	if err := h.svc.RevokeConnection(ctx, tenant, shared.MustIDFromString(all[0].ID), admin, true, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if left, _ := h.svc.ListConnections(ctx, tenant, nil); len(left) != 0 {
		t.Fatalf("%d connections left", len(left))
	}
}

func TestPlatformClientListAndBlock(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "owner")
	tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	list, _, err := h.svc.ListAllClients(ctx, mcpoauthdom.ClientFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ref shared.ID
	for _, u := range list {
		if u.Client.ClientID == clientID {
			ref = u.Client.ID
			if u.ActiveConnections < 1 || u.Organizations < 1 {
				t.Fatalf("usage %+v", u)
			}
		}
	}
	if ref.IsZero() {
		t.Fatal("client not listed")
	}
	// A connection refused since a credential change is not counted as active.
	active := func() (n int) {
		list, _, err := h.svc.ListAllClients(ctx, mcpoauthdom.ClientFilter{}, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range list {
			if u.Client.ID == ref {
				n = u.ActiveConnections
			}
		}
		return n
	}
	changed := h.member(h.tenant, "owner")
	before := active()
	h.connect(changed, h.tenant)
	if n := active(); n != before+1 {
		t.Fatalf("%d active connections after one more, want %d", n, before+1)
	}
	h.exec(`UPDATE users SET credentials_changed_at = clock_timestamp() WHERE id = $1`, changed.String())
	if n := active(); n != before {
		t.Errorf("%d active connections after a credential change, want %d", n, before)
	}
	if err := h.svc.SetClientBlocked(ctx, ref, true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.principal(tok.AccessToken); err == nil {
		t.Fatal("blocked client's token works")
	}
	if err := h.svc.SetClientBlocked(ctx, shared.NewID(), true); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("unknown client: %v", err)
	}
}

// The platform list pages server-side, searches host and name literally, and
// filters blocked clients: a flood of junk cannot push real clients off it.
func TestPlatformClientListPagesAndSearches(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "owner")
	h.approve(user, h.tenant, authorizeQuery(nil))
	h.approve(user, h.tenant, authorizeQuery(map[string]string{"client_id": otherCIMD, "redirect_uri": otherRedir}))
	for i := 0; i < 5; i++ {
		h.exec(`INSERT INTO mcp_oauth_clients (client_id, kind, name, redirect_uris, blocked_at)
			VALUES ($1, 'metadata_document', $2, ARRAY['https://flood.example/cb'], CASE WHEN $3 THEN now() END)`,
			"https://flood-"+uuid.NewString()+".example/c.json", "flood %_ name", i == 0)
	}
	t.Cleanup(func() { h.exec(`DELETE FROM mcp_oauth_clients WHERE client_id LIKE 'https://flood-%'`) })

	page := func(f mcpoauthdom.ClientFilter, limit, offset int) ([]mcpoauthdom.ClientUsage, int) {
		t.Helper()
		l, n, err := h.svc.ListAllClients(ctx, f, limit, offset)
		if err != nil {
			t.Fatal(err)
		}
		return l, n
	}
	// The flood is 5 rows of the 7 this test knows; page size 2 walks them.
	all, total := page(mcpoauthdom.ClientFilter{Q: "flood-"}, 2, 0)
	if total != 5 || len(all) != 2 {
		t.Fatalf("page 1: %d rows of %d", len(all), total)
	}
	last, _ := page(mcpoauthdom.ClientFilter{Q: "flood-"}, 2, 4)
	if len(last) != 1 {
		t.Fatalf("last page: %d rows", len(last))
	}
	if beyond, n := page(mcpoauthdom.ClientFilter{Q: "flood-"}, 2, 10); len(beyond) != 0 || n != 5 {
		t.Fatalf("beyond: %d rows, total %d", len(beyond), n)
	}
	// A real client is found by host or name whatever the flood size.
	if got, n := page(mcpoauthdom.ClientFilter{Q: "assistant.example"}, 25, 0); n != 1 || got[0].Client.ClientID != clientID {
		t.Fatalf("host search: %d", n)
	}
	if _, n := page(mcpoauthdom.ClientFilter{Q: "desk assistant"}, 25, 0); n != 1 {
		t.Fatalf("name search: %d", n)
	}
	// LIKE wildcards in the search are literal.
	if _, n := page(mcpoauthdom.ClientFilter{Q: "%"}, 25, 0); n != 5 {
		t.Fatalf("a percent sign matched %d clients, want the 5 whose name has one", n)
	}
	yes, no := true, false
	if _, n := page(mcpoauthdom.ClientFilter{Q: "flood-", Blocked: &yes}, 25, 0); n != 1 {
		t.Fatalf("blocked filter: %d", n)
	}
	if _, n := page(mcpoauthdom.ClientFilter{Q: "flood-", Blocked: &no}, 25, 0); n != 4 {
		t.Fatalf("unblocked filter: %d", n)
	}
}

// A connection with no token left that can still be used is left out of every
// list and count; nothing about it is ended.
func TestListConnections_LeavesOutOneThatCannotBeUsed_DB(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(h.tenant)
	person := h.member(h.tenant, "member", "findings:read")

	usage := func() (n int) {
		t.Helper()
		list, _, err := h.svc.ListAllClients(ctx, mcpoauthdom.ClientFilter{Q: clientID}, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range list {
			if u.Client.ClientID == clientID {
				n = u.ActiveConnections
			}
		}
		return n
	}
	listed := func(only *shared.ID) []string {
		t.Helper()
		list, err := h.svc.ListConnections(ctx, tenant, only)
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, c := range list {
			ids = append(ids, c.ID)
		}
		return ids
	}
	connect := func() (grant string, tok *mcpoauth.TokenResponse) {
		t.Helper()
		before := listed(&person)
		tok, oerr := h.exchange(h.approve(person, h.tenant, authorizeQuery(nil)), verifier, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		for _, id := range listed(&person) {
			if !slices.Contains(before, id) {
				return id, tok
			}
		}
		t.Fatal("new connection not listed")
		return "", nil
	}
	expire := func(grant, kind string) {
		t.Helper()
		h.exec(`UPDATE mcp_oauth_tokens SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'
			WHERE grant_id = $1 AND kind = $2`, grant, kind)
	}

	dead, _ := connect()
	idle, _ := connect()
	rotated, tok := connect()

	// An expired access token with a live refresh token: still usable.
	expire(idle, "access")
	// Just rotated: the used refresh token has its replacement.
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr != nil {
		t.Fatal(oerr)
	}
	before := usage()
	// Both tokens gone, while the grant itself has weeks left.
	expire(dead, "access")
	expire(dead, "refresh")

	for name, only := range map[string]*shared.ID{"the person's list": &person, "the administrator's list": nil} {
		got := listed(only)
		if slices.Contains(got, dead) || !slices.Contains(got, idle) || !slices.Contains(got, rotated) || len(got) != 2 {
			t.Errorf("%s = %v, want %s and %s without %s", name, got, idle, rotated, dead)
		}
	}
	if n := usage(); n != before-1 {
		t.Errorf("active connections = %d, want %d", n, before-1)
	}
	// It is hidden, not ended: the row stays and its person can still end it.
	var revoked bool
	if err := h.db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM mcp_oauth_grants WHERE id = $1`, dead).Scan(&revoked); err != nil || revoked {
		t.Fatalf("hidden connection: revoked=%v err=%v", revoked, err)
	}
	if err := h.svc.RevokeConnection(ctx, tenant, shared.MustIDFromString(dead), person, false, mcpoauth.Actor{}); err != nil {
		t.Fatalf("end a hidden connection: %v", err)
	}
}
