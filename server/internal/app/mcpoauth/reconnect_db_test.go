package mcpoauth_test

import (
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// bind connects with tokens bound to key.
func (h *harness) bind(user shared.ID, tenant string, key dpopKey) *mcpoauth.TokenResponse {
	h.t.Helper()
	tok, oerr := h.svc.Token(h.t.Context(), url.Values{
		"grant_type": {"authorization_code"}, "code": {h.approve(user, tenant, authorizeQuery(nil))}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirect}, "resource": {resource},
	}, key.proof("POST", tokenEndpoint, ""), mcpoauth.Actor{})
	if oerr != nil {
		h.t.Fatalf("connect: %v", oerr)
	}
	return tok
}

// An application that connects again with the key of an earlier connection
// takes its place. A connection that does not prove to be the same one stays:
// it may be the application on another machine.
func TestReconnect_EndsOnlyTheConnectionWithTheSameKey_DB(t *testing.T) {
	h := newHarness(t)
	rec, _ := h.recorded()
	alice, bob := h.member(h.tenant, "owner"), h.member(h.tenant, "owner")
	h.join(h.other, alice.String(), "owner")
	key := newDPoPKey(t)
	grantOf := func() (id string) {
		t.Helper()
		if err := h.db.QueryRowContext(t.Context(), `SELECT id FROM mcp_oauth_grants ORDER BY created_at DESC, id DESC LIMIT 1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	connected := func(make func()) string { t.Helper(); make(); return grantOf() }
	another := shared.NewID().String()
	h.exec(`INSERT INTO mcp_oauth_clients (id, client_id, kind, tenant_id, name, redirect_uris)
		VALUES ($1, $2, 'organization', $3, 'Another', '{http://127.0.0.1/cb}')`, another, "c-"+another, h.tenant)

	same := connected(func() { h.bind(alice, h.tenant, key) })
	stay := map[string]string{
		"another key, as on another machine": connected(func() { h.bind(alice, h.tenant, newDPoPKey(t)) }),
		"no key":                             connected(func() { h.connect(alice, h.tenant) }),
		"another person":                     connected(func() { h.bind(bob, h.tenant, key) }),
		"another organization":               connected(func() { h.bind(alice, h.other, key) }),
	}
	other := connected(func() { h.bind(bob, h.tenant, newDPoPKey(t)) })
	h.exec(`UPDATE mcp_oauth_grants g SET client_ref = $2, user_id = $3, dpop_jkt = s.dpop_jkt FROM mcp_oauth_grants s WHERE g.id = $1 AND s.id = $4`,
		other, another, alice.String(), same)
	stay["another application"] = other

	state := func(id string) (reason string, tokens int) {
		t.Helper()
		if err := h.db.QueryRowContext(t.Context(), `SELECT COALESCE(revoked_reason, ''), (SELECT count(*) FROM mcp_oauth_tokens t WHERE t.grant_id = g.id)
			FROM mcp_oauth_grants g WHERE id = $1`, id).Scan(&reason, &tokens); err != nil {
			t.Fatal(err)
		}
		return reason, tokens
	}
	// Without a key nothing proves which connection it replaces.
	h.connect(alice, h.tenant)
	if reason, tokens := state(same); reason != "" || tokens == 0 {
		t.Errorf("a connection without a key ended one: %q, %d tokens", reason, tokens)
	}

	now := h.bind(alice, h.tenant, key)
	if reason, tokens := state(same); reason != "replaced" || tokens != 0 {
		t.Errorf("the earlier connection: %q, %d tokens", reason, tokens)
	}
	for name, id := range stay {
		if reason, tokens := state(id); reason != "" || tokens == 0 {
			t.Errorf("%s: %q, %d tokens", name, reason, tokens)
		}
	}
	if n := rec.count(auditdom.ActionMCPGrantRevoked, "replaced"); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}
	if _, err := h.svc.AuthenticateAccessToken(t.Context(), now.AccessToken, "198.51.100.1", nil,
		mcpoauth.DPoPRequest{Scheme: "DPoP", Proof: key.proof("POST", resource, now.AccessToken), Method: "POST"}); err != nil {
		t.Errorf("the new connection: %v", err)
	}
}

// The address is not what tells two connections apart: the same key that
// connects again at the organization's other address takes the earlier
// connection's place.
func TestReconnect_AtTheOtherAddress_DB(t *testing.T) {
	h := newHarness(t)
	alice := h.member(h.tenant, "owner")
	key := newDPoPKey(t)
	at := func(address string) string {
		t.Helper()
		h.connectAt(h.dpopService(), alice, h.tenant, address, key.proof("POST", tokenEndpoint, ""))
		var id string
		if err := h.db.QueryRowContext(t.Context(), `SELECT id FROM mcp_oauth_grants WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC LIMIT 1`, alice.String()).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	live := func() (n int) {
		t.Helper()
		if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM mcp_oauth_grants WHERE user_id = $1 AND revoked_at IS NULL`, alice.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	earlier := at(resource)
	for _, address := range []string{ownAddress(h.tenant), resource} {
		now := at(address)
		var reason string
		if err := h.db.QueryRowContext(t.Context(), `SELECT COALESCE(revoked_reason, '') FROM mcp_oauth_grants WHERE id = $1`, earlier).Scan(&reason); err != nil {
			t.Fatal(err)
		}
		if reason != "replaced" || live() != 1 {
			t.Errorf("connected again at %s: earlier %q, %d live", address, reason, live())
		}
		earlier = now
	}
}
