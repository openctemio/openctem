package mcpoauth_test

// Each organization has its own MCP address, /api/v1/mcp/o/<id>, beside the
// shared one. A token is good at the one address it was issued for, and an own
// address only ever leads into its own organization.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func ownAddress(tenant string) string { return resource + "/o/" + tenant }

// connectAt connects user to tenant through the given address.
func (h *harness) connectAt(svc *mcpoauth.Service, user shared.ID, tenant, address, proof string) *mcpoauth.TokenResponse {
	h.t.Helper()
	code := h.approve(user, tenant, authorizeQuery(map[string]string{"resource": address}))
	tok, oerr := svc.Token(context.Background(), url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirect}, "resource": {address},
	}, proof, mcpoauth.Actor{})
	if oerr != nil {
		h.t.Fatalf("exchange at %s: %v", address, oerr)
	}
	return tok
}

func called(tenant string) *shared.ID {
	if tenant == "" {
		return nil
	}
	id := shared.MustIDFromString(tenant)
	return &id
}

func (h *harness) callAt(at, tenant string) (*mcpoauth.Principal, error) {
	return h.svc.AuthenticateAccessToken(context.Background(), at, "198.51.100.1", called(tenant),
		mcpoauth.DPoPRequest{Scheme: "Bearer", Method: "POST"})
}

// Three connections of one person (A's own address, B's own address, the
// shared address) against the three addresses: only the diagonal answers.
func TestTokenIsGoodAtItsOwnAddressOnly(t *testing.T) {
	h := newHarness(t)
	svc := h.dpopService()
	user := h.member(h.tenant, "owner")
	h.join(h.other, user.String(), "owner")
	a, b := h.tenant, h.other
	// The key of each connection is its address: "" is the shared one.
	address := map[string]string{a: ownAddress(a), b: ownAddress(b), "": resource}
	orgOf := map[string]string{a: a, b: b, "": a}

	bearer := map[string]*mcpoauth.TokenResponse{}
	for conn, addr := range address {
		bearer[conn] = h.connectAt(h.svc, user, orgOf[conn], addr, "")
	}
	for conn, tok := range bearer {
		for at := range address {
			p, err := h.callAt(tok.AccessToken, at)
			switch {
			case conn == at && (err != nil || p.TenantID != orgOf[conn]):
				t.Errorf("token of %q at its own address: %+v %v", conn, p, err)
			case conn != at && !errors.Is(err, mcpoauth.ErrInvalidToken):
				t.Errorf("token of %q accepted at %q: %v", conn, at, err)
			}
		}
	}

	// The same with a key bound to each connection: the proof names the
	// address called.
	keys, bound := map[string]dpopKey{}, map[string]*mcpoauth.TokenResponse{}
	for conn, addr := range address {
		keys[conn] = newDPoPKey(t)
		bound[conn] = h.connectAt(svc, user, orgOf[conn], addr, keys[conn].proof("POST", tokenEndpoint, ""))
	}
	for conn, tok := range bound {
		for at, addr := range address {
			_, err := svc.AuthenticateAccessToken(context.Background(), tok.AccessToken, "198.51.100.1", called(at),
				mcpoauth.DPoPRequest{Scheme: "DPoP", Proof: keys[conn].proof("POST", addr, tok.AccessToken), Method: "POST"})
			if (conn == at) != (err == nil) {
				t.Errorf("bound token of %q at %q: %v", conn, at, err)
			}
		}
	}
	// A proof made for another address does not open this one.
	_, err := svc.AuthenticateAccessToken(context.Background(), bound[a].AccessToken, "198.51.100.1", called(a),
		mcpoauth.DPoPRequest{Scheme: "DPoP", Proof: keys[a].proof("POST", resource, bound[a].AccessToken), Method: "POST"})
	if !errors.Is(err, mcpoauth.ErrDPoP) {
		t.Errorf("proof for the shared address at A's: %v", err)
	}

	// A refresh stays on its address, and cannot move to another.
	for conn, tok := range bearer {
		for at, addr := range address {
			if at == conn {
				continue
			}
			if _, oerr := h.refresh(tok.RefreshToken, map[string]string{"resource": addr}); oerr == nil || oerr.Code != "invalid_target" {
				t.Errorf("refresh of %q for %q: %v", conn, at, oerr)
			}
		}
		next, oerr := h.refresh(tok.RefreshToken, nil)
		if oerr != nil {
			t.Fatalf("refresh of %q: %v", conn, oerr)
		}
		if _, err := h.callAt(next.AccessToken, conn); err != nil {
			t.Errorf("refreshed token of %q: %v", conn, err)
		}
		if _, oerr := h.refresh(next.RefreshToken, map[string]string{"resource": address[conn]}); oerr != nil {
			t.Errorf("refresh of %q naming its address: %v", conn, oerr)
		}
	}

	// Taken out of B: B's connection stops at once, A's keeps working.
	tokA := h.connectAt(h.svc, user, a, ownAddress(a), "")
	tokB := h.connectAt(h.svc, user, b, ownAddress(b), "")
	h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`, user.String(), b)
	if _, err := h.callAt(tokB.AccessToken, b); !errors.Is(err, mcpoauth.ErrInvalidToken) {
		t.Errorf("removed from B, B still answers: %v", err)
	}
	if _, err := h.callAt(tokA.AccessToken, a); err != nil {
		t.Errorf("removed from B, A stopped: %v", err)
	}
}

// The address, the token and the grant's organization must all agree.
func TestOwnAddressGrantOfAnotherOrganization(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	h.join(h.other, user.String(), "owner")
	tok := h.connectAt(h.svc, user, h.tenant, ownAddress(h.tenant), "")
	// No path of the server writes such a row.
	h.exec(`UPDATE mcp_oauth_grants SET tenant_id = $1 WHERE user_id = $2`, h.other, user.String())
	for _, at := range []string{h.tenant, h.other, ""} {
		if _, err := h.callAt(tok.AccessToken, at); !errors.Is(err, mcpoauth.ErrInvalidToken) {
			t.Errorf("at %q: %v", at, err)
		}
	}
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr == nil {
		t.Error("refreshed a grant of another organization than its address")
	}
}

func TestAuthorizeRefusesOtherSpellings(t *testing.T) {
	h := newHarness(t)
	for _, r := range []string{
		resource + "/o%2f" + h.tenant,
		resource + "/o/" + strings.ToUpper(h.tenant),
		resource + "//o/" + h.tenant,
		ownAddress(h.tenant) + "?",
		ownAddress(h.tenant) + "#",
		ownAddress(h.tenant) + "/x",
		"https://openctem.example:8443/api/v1/mcp/o/" + h.tenant,
	} {
		_, aerr := h.svc.StartAuthorization(context.Background(), authorizeQuery(map[string]string{"resource": r}))
		if aerr == nil || aerr.Code != "invalid_target" {
			t.Errorf("%s: %v", r, aerr)
		}
	}
	// Any well-formed id is accepted here: whether such an organization
	// exists is told to nobody.
	for _, r := range []string{ownAddress(h.tenant), ownAddress(uuid.NewString())} {
		if _, aerr := h.svc.StartAuthorization(context.Background(), authorizeQuery(map[string]string{"resource": r})); aerr != nil {
			t.Errorf("%s: %v", r, aerr)
		}
	}
}

// An exchange naming another address is refused and leaves the code usable.
func TestExchangeForAnotherAddressKeepsTheCode(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	for _, tc := range []struct{ asked, sent string }{
		{ownAddress(h.tenant), resource},
		{ownAddress(h.tenant), ownAddress(h.other)},
		{resource, ownAddress(h.tenant)},
	} {
		code := h.approve(user, h.tenant, authorizeQuery(map[string]string{"resource": tc.asked}))
		if _, oerr := h.exchange(code, verifier, map[string]string{"resource": tc.sent}); oerr == nil || oerr.Code != "invalid_target" {
			t.Errorf("asked %s, sent %s: %v", tc.asked, tc.sent, oerr)
		}
		if _, oerr := h.exchange(code, verifier, map[string]string{"resource": tc.asked}); oerr != nil {
			t.Errorf("asked %s: the code was used up: %v", tc.asked, oerr)
		}
	}
}

// A request made at one organization's address cannot be read or decided from
// another, and the refusal does not name the first.
func TestConsentOfOwnAddressNeedsItsOrganization(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svc := h.withAccessRequests(&recordingNotifier{})
	user := h.member(h.tenant, "owner")
	h.join(h.other, user.String(), "owner")
	session := shared.MustIDFromString(h.tenant)
	for name, tenant := range map[string]string{"another organization": h.other, "no organization": uuid.NewString()} {
		id, aerr := svc.StartAuthorization(ctx, authorizeQuery(map[string]string{"resource": ownAddress(tenant)}))
		if aerr != nil {
			t.Fatal(aerr)
		}
		view, verr := svc.ConsentRequest(ctx, id, user, session)
		_, aperr := svc.Approve(ctx, id, user, session, mcpoauth.Actor{})
		_, derr := svc.Deny(ctx, id, user, session, mcpoauth.Actor{})
		_, rerr := svc.RequestAccess(ctx, id, user, session, mcpoauth.Actor{})
		perr := svc.AllowPublisherFromConsent(ctx, id, user, session, mcpoauth.Actor{})
		if view != nil {
			t.Errorf("%s: the request was shown", name)
		}
		for step, err := range map[string]error{"view": verr, "approve": aperr, "deny": derr, "ask": rerr, "allow": perr} {
			if !errors.Is(err, mcpoauth.ErrOrganizationAddress) {
				t.Errorf("%s, %s: %v", name, step, err)
			} else if strings.Contains(err.Error(), tenant) {
				t.Errorf("%s, %s: the refusal names the organization: %v", name, step, err)
			}
		}
	}
	// In its own organization the same request goes through and says so.
	id, aerr := svc.StartAuthorization(ctx, authorizeQuery(map[string]string{"resource": ownAddress(h.tenant)}))
	if aerr != nil {
		t.Fatal(aerr)
	}
	view, err := svc.ConsentRequest(ctx, id, user, session)
	if err != nil || !view.OrganizationFixed {
		t.Fatalf("view in its organization: %+v %v", view, err)
	}
	if org := svc.RequestOrganization(ctx, id, user); org == nil || org.String() != h.tenant {
		t.Errorf("organization of the request: %v", org)
	}
	// svc approves no publisher for this client: h.svc trusts it.
	if _, err := h.svc.Approve(ctx, id, user, session, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceFlowAtOwnAddress(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "owner")
	h.join(h.other, user.String(), "owner")
	mine := ownAddress(h.tenant)
	resp, oerr := h.svc.StartDeviceAuthorization(ctx, url.Values{
		"client_id": {mcpoauthdom.DeviceClientID}, "resource": {mine},
	}, mcpoauth.Actor{IP: "203.0.113.9"})
	if oerr != nil {
		t.Fatal(oerr)
	}
	id, err := h.svc.EnterUserCode(ctx, resp.UserCode, user, shared.MustIDFromString(h.other))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Approve(ctx, id, user, shared.MustIDFromString(h.other), mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrOrganizationAddress) {
		t.Fatalf("approved in another organization: %v", err)
	}
	if _, err := h.svc.Approve(ctx, id, user, shared.MustIDFromString(h.tenant), mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	poll := func(address string) (*mcpoauth.TokenResponse, *mcpoauth.OAuthError) {
		h.exec(`UPDATE mcp_oauth_requests SET last_polled_at = last_polled_at - interval '2 minutes' WHERE id = $1`, id.String())
		return h.svc.Token(ctx, url.Values{
			"grant_type": {mcpoauthdom.DeviceGrantType}, "device_code": {resp.DeviceCode},
			"client_id": {mcpoauthdom.DeviceClientID}, "resource": {address},
		}, "", mcpoauth.Actor{})
	}
	_, oerr = poll(resource)
	wantOAuth(t, oerr, "invalid_target")
	tok, oerr := poll(mine)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if _, err := h.callAt(tok.AccessToken, h.tenant); err != nil {
		t.Errorf("at its address: %v", err)
	}
	if _, err := h.callAt(tok.AccessToken, ""); !errors.Is(err, mcpoauth.ErrInvalidToken) {
		t.Errorf("at the shared address: %v", err)
	}
}

// A connection made at an organization's own address changes things like any
// other: the check behind a change and behind the confirm press knows its
// address.
func TestPressThroughOwnAddress_DB(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	svc := h.withConfirmations()
	alice := h.member(h.tenant, "owner")
	tenant := shared.MustIDFromString(h.tenant)
	tok := h.connectAt(h.svc, alice, h.tenant, ownAddress(h.tenant), "")
	p, err := h.callAt(tok.AccessToken, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	grant := shared.MustIDFromString(p.GrantID)
	// A change asks what the connection may do now.
	now, err := svc.PrincipalOfConnection(ctx, tenant, alice, grant)
	if err != nil || now.GrantID != p.GrantID || now.TenantID != h.tenant {
		t.Fatalf("change through an own address: %+v %v", now, err)
	}
	// The confirm press: the same question, then the claim.
	pending, err := svc.RequestConfirmation(ctx, mcpoauth.OriginOf(p), comment("Add a comment", nil), mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := svc.GetConfirmation(ctx, tenant, alice, shared.MustIDFromString(pending.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrincipalOfConnection(ctx, v.TenantID, v.UserID, v.GrantID); err != nil {
		t.Fatalf("press through an own address: %v", err)
	}
	if err := svc.ClaimConfirmation(ctx, v, mcpoauth.Actor{}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// A grant whose address is another organization's stays refused.
	h.exec(`UPDATE mcp_oauth_grants SET resource = $1 WHERE id = $2`, ownAddress(h.other), p.GrantID)
	if _, err := svc.PrincipalOfConnection(ctx, tenant, alice, grant); !errors.Is(err, mcpoauth.ErrInvalidToken) {
		t.Errorf("address of another organization: %v", err)
	}
}

// Terminal sign-in switched off stops an own address whichever of the two
// organizations switched it off: the address's or the session's.
func TestDeviceFlowOffAtOwnAddress_DB(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	user := h.member(h.tenant, "owner")
	h.join(h.other, user.String(), "owner")
	a, b := shared.MustIDFromString(h.tenant), shared.MustIDFromString(h.other)
	start := func() string {
		t.Helper()
		resp, oerr := h.svc.StartDeviceAuthorization(ctx, url.Values{
			"client_id": {mcpoauthdom.DeviceClientID}, "resource": {ownAddress(h.tenant)},
		}, mcpoauth.Actor{IP: "203.0.113.9"})
		if oerr != nil {
			t.Fatal(oerr)
		}
		return resp.UserCode
	}
	off := tenantdom.MCPSettings{DeviceFlowDisabled: true}

	// Off in the session's organization: the code is not taken there.
	h.policies[h.other] = off
	code := start()
	if _, err := h.svc.EnterUserCode(ctx, code, user, b); !errors.Is(err, mcpoauth.ErrDeviceFlowDisabled) {
		t.Errorf("code taken where the flow is off: %v", err)
	}

	// Off in the address's organization: refused there, and a session of an
	// organization that allows it cannot approve it either.
	delete(h.policies, h.other)
	h.policies[h.tenant] = off
	if _, err := h.svc.EnterUserCode(ctx, code, user, a); !errors.Is(err, mcpoauth.ErrDeviceFlowDisabled) {
		t.Errorf("code taken at the address's organization with the flow off: %v", err)
	}
	id, err := h.svc.EnterUserCode(ctx, code, user, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Approve(ctx, id, user, b, mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrOrganizationAddress) {
		t.Errorf("approved in another organization: %v", err)
	}
	if _, err := h.svc.Approve(ctx, id, user, a, mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrDeviceFlowDisabled) {
		t.Errorf("approved with the flow off: %v", err)
	}
	var grants int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM mcp_oauth_grants WHERE user_id = $1`, user.String()).Scan(&grants); err != nil || grants != 0 {
		t.Errorf("%d grants, want none: %v", grants, err)
	}
}
