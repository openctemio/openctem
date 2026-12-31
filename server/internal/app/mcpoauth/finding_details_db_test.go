package mcpoauth_test

// Who may read the details of findings: the organization's switch, the
// person's choice made after it was turned on, and a verified application,
// all read on every request.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func detailsOn(at time.Time) tenantdom.MCPSettings {
	return tenantdom.MCPSettings{FindingDetails: &tenantdom.MCPFindingDetails{At: at, By: "owner"}}
}

// choose approves with the choice and returns an access token.
func (h *harness) choose(user shared.ID, c mcpoauth.Choice) (string, error) {
	h.t.Helper()
	to, err := h.svc.ApproveChoice(context.Background(), mustStart(h.t, h), user, shared.MustIDFromString(h.tenant), c, mcpoauth.Actor{})
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(to)
	tok, oerr := h.exchange(u.Query().Get("code"), verifier, nil)
	if oerr != nil {
		h.t.Fatal(oerr)
	}
	return tok.AccessToken, nil
}

func (h *harness) wantDetails(token string, want mcpoauth.DetailsAccess) {
	h.t.Helper()
	p, err := h.principal(token)
	if err != nil {
		h.t.Fatal(err)
	}
	if p.Details != want {
		h.t.Errorf("details %q, want %q", p.Details, want)
	}
}

func TestFindingDetails_NeedTheSwitchAndANewConsent(t *testing.T) {
	h := newFullDataEnv(t)
	user := h.member(h.tenant, "owner")
	old, err := h.choose(user, mcpoauth.Choice{})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDetails(old, mcpoauth.DetailsOff)

	// Turned on: a connection made before, and a new one without the choice,
	// read nothing more.
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))
	h.wantDetails(old, mcpoauth.DetailsNotConsented)
	plain, err := h.choose(user, mcpoauth.Choice{})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDetails(plain, mcpoauth.DetailsNotConsented)

	chosen, err := h.choose(user, mcpoauth.Choice{FindingDetails: true})
	if err != nil {
		t.Fatalf("approve with details: %v", err)
	}
	h.wantDetails(chosen, mcpoauth.DetailsAllowed)
	if h.audit.find(auditdom.ActionMCPDetailsAllowed) == nil {
		t.Error("the consent is not in the audit log")
	}

	// Off counts from the next call; on again asks the person again.
	h.policies[h.tenant] = tenantdom.MCPSettings{}
	h.wantDetails(chosen, mcpoauth.DetailsOff)
	h.policies[h.tenant] = detailsOn(time.Now().Add(time.Second))
	h.wantDetails(chosen, mcpoauth.DetailsNotConsented)
}

func TestFindingDetails_CannotBeChosenWhileOff(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	if _, err := h.choose(user, mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, mcpoauth.ErrDetailsNotAvailable) {
		t.Fatalf("approve with details while the switch is off: %v", err)
	}
	// The switch of another organization has no effect here.
	h.policies[h.other] = detailsOn(time.Now().Add(-time.Minute))
	if _, err := h.choose(user, mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, mcpoauth.ErrDetailsNotAvailable) {
		t.Fatalf("approve with the switch of another organization: %v", err)
	}
}

func TestFindingDetails_OnlyVerifiedApplications(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	h.svc = h.withTrustedHosts(nil)
	pol := detailsOn(time.Now().Add(-time.Minute))
	pol.ClientHosts = []string{"assistant.example"}
	h.policies[h.tenant] = pol
	tok, err := h.choose(user, mcpoauth.Choice{FindingDetails: true})
	if err != nil {
		t.Fatalf("approve with a listed host: %v", err)
	}
	h.wantDetails(tok, mcpoauth.DetailsAllowed)

	// The organization no longer lists the host but lets any application in.
	pol.ClientHosts, pol.AnyClient = nil, true
	h.policies[h.tenant] = pol
	h.wantDetails(tok, mcpoauth.DetailsUnverified)
	if _, err := h.choose(user, mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, mcpoauth.ErrDetailsNotAvailable) {
		t.Fatalf("an unverified application was given details: %v", err)
	}
}

// The list says which connection reads details, and it can be taken back
// without ending the connection, by its person or an administrator only.
func TestFindingDetails_CanBeTakenBack(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	tenant := shared.MustIDFromString(h.tenant)
	user, admin, stranger := h.member(h.tenant, "owner"), h.member(h.tenant, "admin"), h.member(h.tenant, "member", "findings:read")
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))
	for _, by := range []struct {
		who     shared.ID
		asAdmin bool
	}{{user, false}, {admin, true}} {
		tok, err := h.choose(user, mcpoauth.Choice{FindingDetails: true})
		if err != nil {
			t.Fatal(err)
		}
		p, err := h.principal(tok)
		if err != nil {
			t.Fatal(err)
		}
		id := shared.MustIDFromString(p.GrantID)
		reads := func() bool {
			list, err := h.svc.ListConnections(ctx, tenant, &user)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range list {
				if c.ID == p.GrantID {
					return c.FindingDetails
				}
			}
			t.Fatal("the connection is not in the list")
			return false
		}
		if !reads() {
			t.Error("the list does not say that the connection reads details")
		}
		if err := h.svc.StopDetails(ctx, tenant, id, stranger, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
			t.Errorf("another person took it back: %v", err)
		}
		if err := h.svc.StopDetails(ctx, shared.MustIDFromString(h.other), id, admin, true, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
			t.Errorf("another organization took it back: %v", err)
		}
		if err := h.svc.StopDetails(ctx, tenant, id, by.who, by.asAdmin, mcpoauth.Actor{}); err != nil {
			t.Fatal(err)
		}
		h.wantDetails(tok, mcpoauth.DetailsNotConsented)
		if reads() {
			t.Error("the list still says that the connection reads details")
		}
	}
}

// Without a request nobody knows which connection asks, so one that may not
// read details is enough for a no.
func TestFindingDetails_OfAnApplicationWithoutARequest(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	tenant := shared.MustIDFromString(h.tenant)
	user, another := h.member(h.tenant, "owner"), h.member(h.tenant, "admin")
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))
	if _, err := h.choose(user, mcpoauth.Choice{FindingDetails: true}); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := h.db.QueryRowContext(ctx, `SELECT client_ref FROM mcp_oauth_grants WHERE user_id = $1`, user.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	client := shared.MustIDFromString(raw)
	want := func(when string, tenant, person, client shared.ID, want bool) {
		t.Helper()
		if got, err := h.svc.SendsDetails(ctx, tenant, person, client); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", when, got, err, want)
		}
	}
	want("allowed", tenant, user, client, true)
	want("a person who is not connected", tenant, another, client, false)
	want("another application", tenant, user, shared.NewID(), false)
	want("another organization", shared.MustIDFromString(h.other), user, client, false)

	if _, err := h.choose(user, mcpoauth.Choice{}); err != nil {
		t.Fatal(err)
	}
	want("a second connection without the choice", tenant, user, client, false)
	if _, err := h.db.ExecContext(ctx, `UPDATE mcp_oauth_grants SET revoked_at = now() WHERE user_id = $1 AND finding_details IS NULL`, user.String()); err != nil {
		t.Fatal(err)
	}
	want("the second one ended", tenant, user, client, true)
	h.policies[h.tenant] = tenantdom.MCPSettings{}
	want("turned off", tenant, user, client, false)
}

// A connection made anew goes on asking, which is the stricter of the two
// choices, and does not take over the right to read details.
func TestFindingDetails_AreNotTakenOverByANewConnection(t *testing.T) {
	ctx := context.Background()
	h := newFullDataEnv(t)
	tenant, user := shared.MustIDFromString(h.tenant), h.member(h.tenant, "owner")
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))
	first, err := h.choose(user, mcpoauth.Choice{FindingDetails: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := h.principal(first)
	if err != nil {
		t.Fatal(err)
	}
	old := shared.MustIDFromString(p.GrantID)
	if err := h.svc.SetAskFirst(ctx, tenant, old, user, true, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	h.wantDetails(first, mcpoauth.DetailsAllowed) // Asking changes nothing about the details.

	for _, ended := range []bool{false, true} {
		if ended {
			if err := h.svc.RevokeConnection(ctx, tenant, old, user, false, mcpoauth.Actor{}); err != nil {
				t.Fatal(err)
			}
		}
		again, err := h.choose(user, mcpoauth.Choice{})
		if err != nil {
			t.Fatal(err)
		}
		h.wantDetails(again, mcpoauth.DetailsNotConsented)
		p, err := h.principal(again)
		if err != nil {
			t.Fatal(err)
		}
		if p.RunsAtOnce {
			t.Errorf("old connection ended %v: the new one no longer asks", ended)
		}
		var asks *bool
		var details *time.Time
		if err := h.db.QueryRowContext(ctx, `SELECT ask_first, finding_details FROM mcp_oauth_grants WHERE id = $1`, p.GrantID).Scan(&asks, &details); err != nil {
			t.Fatal(err)
		}
		if asks == nil || !*asks || details != nil {
			t.Errorf("old connection ended %v: ask_first %v, finding_details %v", ended, asks, details)
		}
	}
}

// Without the tick there are no details; with it, a person who reads only
// their own data still needs a fresh step-up, and it is audited with where the
// terminal asked from.
func TestDeviceSignInDetailsNeedTheTickAndStepUp(t *testing.T) {
	ctx := context.Background()
	h := newFullDataEnv(t)
	tenant := shared.MustIDFromString(h.tenant)
	user := h.member(h.tenant, "member", "findings:read")
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))
	device := func(ip string, c mcpoauth.Choice) (string, error) {
		resp := h.startDevice(mcpoauthdom.DeviceClientID, ip)
		id, err := h.svc.EnterUserCode(ctx, resp.UserCode, user, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.svc.ApproveChoice(ctx, id, user, tenant, c, mcpoauth.Actor{}); err != nil {
			return "", err
		}
		tok, oerr := h.pollAfterInterval(resp.DeviceCode, mcpoauthdom.DeviceClientID)
		if oerr != nil {
			t.Fatal(oerr)
		}
		return tok.AccessToken, nil
	}
	plain, err := device("203.0.113.42", mcpoauth.Choice{})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDetails(plain, mcpoauth.DetailsNotConsented)

	stale := errors.New("step-up required")
	h.gate.err = stale
	if _, err := device("203.0.113.43", mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, stale) {
		t.Fatalf("details allowed on a stale session: %v", err)
	}
	if h.audit.find(auditdom.ActionMCPDetailsAllowed) != nil {
		t.Fatal("a refused approval was audited as allowed")
	}
	h.gate.err = nil
	tok, err := device("203.0.113.44", mcpoauth.Choice{FindingDetails: true})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDetails(tok, mcpoauth.DetailsAllowed)
	a := h.audit.find(auditdom.ActionMCPDetailsAllowed)
	if a == nil || a.Metadata["flow"] != "device" || a.Metadata["requester_ip"] != "203.0.113.44" {
		t.Fatalf("audit: %+v", a)
	}

	// Off counts from the next call here as well.
	h.policies[h.tenant] = tenantdom.MCPSettings{}
	h.wantDetails(tok, mcpoauth.DetailsOff)
}

// A terminal sign-in of the platform client, as the person's application does
// it: it reads what its person reads, and the details when the organization
// allows them, the person ticks them and the sign-in is fresh.
func TestDeviceSignInByAnOwnerReadsEverythingAsked(t *testing.T) {
	ctx := context.Background()
	h := newFullDataEnv(t)
	tenant := shared.MustIDFromString(h.tenant)
	owner := h.member(h.tenant, "owner")
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))

	resp := h.startDevice(mcpoauthdom.DeviceClientID, "203.0.113.41")
	id, err := h.svc.EnterUserCode(ctx, resp.UserCode, owner, tenant)
	if err != nil {
		t.Fatal(err)
	}
	view, err := h.svc.ConsentRequest(ctx, id, owner, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !view.FindingDetailsAvailable || view.Verified || view.RequesterIP != "203.0.113.41" || view.RequestedAt.IsZero() {
		t.Fatalf("consent view %+v", view)
	}
	if _, err := h.svc.ApproveChoice(ctx, id, owner, tenant, mcpoauth.Choice{FindingDetails: true}, mcpoauth.Actor{}); err != nil {
		t.Fatalf("approve a terminal with details: %v", err)
	}
	tok, oerr := h.pollAfterInterval(resp.DeviceCode, mcpoauthdom.DeviceClientID)
	if oerr != nil {
		t.Fatal(oerr)
	}
	p, err := h.principal(tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !p.FullData || p.Details != mcpoauth.DetailsAllowed {
		t.Fatalf("full data %v, details %q", p.FullData, p.Details)
	}
}
