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
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func detailsOn(at time.Time) tenantdom.MCPSettings {
	return tenantdom.MCPSettings{FindingDetails: &tenantdom.MCPFindingDetails{At: at, By: "owner"}}
}

// connect approves with the choice and returns an access token.
func (h *harness) connect(user shared.ID, c mcpoauth.Choice) (string, error) {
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
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	old, err := h.connect(user, mcpoauth.Choice{})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDetails(old, mcpoauth.DetailsOff)

	// Turned on: a connection made before, and a new one without the choice,
	// read nothing more.
	h.policies[h.tenant] = detailsOn(time.Now().Add(-time.Minute))
	h.wantDetails(old, mcpoauth.DetailsNotConsented)
	plain, err := h.connect(user, mcpoauth.Choice{})
	if err != nil {
		t.Fatal(err)
	}
	h.wantDetails(plain, mcpoauth.DetailsNotConsented)

	chosen, err := h.connect(user, mcpoauth.Choice{FindingDetails: true})
	if err != nil {
		t.Fatalf("approve with details: %v", err)
	}
	h.wantDetails(chosen, mcpoauth.DetailsAllowed)

	// Off counts from the next call; on again asks the person again.
	h.policies[h.tenant] = tenantdom.MCPSettings{}
	h.wantDetails(chosen, mcpoauth.DetailsOff)
	h.policies[h.tenant] = detailsOn(time.Now().Add(time.Second))
	h.wantDetails(chosen, mcpoauth.DetailsNotConsented)
}

func TestFindingDetails_CannotBeChosenWhileOff(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	if _, err := h.connect(user, mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, mcpoauth.ErrDetailsNotAvailable) {
		t.Fatalf("approve with details while the switch is off: %v", err)
	}
	// The switch of another organization has no effect here.
	h.policies[h.other] = detailsOn(time.Now().Add(-time.Minute))
	if _, err := h.connect(user, mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, mcpoauth.ErrDetailsNotAvailable) {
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
	tok, err := h.connect(user, mcpoauth.Choice{FindingDetails: true})
	if err != nil {
		t.Fatalf("approve with a listed host: %v", err)
	}
	h.wantDetails(tok, mcpoauth.DetailsAllowed)

	// The organization no longer lists the host but lets any application in.
	pol.ClientHosts, pol.AnyClient = nil, true
	h.policies[h.tenant] = pol
	h.wantDetails(tok, mcpoauth.DetailsUnverified)
	if _, err := h.connect(user, mcpoauth.Choice{FindingDetails: true}); !errors.Is(err, mcpoauth.ErrDetailsNotAvailable) {
		t.Fatalf("an unverified application was given details: %v", err)
	}
}
