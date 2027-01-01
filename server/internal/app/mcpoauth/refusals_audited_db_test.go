package mcpoauth_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// recorded swaps in a service that records audit entries and notices.
func (h *harness) recorded() (*auditRecorder, *recordingNotifier) {
	h.t.Helper()
	rec, notes := &auditRecorder{}, &recordingNotifier{}
	h.cfg.Audit, h.cfg.Notifier = rec, notes
	h.cfg.Replay = &memReplay{seen: map[string]bool{}}
	svc, err := mcpoauth.NewService(h.cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
	return rec, notes
}

// boundConnection connects with tokens bound to key.
func (h *harness) boundConnection(user shared.ID, key dpopKey) (access, refresh string) {
	h.t.Helper()
	tok, oerr := h.svc.Token(context.Background(), url.Values{
		"grant_type": {"authorization_code"}, "code": {h.approve(user, h.tenant, authorizeQuery(nil))}, "code_verifier": {verifier},
		"client_id": {clientID}, "redirect_uri": {redirect}, "resource": {resource},
	}, key.proof("POST", tokenEndpoint, ""), mcpoauth.Actor{})
	if oerr != nil {
		h.t.Fatal(oerr)
	}
	return tok.AccessToken, tok.RefreshToken
}

// count is the number of entries of an action whose reason metadata is
// reason.
func (a *auditRecorder) count(action auditdom.Action, reason string) (n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if e.Action == action && e.Metadata["reason"] == reason {
			n++
		}
	}
	return n
}

// Every connection the server ends leaves an entry that says why.
func TestEndedConnectionsAreAudited(t *testing.T) {
	for reason, end := range map[string]func(h *harness, user shared.ID){
		"policy": func(h *harness, _ shared.ID) { h.policies[h.tenant] = tenantdom.MCPSettings{Disabled: true} },
		"membership": func(h *harness, u shared.ID) {
			h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, u.String())
		},
		"credentials": func(h *harness, u shared.ID) {
			h.exec(`UPDATE users SET credentials_changed_at = now() + interval '1 second' WHERE id = $1`, u.String())
		},
	} {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t)
			rec, _ := h.recorded()
			user := h.member(h.tenant, "owner")
			tok := h.connect(user, h.tenant)
			end(h, user)
			for range 3 {
				if _, oerr := h.refresh(tok.RefreshToken, nil); oerr == nil {
					t.Fatal("refreshed")
				}
			}
			if n := rec.count(auditdom.ActionMCPGrantRevoked, reason); n != 1 {
				t.Errorf("%d entries, want 1", n)
			}
		})
	}
}

// A refused proof is recorded, but only for a real code or token, and not
// again and again: a stranger cannot fill the log.
func TestRefusedProofsAreAudited(t *testing.T) {
	h := newHarness(t)
	rec, _ := h.recorded()
	user := h.member(h.tenant, "owner")

	code := h.approve(user, h.tenant, authorizeQuery(nil))
	wrong := strings.Repeat("w", 43)
	for range 3 {
		if _, oerr := h.exchange(code, wrong, nil); oerr == nil {
			t.Fatal("redeemed with a wrong verifier")
		}
		_, _ = h.exchange("not-a-code", wrong, nil)
	}
	if n := rec.count(auditdom.ActionMCPProofRefused, "pkce"); n != 1 {
		t.Errorf("wrong verifier: %d entries, want 1", n)
	}

	key := newDPoPKey(t)
	at, rt := h.boundConnection(user, key)
	for range 3 {
		if _, oerr := h.refresh(rt, nil); oerr == nil {
			t.Fatal("refreshed without the key")
		}
		if _, err := h.principal(at); err == nil {
			t.Fatal("used without the key")
		}
	}
	if n := rec.count(auditdom.ActionMCPProofRefused, "dpop"); n != 1 {
		t.Errorf("missing key proof: %d entries, want 1 for the connection", n)
	}
}

// The person hears that a connection was ended because its refresh token was
// presented twice.
func TestReusedRefreshTokenTellsThePerson(t *testing.T) {
	h := newHarness(t)
	_, notes := h.recorded()
	user := h.member(h.tenant, "owner")
	tok := h.connect(user, h.tenant)
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr != nil {
		t.Fatal(oerr)
	}
	for range 3 {
		_, _ = h.refresh(tok.RefreshToken, nil)
	}
	if len(notes.sent) != 1 {
		t.Fatalf("%d notices, want 1", len(notes.sent))
	}
	p := notes.sent[0]
	if p.AudienceID == nil || *p.AudienceID != user || p.TenantID.String() != h.tenant || p.Message == nil ||
		p.Message.Code != "mcp.connection_reused" || p.NotificationType != notificationdom.TypeSystemAlert {
		t.Errorf("notice %+v", p)
	}
}

// brokenReplay is a replay store that cannot be reached.
type brokenReplay struct{}

func (brokenReplay) FirstUse(context.Context, string, time.Duration) (bool, error) {
	return false, errors.New("store unreachable")
}

// A good proof the server cannot check, because its own store is down, is
// refused but not recorded as a missing proof. A missing, wrong or replayed
// one is.
func TestOnlyBadProofsAreAudited(t *testing.T) {
	h := newHarness(t)
	rec, _ := h.recorded()
	user := h.member(h.tenant, "owner")
	key := newDPoPKey(t)
	use := func(svc *mcpoauth.Service, at, proof string) error {
		_, err := svc.AuthenticateAccessToken(context.Background(), at, "198.51.100.1", nil,
			mcpoauth.DPoPRequest{Scheme: "DPoP", Proof: proof, Method: "POST"})
		return err
	}

	down := h.cfg
	down.Replay = brokenReplay{}
	svc, err := mcpoauth.NewService(down)
	if err != nil {
		t.Fatal(err)
	}
	at, _ := h.boundConnection(user, key)
	if err := use(svc, at, key.proof("POST", resource, at)); !errors.Is(err, mcpoauth.ErrDPoP) {
		t.Errorf("store down: %v, want the request refused", err)
	}
	if n := rec.count(auditdom.ActionMCPProofRefused, "dpop"); n != 0 {
		t.Errorf("store down: %d entries, want 0", n)
	}
	if err := use(svc, at, ""); err == nil {
		t.Error("used without a proof")
	}
	if n := rec.count(auditdom.ActionMCPProofRefused, "dpop"); n != 1 {
		t.Errorf("store down and no proof: %d entries, want 1", n)
	}

	for name, bad := range map[string]func(at string) string{
		"missing": func(string) string { return "" },
		"wrong":   func(at string) string { return newDPoPKey(t).proof("POST", resource, at) },
		"replayed": func(at string) string {
			p := key.proof("POST", resource, at)
			if err := use(h.svc, at, p); err != nil {
				t.Fatal(err)
			}
			return p
		},
	} {
		at, _ := h.boundConnection(user, key)
		before := rec.count(auditdom.ActionMCPProofRefused, "dpop")
		if err := use(h.svc, at, bad(at)); !errors.Is(err, mcpoauth.ErrDPoP) {
			t.Errorf("%s: %v, want ErrDPoP", name, err)
		}
		if n := rec.count(auditdom.ActionMCPProofRefused, "dpop") - before; n != 1 {
			t.Errorf("%s: %d entries, want 1", name, n)
		}
	}
}
