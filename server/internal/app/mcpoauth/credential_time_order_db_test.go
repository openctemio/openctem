package mcpoauth_test

// The order of a credential change and a redemption, and connections stored
// by a replica of the release before this rule.

import (
	"context"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (h *harness) newPassword(user shared.ID) {
	h.t.Helper()
	if err := postgres.NewUserRepository(&postgres.DB{DB: h.db}).UpdatePasswordHash(context.Background(), user, "new-hash"); err != nil {
		h.t.Error(err)
	}
}

// oldStyle removes what a replica of the release before does not write.
func (h *harness) oldStyle(user shared.ID) {
	h.t.Helper()
	h.exec(`UPDATE mcp_oauth_grants SET approved_at = NULL, second_factor = '' WHERE user_id = $1`, user.String())
}

// exchangeWith redeems code and runs meanwhile in the middle of it.
func (h *harness) exchangeWith(code string, meanwhile func()) (*mcpoauth.TokenResponse, *mcpoauth.OAuthError) {
	h.t.Helper()
	cfg, plain := h.cfg, h.svc
	cfg.Members = membersThen{cfg.Members, meanwhile}
	svc, err := mcpoauth.NewService(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
	defer func() { h.svc = plain }()
	return h.exchange(code, verifier, nil)
}

// During a rolling upgrade: a connection without an approval time is judged
// by the time it was made.
func TestOldStyleConnectionFollowsTheChange(t *testing.T) {
	h := newHarness(t)
	after, before := h.member(h.tenant, "owner"), h.member(h.tenant, "owner")

	tok := h.connect(after, h.tenant)
	h.oldStyle(after)
	if _, err := h.principal(tok.AccessToken); err != nil {
		t.Fatalf("before any change: %v", err)
	}
	h.newPassword(after)
	h.mustRefuse(tok)

	h.newPassword(before)
	tok = h.connect(before, h.tenant)
	h.oldStyle(before)
	if _, err := h.principal(tok.AccessToken); err != nil {
		t.Errorf("made after the change: %v", err)
	}
	if _, oerr := h.refresh(tok.RefreshToken, nil); oerr != nil {
		t.Errorf("refresh of a connection made after the change: %v", oerr)
	}
}

// No clean-up runs here: the stored time alone decides.
func TestPasswordChangeDuringRedemption(t *testing.T) {
	t.Run("the change comes first", func(t *testing.T) {
		h := newHarness(t)
		user := h.member(h.tenant, "owner")
		code := h.approve(user, h.tenant, authorizeQuery(nil))
		if _, oerr := h.exchangeWith(code, func() { h.newPassword(user) }); oerr == nil || oerr.Code != "invalid_grant" {
			t.Errorf("redeemed after the change: %v, want invalid_grant", oerr)
		}
		if n := h.grants(user); n != 0 {
			t.Errorf("%d connections stored, want none", n)
		}
	})
	t.Run("the redemption comes first", func(t *testing.T) {
		h := newHarness(t)
		user := h.member(h.tenant, "owner")
		code := h.approve(user, h.tenant, authorizeQuery(nil))
		tx, err := h.db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		// The change is written but not visible while the code is redeemed.
		if _, err := tx.ExecContext(context.Background(), `UPDATE users SET password_hash = 'new', credentials_changed_at = clock_timestamp() WHERE id = $1`, user.String()); err != nil {
			t.Fatal(err)
		}
		tok, oerr := h.exchange(code, verifier, nil)
		if oerr != nil {
			t.Fatalf("redeemed before the change was visible: %v", oerr)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		h.mustRefuse(tok)
	})
	t.Run("at the same moment", func(t *testing.T) {
		h := newHarness(t)
		user := h.member(h.tenant, "owner")
		for i := range 25 {
			code := h.approve(user, h.tenant, authorizeQuery(nil))
			var tok *mcpoauth.TokenResponse
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); <-start; tok, _ = h.exchange(code, verifier, nil) }()
			go func() { defer wg.Done(); <-start; h.newPassword(user) }()
			close(start)
			wg.Wait()
			if tok == nil {
				continue
			}
			if _, err := h.principal(tok.AccessToken); err == nil {
				t.Fatalf("round %d: a connection approved before the change works", i)
			}
		}
	})
}

// One code gives exactly one connection, which the second presentation ends,
// whichever of the two is stored first.
func TestTwoRedemptionsOfOneCode(t *testing.T) {
	check := func(t *testing.T, h *harness, user shared.ID, tok *mcpoauth.TokenResponse) {
		t.Helper()
		if n := h.grants(user); n != 1 {
			t.Errorf("%d connections stored, want exactly 1", n)
		}
		if tok == nil {
			t.Fatal("no presentation was answered with a connection")
		}
		h.mustRefuse(tok)
	}
	t.Run("one after the other", func(t *testing.T) {
		h := newHarness(t)
		user := h.member(h.tenant, "owner")
		code := h.approve(user, h.tenant, authorizeQuery(nil))
		tok, oerr := h.exchange(code, verifier, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		if _, err := h.principal(tok.AccessToken); err != nil {
			t.Fatalf("before the second presentation: %v", err)
		}
		if _, oerr := h.exchange(code, verifier, nil); oerr == nil || oerr.Code != "invalid_grant" {
			t.Errorf("second presentation: %v, want invalid_grant", oerr)
		}
		check(t, h, user, tok)
	})
	t.Run("the second overtakes the first", func(t *testing.T) {
		h := newHarness(t)
		user := h.member(h.tenant, "owner")
		code := h.approve(user, h.tenant, authorizeQuery(nil))
		plain := h.svc
		var tok *mcpoauth.TokenResponse
		_, oerr := h.exchangeWith(code, func() {
			slow := h.svc
			h.svc = plain
			tok, _ = h.exchange(code, verifier, nil)
			h.svc = slow
		})
		if oerr == nil || oerr.Code != "invalid_grant" {
			t.Errorf("the overtaken presentation: %v, want invalid_grant", oerr)
		}
		check(t, h, user, tok)
	})
	t.Run("at the same moment", func(t *testing.T) {
		for range 10 {
			h := newHarness(t)
			user := h.member(h.tenant, "owner")
			code := h.approve(user, h.tenant, authorizeQuery(nil))
			res := make([]*mcpoauth.TokenResponse, 2)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range res {
				wg.Add(1)
				go func() { defer wg.Done(); <-start; res[i], _ = h.exchange(code, verifier, nil) }()
			}
			close(start)
			wg.Wait()
			if res[0] != nil && res[1] != nil {
				t.Fatal("both presentations gave a connection")
			}
			tok := res[0]
			if tok == nil {
				tok = res[1]
			}
			check(t, h, user, tok)
		}
	})
}

// grants is the number of connections ever stored for a person.
func (h *harness) grants(user shared.ID) (n int) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM mcp_oauth_grants WHERE user_id = $1`, user.String()).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}
