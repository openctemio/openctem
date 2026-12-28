package mcpoauth_test

// An approval turns into one connection, in one step: the code (or device
// code) is marked used and the connection is stored together, so a second
// presentation always finds the connection it has to end.

import (
	"context"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/testdb"
)

// A code presented twice at the same moment gives at most one connection,
// and that connection ends.
func TestParallelCodeRedemptionEndsTheConnection(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	const rounds = 25
	live := 0
	for range rounds {
		code := h.approve(user, h.tenant, authorizeQuery(nil))
		start := make(chan struct{})
		res := make([]*mcpoauth.TokenResponse, 2)
		var wg sync.WaitGroup
		for j := range res {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res[j], _ = h.exchange(code, verifier, nil)
			}()
		}
		close(start)
		wg.Wait()
		if res[0] != nil && res[1] != nil {
			t.Fatal("one code gave two connections")
		}
		for _, r := range res {
			if r == nil {
				continue
			}
			if _, err := h.principal(r.AccessToken); err == nil {
				live++
			}
		}
	}
	if live > 0 {
		t.Errorf("in %d of %d rounds the connection outlived the second presentation of its code", live, rounds)
	}
}

// Two refreshes of one token at the same moment never both succeed, and the
// connection ends.
func TestParallelRefreshEndsTheConnection(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	for i := range 25 {
		tok, oerr := h.exchange(h.approve(user, h.tenant, authorizeQuery(nil)), verifier, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		start := make(chan struct{})
		res := make([]*mcpoauth.TokenResponse, 2)
		var wg sync.WaitGroup
		for j := range res {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res[j], _ = h.refresh(tok.RefreshToken, nil)
			}()
		}
		close(start)
		wg.Wait()
		if res[0] != nil && res[1] != nil {
			t.Fatal("both refreshes succeeded")
		}
		for _, r := range append(res, tok) {
			if r == nil {
				continue
			}
			if _, err := h.principal(r.AccessToken); err == nil {
				t.Fatalf("round %d: a token outlived the reuse", i)
			}
		}
	}
}

// A connection that cannot be stored leaves the approval usable: nothing is
// half done, and the client may try again while the code lives.
func TestFailedStoreLeavesTheApproval(t *testing.T) {
	h := newHarness(t)
	user := h.member(h.tenant, "owner")
	code := h.approve(user, h.tenant, authorizeQuery(nil))
	// Only this test's organization is refused. The app role cannot alter a table.
	owner := testdb.OpenMigrator(t)
	alter := func(change string) {
		t.Helper()
		if _, err := owner.ExecContext(context.Background(), `ALTER TABLE mcp_oauth_grants `+change); err != nil {
			t.Fatal(err)
		}
	}
	alter(`ADD CONSTRAINT test_no_grant CHECK (tenant_id <> '` + h.tenant + `') NOT VALID`)
	drop := func() { alter(`DROP CONSTRAINT IF EXISTS test_no_grant`) }
	t.Cleanup(drop)
	if _, oerr := h.exchange(code, verifier, nil); oerr == nil || oerr.Code != "server_error" {
		t.Fatalf("exchange with a failing store: %v, want server_error", oerr)
	}
	drop()
	tok, oerr := h.exchange(code, verifier, nil)
	if oerr != nil {
		t.Fatalf("second try after a failed store: %v", oerr)
	}
	if _, err := h.principal(tok.AccessToken); err != nil {
		t.Fatal(err)
	}
}
