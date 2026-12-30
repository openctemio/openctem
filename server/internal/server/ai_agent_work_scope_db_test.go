package server

// The scope mcp:work.take follows what the person agreed to
// (docs/specs/agent-work.md, R4), also when a sign-in started before they
// changed their mind and is finished after it.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// token asks POST /oauth/token.
func (r *workRig) token(form url.Values) (int, string) {
	r.t.Helper()
	form.Set("resource", r.resource())
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, r.srv.URL+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Error(err)
		return 0, ""
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (r *workRig) resource() string {
	r.t.Helper()
	e, err := mcpoauth.NewEndpoints(r.cfg.App.URL)
	if err != nil {
		r.t.Fatal(err)
	}
	return e.Resource
}

// refreshToken gives the sign-in of a a refresh token.
func (r *workRig) refreshToken(a workAIAgent) string {
	raw := mcpoauth.RefreshTokenPrefix + strings.ReplaceAll(r.uid()+r.uid(), "-", "")
	r.exec(`INSERT INTO mcp_oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES ($1, $2, 'refresh', now() + interval '1 hour')`,
		crypto.HashTokenPeppered(raw, r.cfg.Encryption.Key), a.grant)
	return raw
}

func scopeOf(t *testing.T, answer string) string {
	t.Helper()
	var ans struct {
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal([]byte(answer), &ans); err != nil {
		t.Fatalf("%v: %.300s", err, answer)
	}
	return ans.Scope
}

func TestAIAgentWork_TheScopeFollowsTheAgreement(t *testing.T) {
	r := newWorkRig(t)
	const read = "mcp:findings.read"

	// approved is a sign-in the person allowed; redeem finishes it.
	allowed := func(a workAIAgent, body map[string]any, scopes ...string) (redeem func() (int, string)) {
		verifier := strings.Repeat("v", 50)
		sum := sha256.Sum256([]byte(verifier))
		id := r.consentRequest(a, scopes...)
		r.exec(`UPDATE mcp_oauth_requests SET code_challenge = $2 WHERE id = $1`, id, base64.RawURLEncoding.EncodeToString(sum[:]))
		code, out := r.call(a.web, http.MethodPost, "/api/v1/oauth/requests/"+id+"/approve", body)
		var ans map[string]string
		if err := json.Unmarshal([]byte(out), &ans); code != http.StatusOK || err != nil {
			t.Fatalf("allow: %d %.300s %v", code, out, err)
		}
		var secret string
		for _, v := range ans {
			if u, err := url.Parse(v); err == nil && u.Query().Get("code") != "" {
				secret = u.Query().Get("code")
			}
		}
		return func() (int, string) {
			return r.token(url.Values{"grant_type": {"authorization_code"}, "code": {secret}, "code_verifier": {verifier},
				"client_id": {a.client}, "redirect_uri": {"http://127.0.0.1/cb"}})
		}
	}

	approved := func(a workAIAgent, kinds ...string) func() (int, string) {
		return allowed(a, map[string]any{"kinds": kinds}, read)
	}

	// SECURITY: "Read only" on the page is what the token holds.
	const wide, everyday = "mcp:read", "mcp:work"
	for name, c := range map[string]struct {
		before []string
		body   map[string]any
		want   string
	}{
		"reading only, with work ticked":         {nil, map[string]any{"access_level": "read", "kinds": []string{kindCheck}}, wide},
		"reading only, with work agreed before":  {[]string{kindCheck}, map[string]any{"access_level": "read"}, wide},
		"all it asks for, work agreed before":    {[]string{kindCheck}, map[string]any{"access_level": "all"}, wide + " " + everyday + " " + workScope},
		"an older page, with work agreed before": {[]string{kindCheck}, map[string]any{}, wide + " " + everyday + " " + workScope},
	} {
		t.Run(name, func(t *testing.T) {
			a := r.aiAgent("member")
			if c.before != nil {
				r.agree(a, c.before...)
			}
			code, out := allowed(a, c.body, wide, everyday)()
			if code != http.StatusOK {
				t.Fatalf("redeem: %d %.300s", code, out)
			}
			now := r.lastConnection(a.mcpPerson)
			if got := r.scopes(now); got != c.want || scopeOf(t, out) != c.want {
				t.Errorf("the connection holds %q, the answer says %q, want %q", got, scopeOf(t, out), c.want)
			}
			if c.want != wide {
				return
			}
			// A renewal brings nothing back either.
			code, out = r.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r.refreshToken(now)}, "client_id": {a.client}, "scope": {wide}})
			if code != http.StatusOK || scopeOf(t, out) != wide || r.scopes(now) != wide {
				t.Errorf("after a renewal: %d %.300s, the connection holds %q", code, out, r.scopes(now))
			}
			// What was agreed before stays, for the other connections and the next one.
			if n := r.count(`SELECT count(*) FROM mcp_connection_work WHERE person_id = $1 AND agreed_kinds <> '{}'`, a.id.String()); (n > 0) != (c.before != nil) {
				t.Errorf("%d agreements are stored", n)
			}
			// With nothing but that connection left, there is nobody to give work to.
			r.exec(`UPDATE mcp_oauth_grants SET revoked_at = now(), revoked_reason = 'user' WHERE id = $1`, a.grant)
			if code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding()); code != http.StatusForbidden || !strings.Contains(out, "KIND_NOT_AGREED") {
				t.Errorf("work for a connection that only reads: %d %.300s", code, out)
			}
		})
	}

	t.Run("a sign-in allowed before the tick is taken away", func(t *testing.T) {
		a := r.aiAgent("member")
		redeem := approved(a, kindCheck)
		r.agree(a)
		code, out := redeem()
		if code != http.StatusOK {
			t.Fatalf("redeem: %d %.300s", code, out)
		}
		if got := r.scopes(r.lastConnection(a.mcpPerson)); got != read || scopeOf(t, out) != read {
			t.Errorf("the connection holds %q, the answer says %q, want %q", got, scopeOf(t, out), read)
		}
	})

	t.Run("a sign-in allowed before the tick is set", func(t *testing.T) {
		a := r.aiAgent("member")
		redeem := approved(a)
		r.agree(a, kindCheck)
		code, out := redeem()
		if code != http.StatusOK {
			t.Fatalf("redeem: %d %.300s", code, out)
		}
		if got := r.scopes(r.lastConnection(a.mcpPerson)); got != read+" "+workScope || scopeOf(t, out) != got {
			t.Errorf("the connection holds %q, the answer says %q", got, scopeOf(t, out))
		}
	})

	t.Run("a refresh in the same moment", func(t *testing.T) {
		a := r.ready("member")
		raw := r.refreshToken(a)
		// The refresh has read the connection and waits for its token.
		tx, err := r.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(t.Context(), `SELECT 1 FROM mcp_oauth_tokens WHERE grant_id = $1 AND kind = 'refresh' FOR UPDATE`, a.grant); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			code int
			out  string
		}
		done := make(chan answer, 1)
		go func() {
			code, out := r.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {raw}, "client_id": {a.client}, "scope": {read + " " + workScope}})
			done <- answer{code, out}
		}()
		waits := 0
		for end := time.Now().Add(10 * time.Second); waits == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			waits = r.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%UPDATE mcp_oauth_tokens SET used_at%'`)
		}
		if waits == 0 {
			t.Fatal("the refresh does not wait")
		}
		r.agree(a)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		ans := <-done
		if ans.code != http.StatusOK {
			t.Fatalf("refresh: %d %.300s", ans.code, ans.out)
		}
		if got := r.scopes(a); got != read || scopeOf(t, ans.out) != read {
			t.Errorf("the connection holds %q, the answer says %q, want %q", got, scopeOf(t, ans.out), read)
		}
	})
	t.Run("a sign-in finished while the tick is set", func(t *testing.T) {
		a := r.aiAgent("member")
		// Whoever finishes a sign-in holds this lock until it is stored.
		tx, err := r.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('agent-work:' || $1::text || ':' || $2::text || ':' || $3::text, 0))`,
			r.tenantA.String(), a.id.String(), a.client); err != nil {
			t.Fatal(err)
		}
		done := make(chan int, 1)
		go func() {
			code, _ := r.setKinds(a, kindCheck)
			done <- code
		}()
		waits := 0
		for end := time.Now().Add(10 * time.Second); waits == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			waits = r.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'advisory' AND query LIKE '%agent-work:%'`)
		}
		if waits == 0 {
			t.Fatal("the person's choice does not wait")
		}
		second := r.uid()
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO mcp_oauth_grants (id, tenant_id, user_id, client_ref, resource, scopes, expires_at, approved_at)
			SELECT $2, tenant_id, user_id, client_ref, resource, scopes, expires_at, now() FROM mcp_oauth_grants WHERE id = $1`, a.grant, second); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if code := <-done; code != http.StatusOK {
			t.Fatalf("agree: %d", code)
		}
		if n := r.count(`SELECT count(*) FROM mcp_oauth_grants WHERE id IN ($1, $2) AND scopes @> ARRAY['mcp:work.take']`, a.grant, second); n != 2 {
			t.Errorf("%d of two sign-ins hold the scope", n)
		}
	})
}
