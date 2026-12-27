package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Spec: docs/specs/ci-wrong-audience.md. The whole path: refused exchanges,
// the record per cause, and the alert job.

// namesOrganization comes before the organization id in the default audience.
const namesOrganization = "openctem:tenant:"

type wrongAudienceRig struct {
	*ciRig
	ob  *ciAlertCapture
	job *cirunapp.AlertJob
	now time.Time
}

func newWrongAudienceRig(t *testing.T) *wrongAudienceRig {
	r := &wrongAudienceRig{ciRig: newCIRig(t), ob: &ciAlertCapture{}, now: time.Now().UTC()}
	r.svc.SetUnverifiedRefusalStore(r.repo)
	r.job = cirunapp.NewAlertJob(r.repo, r.ob, nil, cirun.StatusPolicy{}, logger.NewNop())
	r.job.SetClock(func() time.Time { return r.now })
	return r
}

func (r *wrongAudienceRig) refuse(tenant shared.ID, n int, over map[string]any) {
	r.t.Helper()
	for range n {
		tok := r.idp.token(r.t, "openctem", "acme/api", "main", "3333333333333333333333333333333333333333", over)
		if code, out := r.exchange(tenant, tok); code != http.StatusUnauthorized {
			r.t.Fatalf("exchange: %d %v", code, out)
		}
	}
}

// forge sends tokens nobody signed with the key of the CI server.
func (r *wrongAudienceRig) forge(tenant shared.ID, n int) {
	r.t.Helper()
	for range n {
		tok := r.idp.token(r.t, "openctem", "acme/api", "main", "3333333333333333333333333333333333333333", nil)
		if code, _ := r.exchange(tenant, tok[:strings.LastIndex(tok, ".")+1]+"AAAA"); code != http.StatusUnauthorized {
			r.t.Fatalf("a forged token: %d", code)
		}
	}
}

func (r *wrongAudienceRig) alerts(tenant shared.ID) int {
	r.t.Helper()
	if _, err := r.job.ReconcileTenant(context.Background(), tenant); err != nil {
		r.t.Fatal(err)
	}
	return r.ob.count("ci.token_refusals")
}

func (r *wrongAudienceRig) record(tenant shared.ID, cause string) *cirun.UnverifiedRefusal {
	r.t.Helper()
	list, err := r.repo.ListUnverifiedRefusals(context.Background(), tenant)
	if err != nil {
		r.t.Fatal(err)
	}
	for i := range list {
		if list[i].Cause == cause {
			return &list[i]
		}
	}
	return nil
}

func TestCIWrongAudience_AlertOnceWhileItLasts(t *testing.T) {
	r := newWrongAudienceRig(t)
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	r.trust(r.other, cirun.Rules{Owners: []string{"acme"}})

	r.refuse(r.tenant, cirun.TokenRefusalBurst-1, nil)
	r.forge(r.tenant, 3)
	if n := r.alerts(r.tenant); n != 0 {
		t.Fatalf("%d alerts below the limit: forged tokens counted", n)
	}
	if u := r.record(r.tenant, "audience"); u == nil || u.Count != cirun.TokenRefusalBurst-1 {
		t.Fatalf("record %+v, want %d of the audience beside the forged ones", u, cirun.TokenRefusalBurst-1)
	}
	r.refuse(r.tenant, 1, nil)
	if n := r.alerts(r.tenant); n != 1 {
		t.Fatalf("%d alerts at the limit, want one", n)
	}
	sent := r.ob.sent[len(r.ob.sent)-1]
	if sent.TenantID != r.tenant || !strings.Contains(sent.Title, cfg.Name) || !strings.Contains(sent.Body, "20 jobs") ||
		!strings.Contains(sent.Body, "wrong audience") || !strings.Contains(sent.URL, cfg.ID.String()) {
		t.Fatalf("alert %+v", sent)
	}
	// Mail and chat reach people who may not read the connection.
	for _, v := range []string{sent.Title, sent.Body, sent.URL} {
		if strings.Contains(v, "openctem:tenant:") {
			t.Fatalf("the alert shows an audience: %q", v)
		}
	}
	// It goes on, and once a night: the same alert.
	r.refuse(r.tenant, 2, nil)
	r.now = r.now.Add(20 * time.Hour)
	if n := r.alerts(r.tenant); n != 1 {
		t.Fatalf("%d alerts while it lasts, want one", n)
	}
	// 24 quiet hours end it; a new one needs new refusals.
	r.now = r.now.Add(5 * time.Hour)
	if n := r.alerts(r.tenant); n != 1 {
		t.Fatalf("%d alerts after it ended", n)
	}
	state, err := r.repo.ListAlertState(context.Background(), r.tenant)
	if err != nil || len(state) != 0 {
		t.Fatalf("alert state after 24 quiet hours: %+v %v", state, err)
	}
	// The other organization has the same CI server and sees nothing.
	if u := r.record(r.other, "audience"); u != nil {
		t.Fatalf("the other organization has %+v", u)
	}
	r.now = time.Now().UTC()
	if r.alerts(r.other); r.ob.count("ci.token_refusals") != 1 {
		t.Fatal("the other organization got an alert")
	}
}

// Made-up tokens alone raise nothing, however many come.
func TestCIWrongAudience_ForgedTokensRaiseNothing(t *testing.T) {
	r := newWrongAudienceRig(t)
	r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	if err := r.repo.RecordUnverifiedRefusal(context.Background(), cirun.UnverifiedRefusal{TenantID: r.tenant, Issuer: r.idp.url,
		Reason: cirunapp.UnverifiedNotVerified, Cause: cirunapp.VerifyCauseSignature, LastSeen: r.now, Count: 500}); err != nil {
		t.Fatal(err)
	}
	if n := r.alerts(r.tenant); n != 0 {
		t.Fatalf("%d alerts for tokens nobody signed", n)
	}
}

// The token does not say which connection it was meant for: one alert with
// the address and both names.
func TestCIWrongAudience_TwoConnectionsOneAddress(t *testing.T) {
	r := newWrongAudienceRig(t)
	a := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	b := r.trust(r.tenant, cirun.Rules{Owners: []string{"beta"}})
	r.refuse(r.tenant, cirun.TokenRefusalBurst, nil)
	if n := r.alerts(r.tenant); n != 1 {
		t.Fatalf("%d alerts, want one for the address", n)
	}
	sent := r.ob.sent[len(r.ob.sent)-1]
	if !strings.Contains(sent.Title, "example.com") || !strings.Contains(sent.Body, a.Name) || !strings.Contains(sent.Body, b.Name) ||
		strings.Contains(sent.URL, a.ID.String()) || strings.Contains(sent.URL, b.ID.String()) {
		t.Fatalf("alert %+v, want the address and both connections", sent)
	}
}

// A connection that is turned off raises nothing any more.
func TestCIWrongAudience_ConnectionTurnedOff(t *testing.T) {
	r := newWrongAudienceRig(t)
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	r.refuse(r.tenant, cirun.TokenRefusalBurst, nil)
	if _, err := r.db.ExecContext(context.Background(), `UPDATE ci_trust_configs SET enabled = false WHERE tenant_id = $1 AND id = $2`,
		r.tenant.String(), cfg.ID.String()); err != nil {
		t.Fatal(err)
	}
	if n := r.alerts(r.tenant); n != 0 {
		t.Fatalf("%d alerts for a connection that is off", n)
	}
}

// Expired tokens are another cause with its own count: the two are not added
// up to one alert.
func TestCIWrongAudience_CausesDoNotMix(t *testing.T) {
	r := newWrongAudienceRig(t)
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	past := time.Now().Add(-2 * time.Hour)
	r.refuse(r.tenant, 12, nil)
	r.refuse(r.tenant, 12, map[string]any{"aud": cfg.Audience, "iat": past.Unix(), "nbf": past.Unix(),
		"exp": jwtv5.NewNumericDate(past.Add(time.Hour)).Unix()})
	if a, e := r.record(r.tenant, "audience"), r.record(r.tenant, "expired"); a == nil || e == nil || a.Count != 12 || e.Count != 12 {
		t.Fatalf("audience %+v, expired %+v, want 12 each", a, e)
	}
	if n := r.alerts(r.tenant); n != 0 {
		t.Fatalf("%d alerts, want none below the limit of each cause", n)
	}
}

// An organization id pasted with a space or a line break: the id is trimmed
// where it is read, so the audience made from it is compared the same way.
// The run lands in the organization the token names, and in no other.
func TestCIWrongAudience_PastedWhiteSpaceIsAccepted(t *testing.T) {
	r := newWrongAudienceRig(t)
	r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	r.trust(r.other, cirun.Rules{Owners: []string{"acme"}})
	id, other := r.tenant.String(), r.other.String()
	const sha = "3333333333333333333333333333333333333333"
	send := func(tenantID, aud string) (int, map[string]any) {
		t.Helper()
		resp, out := r.post("/api/v1/ci/oidc/exchange", "", map[string]string{"tenant_id": tenantID,
			"id_token": r.idp.token(t, aud, "acme/api", "main", sha, nil)})
		return resp.StatusCode, out
	}
	accepted := 0
	for name, v := range map[string]string{"space at the end": id + " ", "line break": id + "\n", "windows line break": id + "\r\n",
		"space at the start": " " + id, "tab": id + "\t", "both ends": " " + id + " \n"} {
		// As a job sends it: the id with the white space, and trimmed by the runner.
		for _, sent := range []string{v, id} {
			code, out := send(sent, namesOrganization+v)
			if code != http.StatusCreated {
				t.Errorf("%s: %d %v", name, code, out)
				continue
			}
			accepted++
			var tenant string
			if err := r.db.QueryRowContext(context.Background(), `SELECT tenant_id FROM ci_runs WHERE id = $1 AND tenant_id = $2`,
				out["run_id"], id).Scan(&tenant); err != nil {
				t.Errorf("%s: the run is not in the organization of the token: %v", name, err)
			}
		}
	}
	if accepted != 12 {
		t.Fatalf("%d of 12 accepted", accepted)
	}
	for name, tc := range map[string][2]string{
		"another organization's id with a space": {id, namesOrganization + other + " "},
		"white space inside the id":              {id, namesOrganization + id[:8] + " " + id[8:]},
		"line break inside the id":               {id, namesOrganization + id[:8] + "\n" + id[8:]},
		"no id":                                  {id, namesOrganization + " \n"},
		"white space only":                       {id, " \r\n"},
		"upper case":                             {id, strings.ToUpper(namesOrganization + id)},
		"text after the id":                      {id, namesOrganization + id + " x"},
		"text before":                            {id, "x " + namesOrganization + id},
	} {
		if code, out := send(tc[0], tc[1]); code != http.StatusUnauthorized {
			t.Errorf("%s: %d %v, want a refusal", name, code, out)
		}
	}
	// The accepted ones are not in the count of refusals.
	if u := r.record(r.tenant, "audience"); u == nil || u.Count != 8 {
		t.Errorf("refused for the audience: %+v, want 8", u)
	}
	if u := r.record(r.tenant, "claims"); u != nil {
		t.Errorf("an audience without an id counts as a missing field: %+v", u)
	}
	if u := r.record(r.other, "audience"); u != nil {
		t.Errorf("the other organization has %+v", u)
	}
}

// Two connections of one address whose audiences differ only in white space
// are saved with the same audience: the rules decide between them, as for any
// two connections with one audience.
func TestCIWrongAudience_ConnectionsThatDiffOnlyInWhiteSpace(t *testing.T) {
	r := newWrongAudienceRig(t)
	own := "https://scan.example.com/" + r.tenant.String()
	ids := map[string]string{}
	for owner, aud := range map[string]string{"acme": own, "beta": " " + own + "\n"} {
		c, err := r.svc.CreateTrustConfig(context.Background(), r.tenant, cirunapp.TrustConfigInput{Name: owner, Provider: "gitlab",
			Issuer: r.idp.url, Audience: aud, Rules: cirun.Rules{Owners: []string{owner}}}, cirunapp.Actor{Email: "admin@acme.test"})
		if err != nil {
			t.Fatalf("%s: %v", owner, err)
		}
		if c.Audience != own {
			t.Fatalf("%s saved with the audience %q", owner, c.Audience)
		}
		ids[owner] = c.ID.String()
	}
	for owner, want := range ids {
		for _, aud := range []string{own, own + " ", "\t" + own} {
			code, out := r.exchange(r.tenant, r.idp.token(t, aud, owner+"/api", "main", "3333333333333333333333333333333333333333", nil))
			if code != http.StatusCreated {
				t.Fatalf("%s with %q: %d %v", owner, aud, code, out)
			}
			var got string
			if err := r.db.QueryRowContext(context.Background(), `SELECT trust_config_id FROM ci_runs WHERE id = $1 AND tenant_id = $2`,
				out["run_id"], r.tenant.String()).Scan(&got); err != nil || got != want {
				t.Fatalf("%s: the run is under %s (%v), want %s", owner, got, err, want)
			}
		}
	}
}

// What the job reads, as the API sends it. Ids are cut out of every error
// text, so an audience with an id must not be quoted: it would look empty.
func TestCIWrongAudience_TextOfTheJob(t *testing.T) {
	r := newWrongAudienceRig(t)
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	const other = "The CI token was not accepted: the token was made for another organization id than the one in OPENCTEM_TENANT_ID."
	const leftOut = "Its value is left out here because it contains an id"
	for name, tc := range map[string]struct {
		aud       any
		want, not string
	}{
		"another organization":           {namesOrganization + r.other.String(), other, "wrong audience"},
		"another organization, a space":  {namesOrganization + r.other.String() + " ", other, "wrong audience"},
		"another among several":          {[]string{"https://scan.example.com", namesOrganization + r.other.String()}, other, "wrong audience"},
		"other value with an id":         {"https://scan.example.com/" + r.other.String(), leftOut, "another organization"},
		"a value without an id":          {"openctem", `The token has "openctem"`, "left out"},
		"an empty variable":              {namesOrganization, `The token has no organization id after "openctem:tenant:"`, "left out"},
		"a variable that was not filled": {namesOrganization + "$OPENCTEM_TENANT_ID", `The token has "openctem:tenant:$OPENCTEM_TENANT_ID"`, "left out"},
	} {
		code, out := r.exchange(r.tenant, r.idp.token(t, "", "acme/api", "main", "3333333333333333333333333333333333333333", map[string]any{"aud": tc.aud}))
		msg, _ := out["message"].(string)
		if code != http.StatusUnauthorized || out["code"] != "CI_TOKEN_AUDIENCE_MISMATCH" {
			t.Errorf("%s: %d %v", name, code, out)
		}
		if !strings.Contains(msg, tc.want) || strings.Contains(msg, tc.not) {
			t.Errorf("%s: %q, want %q and not %q", name, msg, tc.want, tc.not)
		}
		if strings.Contains(msg, `has "openctem:tenant:"`) || strings.Contains(msg, `""`) || strings.Contains(msg, `com/"`) {
			t.Errorf("%s: the value looks empty: %q", name, msg)
		}
		if strings.Contains(msg, cfg.Name) || strings.Contains(msg, r.other.String()) {
			t.Errorf("%s: the text names the connection or an id: %q", name, msg)
		}
	}
	// Nobody signed it: the text says nothing about the token.
	tok := r.idp.token(t, namesOrganization+r.other.String(), "acme/api", "main", "3333333333333333333333333333333333333333", nil)
	if _, out := r.exchange(r.tenant, tok[:strings.LastIndex(tok, ".")+1]+"AAAA"); out["code"] != "CI_TOKEN_NOT_TRUSTED" ||
		strings.Contains(fmt.Sprint(out["message"]), "another organization") {
		t.Errorf("a forged token was told %v", out)
	}
}

// A token with a wrong audience that expired as well: the job reads both, or
// the person fixes one and meets the other. The response cuts long texts, so
// the fix has to fit.
func TestCIWrongAudience_ExpiredToo(t *testing.T) {
	r := newWrongAudienceRig(t)
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	past := time.Now().Add(-2 * time.Hour)
	old := func(aud string) map[string]any {
		return map[string]any{"aud": aud, "iat": past.Unix(), "nbf": past.Unix(), "exp": past.Add(time.Hour).Unix()}
	}
	const fix = "exchange the token at the start of the job."
	for name, tc := range map[string]struct {
		over map[string]any
		code string
		want []string
	}{
		"wrong and expired": {old("openctem"), "CI_TOKEN_AUDIENCE_MISMATCH", []string{"has a wrong audience and had expired", fix}},
		"another organization and expired": {old(namesOrganization + r.other.String()), "CI_TOKEN_AUDIENCE_MISMATCH",
			[]string{"names another organization id and had expired", fix}},
		"only expired": {old(cfg.Audience), "CI_TOKEN_EXPIRED", []string{"the token expired. Exchange it", "platform time "}},
		"only wrong":   {map[string]any{"aud": "openctem"}, "CI_TOKEN_AUDIENCE_MISMATCH", []string{"under CI/CD, Connections.", `The token has "openctem".`}},
	} {
		code, out := r.exchange(r.tenant, r.idp.token(t, "", "acme/api", "main", "3333333333333333333333333333333333333333", tc.over))
		msg, _ := out["message"].(string)
		if code != http.StatusUnauthorized || out["code"] != tc.code {
			t.Errorf("%s: %d %v", name, code, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: %q lacks %q", name, msg, w)
			}
		}
	}
	// Nobody signed it: nothing about its times or audience.
	tok := r.idp.token(t, "", "acme/api", "main", "3333333333333333333333333333333333333333", old("openctem"))
	if _, out := r.exchange(r.tenant, tok[:strings.LastIndex(tok, ".")+1]+"AAAA"); out["code"] != "CI_TOKEN_NOT_TRUSTED" {
		t.Errorf("a forged token was told %v", out)
	}
}

// What the last refused token says about itself reaches the administrator as
// short plain text, and only from a token the organization's own CI server
// signed.
func TestCIWrongAudience_TokenTextIsKeptPlain(t *testing.T) {
	r := newWrongAudienceRig(t)
	r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	r.trust(r.other, cirun.Rules{Owners: []string{"acme"}})
	text := func() (aud, repo string) {
		t.Helper()
		if err := r.db.QueryRowContext(context.Background(), `SELECT last_audience, last_repository FROM ci_unverified_refusals
			WHERE tenant_id = $1 AND cause = 'audience'`, r.tenant.String()).Scan(&aud, &repo); err != nil {
			t.Fatal(err)
		}
		return aud, repo
	}
	r.refuse(r.tenant, 1, map[string]any{"aud": "https://scan.example.com"})
	if aud, repo := text(); aud != "https://scan.example.com" || repo != "acme/api" {
		t.Fatalf("kept %q of %q", aud, repo)
	}
	// Made-up tokens change nothing.
	forged := r.idp.token(t, "evil", "evil/repo", "main", "3333333333333333333333333333333333333333", nil)
	r.exchange(r.tenant, forged[:strings.LastIndex(forged, ".")+1]+"AAAA")
	if aud, repo := text(); aud != "https://scan.example.com" || repo != "acme/api" {
		t.Fatalf("a forged token changed it to %q of %q", aud, repo)
	}
	r.refuse(r.tenant, 1, map[string]any{"aud": "<b>a</b>\r\n\x1b[31m\u202eb " + strings.Repeat("é", 5000)})
	aud, _ := text()
	if !strings.HasPrefix(aud, "<b>a</b> [31mb é") || len(aud) > cirun.MaxRefusedTokenText || !utf8.ValidString(aud) {
		t.Fatalf("kept %d bytes: %.60q", len(aud), aud)
	}
	var n int
	if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM ci_unverified_refusals WHERE tenant_id = $1`,
		r.other.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the other organization has %d records, %v", n, err)
	}
}

// The page that warns about refused jobs reads once. With nothing refused the
// configurations are not read for it; with a refused job they come along with
// their last accepted job; the other organization gets none of it.
func TestCIWrongAudience_OneReadForTheWarning(t *testing.T) {
	r := newWrongAudienceRig(t)
	ctx := context.Background()
	cfg := r.trust(r.tenant, cirun.Rules{Owners: []string{"acme"}})
	r.trust(r.other, cirun.Rules{Owners: []string{"acme"}})
	if list, configs, err := r.svc.UnverifiedRefusalsIfAny(ctx, r.tenant); err != nil || len(list) != 0 || len(configs) != 0 {
		t.Fatalf("nothing refused: %+v %d configurations %v", list, len(configs), err)
	}
	if _, configs, err := r.svc.UnverifiedRefusals(ctx, r.tenant); err != nil || len(configs) != 1 {
		t.Fatalf("the list of its own: %d configurations %v", len(configs), err)
	}
	r.refuse(r.tenant, 2, nil)
	list, configs, err := r.svc.UnverifiedRefusalsIfAny(ctx, r.tenant)
	if err != nil || len(list) != 1 || list[0].Count != 2 || len(configs) != 1 || configs[0].LastUsedAt != nil {
		t.Fatalf("a refused job: %+v %+v %v", list, configs, err)
	}
	if code, out := r.exchange(r.tenant, r.idp.token(t, cfg.Audience, "acme/api", "main", "4444444444444444444444444444444444444444", nil)); code != http.StatusCreated {
		t.Fatalf("exchange: %d %v", code, out)
	}
	if _, configs, err = r.svc.UnverifiedRefusalsIfAny(ctx, r.tenant); err != nil || len(configs) != 1 || configs[0].LastUsedAt == nil {
		t.Fatalf("after an accepted job: %+v %v", configs, err)
	}
	if list, configs, err := r.svc.UnverifiedRefusalsIfAny(ctx, r.other); err != nil || len(list) != 0 || len(configs) != 0 {
		t.Fatalf("the other organization reads %+v %+v %v", list, configs, err)
	}
}
