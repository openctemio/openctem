package mcpoauth_test

// Connecting an application whose publisher this server cannot read
// (docs/specs/mcp-inside-a-network.md, scenarios 1 to 12).

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// publisher answers for the internet and counts how often it is asked.
type publisher struct {
	mu     sync.Mutex
	asked  int
	answer func(*http.Request) (*http.Response, error)
}

func (p *publisher) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	p.asked++
	answer := p.answer
	p.mu.Unlock()
	return answer(r)
}

func (p *publisher) says(answer func(*http.Request) (*http.Response, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answer = answer
}

func (p *publisher) asks() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

func noWayOut(*http.Request) (*http.Response, error) {
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("network is unreachable")}
}

func answers(status int, body string) func(*http.Request) (*http.Response, error) {
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
}

func document(id string, redirects ...string) string {
	return `{"client_id":"` + id + `","client_name":"Desk Assistant","redirect_uris":["` + strings.Join(redirects, `","`) + `"]}`
}

// auditLog keeps what was recorded.
type auditLog struct {
	mu     sync.Mutex
	events []auditapp.AuditEvent
}

func (a *auditLog) LogEvent(_ context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

// inside is an installation in a network, and one application.
type inside struct {
	*harness
	id    string
	net   *publisher
	log   *auditLog
	clock time.Time
}

func newInside(t *testing.T) *inside {
	h := newHarness(t)
	in := &inside{harness: h, id: "https://assistant.example/" + uuid.NewString() + "/client.json",
		net: &publisher{answer: noWayOut}, log: &auditLog{}, clock: time.Now()}
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM mcp_oauth_clients WHERE client_id = $1`, in.id)
	})
	in.start(&http.Client{Transport: in.net})
	return in
}

// start is the server started with this way to the internet.
func (in *inside) start(c *http.Client) {
	in.t.Helper()
	now := func() time.Time { return in.clock }
	in.cfg.Fetcher = mcpoauth.NewFetcherWithClient(c, now)
	in.cfg.Audit = in.log
	svc, err := mcpoauth.NewService(in.cfg)
	if err != nil {
		in.t.Fatal(err)
	}
	mcpoauth.SetClock(svc, now)
	in.svc = svc
	mcpoauth.SetShipped(svc)
}

// ship puts a copy of the application's document into the release.
func (in *inside) ship(compared time.Time, redirects ...string) {
	mcpoauth.SetShipped(in.svc, &mcpoauthdom.Client{ClientID: in.id, Kind: mcpoauthdom.ClientKindMetadataDocument,
		Name: "Desk Assistant", RedirectURIs: redirects, FetchedAt: &compared})
}

// stored is a document this server read at that time.
func (in *inside) stored(read time.Time, redirects ...string) {
	in.t.Helper()
	expires := read.Add(time.Hour)
	if _, err := in.cfg.Repository.UpsertClient(context.Background(), &mcpoauthdom.Client{ClientID: in.id,
		Kind: mcpoauthdom.ClientKindMetadataDocument, Name: "Desk Assistant", RedirectURIs: redirects, FetchedAt: &read, ExpiresAt: &expires}); err != nil {
		in.t.Fatal(err)
	}
}

func (in *inside) begin(overrides map[string]string) (shared.ID, *mcpoauth.AuthorizeError) {
	o := map[string]string{"client_id": in.id}
	for k, v := range overrides {
		o[k] = v
	}
	return in.svc.StartAuthorization(context.Background(), authorizeQuery(o))
}

func (in *inside) consent(user shared.ID, tenant string) *mcpoauth.ConsentView {
	in.t.Helper()
	id, aerr := in.begin(nil)
	if aerr != nil {
		in.t.Fatalf("authorize: %+v", aerr)
	}
	v, err := in.svc.ConsentRequest(context.Background(), id, user, shared.MustIDFromString(tenant))
	if err != nil {
		in.t.Fatal(err)
	}
	return v
}

// refused checks that the sign-in ends on the page of an unread document.
func (in *inside) refused(why string) {
	in.t.Helper()
	if _, aerr := in.begin(nil); aerr == nil || !aerr.DocumentUnread || aerr.Redirect || aerr.Code != "invalid_client" {
		in.t.Errorf("%s: %+v, want the application refused", why, aerr)
	}
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// 1: a server without a way out connects a known application.
func TestNoWayOutUsesTheShippedCopy(t *testing.T) {
	in := newInside(t)
	compared := in.clock.AddDate(0, 0, -9)
	in.ship(compared, redirect)
	user := in.member(in.tenant, "owner")
	v := in.consent(user, in.tenant)
	if v.Document != mcpoauthdom.DocumentShipped || day(v.DocumentDate) != day(compared) {
		t.Errorf("consent says %q of %s, want the shipped copy of %s", v.Document, day(v.DocumentDate), day(compared))
	}

	client := map[string]string{"client_id": in.id}
	tok, oerr := in.exchange(in.approve(user, in.tenant, authorizeQuery(client)), verifier, client)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if _, err := in.principal(tok.AccessToken); err != nil {
		t.Fatalf("the connection does not work: %v", err)
	}
	if _, oerr = in.refresh(tok.RefreshToken, client); oerr != nil {
		t.Fatalf("the connection does not renew: %v", oerr)
	}
	in.log.mu.Lock()
	defer in.log.mu.Unlock()
	if len(in.log.events) == 0 || in.log.events[0].Metadata["document"] != "shipped" {
		t.Errorf("audit entry of the approval: %+v, want document=shipped", in.log.events)
	}
}

// 1: the copies of this release serve the applications as they really ask,
// on any port of the person's computer.
func TestTheReleaseConnectsRealApplications(t *testing.T) {
	in := newInside(t)
	svc, err := mcpoauth.NewService(in.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for id, to := range map[string]string{
		"https://claude.ai/oauth/claude-code-client-metadata": "http://localhost:49152/callback",
		"https://claude.ai/oauth/mcp-oauth-client-metadata":   "https://claude.ai/api/mcp/auth_callback",
		"https://vscode.dev/oauth/client-metadata.json":       "http://127.0.0.1:33418/",
	} {
		if _, aerr := svc.StartAuthorization(context.Background(), authorizeQuery(map[string]string{"client_id": id, "redirect_uri": to})); aerr != nil {
			t.Errorf("%s: %+v", id, aerr)
		}
	}
}

// 1: a read that hangs keeps the person waiting two seconds, not five.
func TestAPersonWaitsTwoSecondsWhenACopyExists(t *testing.T) {
	in := newInside(t)
	in.net.says(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	in.ship(in.clock, redirect)
	began := time.Now()
	if _, aerr := in.begin(nil); aerr != nil {
		t.Fatalf("authorize: %+v", aerr)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("waited %s, want about 2 seconds", took)
	}
}

// 2: what the publisher says now wins over every copy.
func TestThePublishedDocumentWins(t *testing.T) {
	in := newInside(t)
	in.ship(in.clock, redirect)
	in.stored(in.clock.AddDate(0, 0, -1), redirect)
	in.net.says(answers(200, document(in.id, "http://127.0.0.1/other")))
	if _, aerr := in.begin(nil); aerr == nil || aerr.Code != "invalid_request" || aerr.Redirect {
		t.Errorf("an address only the copies have: %+v, want it refused", aerr)
	}
	in.net.says(answers(200, document(in.id, redirect)))
	if v := in.consent(in.member(in.tenant, "owner"), in.tenant); v.Document != mcpoauthdom.DocumentPublished || day(v.DocumentDate) != day(in.clock) {
		t.Errorf("consent says %q of %s, want the published document of today", v.Document, day(v.DocumentDate))
	}
}

// 3: a publisher that withdrew or broke its document is final.
func TestAFinalNoUsesNoCopy(t *testing.T) {
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"404":                  answers(404, "{}"),
		"410":                  answers(410, "gone"),
		"another client_id":    answers(200, document("https://assistant.example/another.json", redirect)),
		"an object, no fields": answers(200, "{}"),
		"an object, too large": answers(200, `{"client_name":"`+strings.Repeat("x", 6000)+`"}`),
		"400":                  answers(400, "no"),
	} {
		t.Run(name, func(t *testing.T) {
			in := newInside(t)
			in.ship(in.clock, redirect)
			in.stored(in.clock.AddDate(0, 0, -1), redirect)
			in.net.says(answer)
			in.refused(name)
		})
	}
}

// 4: the page of a blocking proxy is no word of the publisher.
func TestABlockingProxyUsesTheCopy(t *testing.T) {
	page := "<!doctype html><html><body>" + strings.Repeat("Blocked. ", 1000) + "</body></html>"
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"page with 200":       answers(200, page),
		"short page with 200": answers(200, "<html></html>"),
		"empty with 200":      answers(200, ""),
		"a list":              answers(200, "[]"),
		"page with 403":       answers(403, page),
		"401":                 answers(401, ""),
		"407":                 answers(407, ""),
		"408":                 answers(408, ""),
		"429":                 answers(429, ""),
		"502":                 answers(502, ""),
		"redirect": func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://login.example/"}}, Body: http.NoBody}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := newInside(t)
			in.ship(in.clock, redirect)
			in.net.says(answer)
			if v := in.consent(in.member(in.tenant, "owner"), in.tenant); v.Document != mcpoauthdom.DocumentShipped {
				t.Errorf("consent says %q, want the shipped copy", v.Document)
			}
		})
	}
}

type oneAnswer string

func (a oneAnswer) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP(string(a))}}, nil
}

// 5: a name that leads inside is not connected to. The shipped copy needs no
// connection; a stored one is not trusted then.
func TestANameThatLeadsInside(t *testing.T) {
	in := newInside(t)
	in.start(httpsec.RequestPolicyHTTPClientWithResolver(5*time.Second, oneAnswer("10.0.0.9"), httpsec.ForClass(httpsec.ClassIdentity)))
	in.stored(in.clock.AddDate(0, 0, -1), redirect)
	in.refused("only a stored copy")
	in.refused("only a stored copy, asked again")
	in.ship(in.clock.AddDate(0, 0, -30), redirect)
	if v := in.consent(in.member(in.tenant, "owner"), in.tenant); v.Document != mcpoauthdom.DocumentShipped {
		t.Errorf("consent says %q, want the shipped copy", v.Document)
	}
}

// 6: without a copy everything is as before, whatever the reason.
func TestAnUnknownApplicationIsRefusedAsBefore(t *testing.T) {
	in := newInside(t)
	in.refused("no connection")
	in.net.says(answers(503, ""))
	in.refused("503")
	in.net.says(answers(404, ""))
	in.refused("404")
}

// 7: a shipped copy approves nothing.
func TestAShippedCopyIsNoApproval(t *testing.T) {
	in := newInside(t)
	in.cfg.TrustedClientHosts = nil
	in.start(&http.Client{Transport: in.net})
	in.ship(in.clock, redirect)
	p := in.policies[in.tenant]
	p.ClientHosts = []string{"assistant.example"}
	in.policies[in.tenant] = p
	user := in.member(in.tenant, "member", "findings:read")
	in.join(in.other, user.String(), "member")
	if v := in.consent(user, in.tenant); v.Blocked != "" {
		t.Errorf("the organization that approved the publisher: blocked %q", v.Blocked)
	}
	id, aerr := in.begin(nil)
	if aerr != nil {
		t.Fatal(aerr)
	}
	other := shared.MustIDFromString(in.other)
	v, err := in.svc.ConsentRequest(context.Background(), id, user, other)
	if err != nil {
		t.Fatal(err)
	}
	if v.Blocked != mcpoauth.BlockedClientNotFound || v.Document != mcpoauthdom.DocumentShipped {
		t.Errorf("the other organization: blocked %q, document %q", v.Blocked, v.Document)
	}
	if _, err := in.svc.Approve(context.Background(), id, user, other, mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrPolicy) {
		t.Errorf("approved in the other organization: %v", err)
	}
}

// 8: no copy brings a blocked application back.
func TestABlockedApplicationStaysBlocked(t *testing.T) {
	in := newInside(t)
	in.ship(in.clock, redirect)
	in.stored(in.clock.AddDate(0, 0, -1), redirect)
	in.exec(`UPDATE mcp_oauth_clients SET blocked_at = now() WHERE client_id = $1`, in.id)
	if _, aerr := in.begin(nil); aerr == nil || aerr.Code != "invalid_client" {
		t.Errorf("a blocked application: %+v, want it refused", aerr)
	}
	if n := in.net.asks(); n != 0 {
		t.Errorf("the publisher of a blocked application was asked %d times", n)
	}
}

// 9: the return address must be in the copy.
func TestTheReturnAddressMustBeInTheCopy(t *testing.T) {
	in := newInside(t)
	in.ship(in.clock, redirect)
	for _, to := range []string{"http://127.0.0.1:33418/other", "https://attacker.example/callback"} {
		if _, aerr := in.begin(map[string]string{"redirect_uri": to}); aerr == nil || aerr.Code != "invalid_request" || aerr.Redirect {
			t.Errorf("%s: %+v, want it refused without sending the browser there", to, aerr)
		}
	}
}

// 10: a stored copy serves for 90 days after it was read.
func TestAStoredCopyServesNinetyDays(t *testing.T) {
	in := newInside(t)
	in.stored(in.clock.AddDate(0, 0, -91), redirect)
	in.refused("read 91 days ago")
	in.stored(in.clock.AddDate(0, 0, -89), redirect)
	v := in.consent(in.member(in.tenant, "owner"), in.tenant)
	if v.Document != mcpoauthdom.DocumentStored || day(v.DocumentDate) != day(in.clock.AddDate(0, 0, -89)) {
		t.Errorf("consent says %q of %s, want the copy read 89 days ago", v.Document, day(v.DocumentDate))
	}
}

func (in *inside) row() (redirects []string, fetched time.Time) {
	in.t.Helper()
	c, err := in.cfg.Repository.GetClientByClientID(context.Background(), in.id)
	if err != nil {
		in.t.Fatal(err)
	}
	return c.RedirectURIs, *c.FetchedAt
}

// 11: of two copies the more recent one serves, and stays.
func TestAnOlderCopyDoesNotWin(t *testing.T) {
	in := newInside(t)
	yesterday := in.clock.AddDate(0, 0, -1).Truncate(time.Second)
	in.stored(yesterday, redirect, "https://assistant.example/new")
	in.ship(in.clock.AddDate(0, -1, 0), redirect)
	user := in.member(in.tenant, "owner")
	if v := in.consent(user, in.tenant); v.Document != mcpoauthdom.DocumentStored {
		t.Errorf("consent says %q, want the document read yesterday", v.Document)
	}
	in.approve(user, in.tenant, authorizeQuery(map[string]string{"client_id": in.id}))
	if redirects, fetched := in.row(); len(redirects) != 2 || !fetched.Equal(yesterday) {
		t.Errorf("stored after the approval: %v of %s, want yesterday's", redirects, fetched)
	}
}

// 11: a document read between the request and its approval stays, and its
// return addresses count.
func TestAnApprovalKeepsALaterDocument(t *testing.T) {
	in := newInside(t)
	in.ship(in.clock.AddDate(0, -1, 0), redirect)
	user := in.member(in.tenant, "owner")
	ctx, org := context.Background(), shared.MustIDFromString(in.tenant)

	id, aerr := in.begin(nil)
	if aerr != nil {
		t.Fatal(aerr)
	}
	in.stored(in.clock, redirect, "https://assistant.example/new")
	if _, err := in.svc.Approve(ctx, id, user, org, mcpoauth.Actor{}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if redirects, _ := in.row(); len(redirects) != 2 {
		t.Errorf("the shipped copy replaced a document read later: %v", redirects)
	}

	in.exec(`DELETE FROM mcp_oauth_clients WHERE client_id = $1`, in.id)
	if id, aerr = in.begin(nil); aerr != nil {
		t.Fatal(aerr)
	}
	in.stored(in.clock, "https://assistant.example/new")
	if _, err := in.svc.Approve(ctx, id, user, org, mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrConsentUnavailable) {
		t.Errorf("a return address the publisher took away: %v, want the approval refused", err)
	}
}

// R8: approving a shipped copy does not make it a document this server read.
func TestAnApprovedShippedCopyIsNotAStoredOne(t *testing.T) {
	in := newInside(t)
	in.ship(in.clock.AddDate(0, 0, -5), redirect)
	in.approve(in.member(in.tenant, "owner"), in.tenant, authorizeQuery(map[string]string{"client_id": in.id}))
	mcpoauth.SetShipped(in.svc) // the next release no longer carries it
	in.refused("a copy that was only ever shipped")
}

// 12: a publisher that cannot be read is asked once in five minutes.
func TestTheUnreadPublisherIsAskedOnce(t *testing.T) {
	in := newInside(t)
	in.ship(in.clock, redirect)
	// The test database takes about 100 connections for every test that runs.
	in.db.SetMaxOpenConns(20)
	var wg sync.WaitGroup
	failed := make(chan *mcpoauth.AuthorizeError, 100)
	for range 100 {
		wg.Go(func() {
			if _, aerr := in.begin(nil); aerr != nil {
				failed <- aerr
			}
		})
	}
	wg.Wait()
	close(failed)
	for aerr := range failed {
		t.Fatalf("authorize: %+v", aerr)
	}
	if n := in.net.asks(); n != 1 {
		t.Errorf("the publisher was asked %d times, want once", n)
	}
	in.clock = in.clock.Add(5*time.Minute + time.Second)
	in.net.says(answers(200, document(in.id, redirect)))
	if v := in.consent(in.member(in.tenant, "owner"), in.tenant); v.Document != mcpoauthdom.DocumentPublished {
		t.Errorf("five minutes later: %q, want the publisher asked again", v.Document)
	}
}

// R7: an application the organization registered has no document.
func TestARegisteredApplicationHasNoDocument(t *testing.T) {
	in := newInside(t)
	user := in.member(in.tenant, "owner")
	c, err := in.svc.CreateOrganizationClient(context.Background(), shared.MustIDFromString(in.tenant), user, "Inside", []string{redirect}, mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	in.id = c.ClientID
	if v := in.consent(user, in.tenant); v.Document != "" || !v.DocumentDate.IsZero() {
		t.Errorf("consent says %q of %s, want nothing", v.Document, v.DocumentDate)
	}
}
