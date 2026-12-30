package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeOrigin struct {
	entered bool
	err     error
}

func (f fakeOrigin) AddressEnteredByOrganization(context.Context, shared.ID, string) (bool, error) {
	return f.entered, f.err
}

var leavingKey = []byte("0123456789abcdef0123456789abcdef")

func leavingConn(target string) leavingConnection {
	return leavingConnection{tenantID: shared.NewID(), displayName: "Example Corp", shortName: "acme", id: "c-1", target: target, trust: []string{"entity", "cert"}}
}

func decideLeaving(t *testing.T, g *LeavingGate, c leavingConnection, in LeavingInput) leavingDecision {
	t.Helper()
	d, err := g.decide(context.Background(), c, in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestOwnerProvider_LeavingPage(t *testing.T) {
	const target = "https://Login.example.com:8443/authorize?client_id=x"
	for name, tc := range map[string]struct {
		gate *LeavingGate
		page bool
	}{
		"entered by the organization": {NewLeavingGate(leavingKey, fakeOrigin{entered: true}), true},
		"unknown who entered it":      {NewLeavingGate(leavingKey, fakeOrigin{err: errors.New("db down")}), true},
		"set up by the platform":      {NewLeavingGate(leavingKey, fakeOrigin{}), false},
		"no organization may enter":   {NewLeavingGate(leavingKey, nil), false},
		"not wired":                   {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			d := decideLeaving(t, tc.gate, leavingConn(target), LeavingInput{})
			if (d.page != nil) != tc.page {
				t.Fatalf("page %+v, want one: %v", d.page, tc.page)
			}
			if tc.page && (d.page.Organization != "" || d.page.Host != "login.example.com:8443" || d.shown != "") {
				t.Fatalf("decision %+v", d)
			}
		})
	}
	g := NewLeavingGate(leavingKey, fakeOrigin{entered: true})
	for _, bad := range []string{"https://lögin.example.com/", "https://", "::", "/relative"} {
		if _, err := g.decide(context.Background(), leavingConn(bad), LeavingInput{Confirmed: true}); err == nil {
			t.Errorf("%q started a sign-in", bad)
		}
	}
}

func TestLeavingPage_OnlyTwoHostsAreExempt(t *testing.T) {
	g := NewLeavingGate(leavingKey, fakeOrigin{entered: true})
	for target, page := range map[string]bool{
		"https://login.microsoftonline.com/x/oauth2/v2.0/authorize": false,
		"https://accounts.google.com/o/oauth2/v2/auth":              false,
		"https://LOGIN.microsoftonline.com/x":                       false,
		"http://login.microsoftonline.com/x":                        true,
		"https://login.microsoftonline.com:8443/x":                  true,
		"https://login.microsoftonline.com.example.com/x":           true,
		"https://evil.example.com/login.microsoftonline.com":        true,
		"https://login.microsoftonline.com@example.com/x":           true,
		"https://xlogin.microsoftonline.com/x":                      true,
		"https://x.login.microsoftonline.com/x":                     true,
		"https://accounts.google.com.example.com/x":                 true,
		"https://xaccounts.google.com/x":                            true,
		"https://x.accounts.google.com/x":                           true,
		"https://sites.google.com/x":                                true,
		"https://acme.okta.com/oauth2/default/v1/authorize":         true,
	} {
		d, err := g.decide(context.Background(), leavingConn(target), LeavingInput{})
		if asked := err != nil || d.page != nil; asked != page {
			t.Errorf("%s: asked %v, want %v", target, asked, page)
		}
	}
}

func TestLeavingPage_SkippedOnlyAfterSuccessAtSameHost(t *testing.T) {
	g := NewLeavingGate(leavingKey, fakeOrigin{entered: true})
	now := time.Now()
	g.now = func() time.Time { return now }
	c := leavingConn("https://login.example.com/a")

	// Continue starts the sign-in; the cookie of the attempt skips nothing.
	d := decideLeaving(t, g, c, LeavingInput{Confirmed: true})
	if d.page != nil || d.shown == "" {
		t.Fatalf("Continue: %+v", d)
	}
	if again := decideLeaving(t, g, c, LeavingInput{Left: d.shown}); again.page == nil {
		t.Fatal("an attempt that did not finish skipped the page")
	}

	left := g.leftAfter(c, d.shown)
	if left == "" {
		t.Fatal("nothing kept after a sign-in")
	}
	if skip := decideLeaving(t, g, c, LeavingInput{Left: left}); skip.page != nil || skip.shown != "" {
		t.Fatalf("not skipped after a sign-in: %+v", skip)
	}

	// Anything that changed shows the page again.
	other := func(f func(*leavingConnection)) leavingConnection {
		x := c
		x.trust = append([]string(nil), c.trust...)
		f(&x)
		return x
	}
	for name, x := range map[string]leavingConnection{
		"host":                 other(func(x *leavingConnection) { x.target = "https://login.example.net/a" }),
		"port":                 other(func(x *leavingConnection) { x.target = "https://login.example.com:444/a" }),
		"certificate":          other(func(x *leavingConnection) { x.trust[1] = "new" }),
		"connection":           other(func(x *leavingConnection) { x.id = "c-2" }),
		"another organization": other(func(x *leavingConnection) { x.tenantID = shared.NewID() }),
		"values moved":         other(func(x *leavingConnection) { x.trust = []string{"entitycert", ""} }),
	} {
		if decideLeaving(t, g, x, LeavingInput{Left: left}).page == nil {
			t.Errorf("%s changed and the page was skipped", name)
		}
		if g.leftAfter(x, d.shown) != "" {
			t.Errorf("%s changed during the sign-in and was kept", name)
		}
	}

	now = now.Add(11 * time.Minute)
	if g.leftAfter(c, d.shown) != "" {
		t.Error("an attempt older than 10 minutes was kept")
	}
	now = now.Add(90 * 24 * time.Hour)
	if decideLeaving(t, g, c, LeavingInput{Left: left}).page == nil {
		t.Error("skipped after 90 days")
	}
}

// A signed-out page never tells an organization's display name. Only a browser
// that completed a sign-in to the organization sees it.
func TestLeavingPage_FirstVisitNeverShowsTheDisplayName(t *testing.T) {
	g := NewLeavingGate(leavingKey, fakeOrigin{entered: true})
	c := leavingConn("https://login.example.com/a")
	name := func(c leavingConnection, in LeavingInput) string {
		t.Helper()
		d := decideLeaving(t, g, c, in)
		if d.page == nil {
			t.Fatal("no page")
		}
		return d.page.Organization
	}
	for given, want := range map[string]string{
		"acme": "acme", "Acme": "Acme", // as typed
		"": "", "globex": "", "Example Corp": "", "acme ": "", "r1.eA.eA": "",
	} {
		if got := name(c, LeavingInput{ShortName: given}); got != want {
			t.Errorf("came with %q: named %q, want %q", given, got, want)
		}
	}

	// Continue alone, or a sign-in that did not finish, proves nothing.
	shown := decideLeaving(t, g, c, LeavingInput{Confirmed: true}).shown
	if got := name(c, LeavingInput{Left: shown}); got != "" {
		t.Errorf("before a sign-in: named %q", got)
	}

	left := g.leftAfter(c, shown)
	moved := c
	moved.target, moved.id = "https://login.example.net/", "c-2"
	if got := name(moved, LeavingInput{Left: left}); got != "Example Corp" {
		t.Errorf("after a sign-in, new address: named %q", got)
	}
	other := moved
	other.tenantID = shared.NewID()
	forged := NewLeavingGate([]byte("another key of thirty-two bytes!"), fakeOrigin{entered: true})
	forgedLeft := forged.leftAfter(c, decideLeaving(t, forged, c, LeavingInput{Confirmed: true}).shown)
	exp, _, _ := strings.Cut(left, ".")
	for label, got := range map[string]string{
		"another organization": name(other, LeavingInput{Left: left}),
		"forged":               name(moved, LeavingInput{Left: forgedLeft}),
		"cut":                  name(moved, LeavingInput{Left: left[:len(left)-1]}),
		"later end":            name(moved, LeavingInput{Left: "9" + exp + left[len(exp):]}),
	} {
		if got != "" {
			t.Errorf("%s: named %q", label, got)
		}
	}
	g.now = func() time.Time { return time.Now().Add(LeftTTL + time.Minute) }
	if got := name(moved, LeavingInput{Left: left}); got != "" {
		t.Errorf("after 90 days: named %q", got)
	}
}

func TestLeavingPage_CookieIsBoundAndBounded(t *testing.T) {
	g := NewLeavingGate(leavingKey, fakeOrigin{entered: true})
	var left string
	conns := make([]leavingConnection, 12)
	for i := range conns {
		conns[i] = leavingConn("https://login.example.com/")
		left = g.leftAfter(conns[i], decideLeaving(t, g, conns[i], LeavingInput{Confirmed: true, Left: left}).shown)
	}
	kept := 0
	for _, c := range conns {
		if decideLeaving(t, g, c, LeavingInput{Left: left}).page == nil {
			kept++
		}
	}
	attempt := decideLeaving(t, g, leavingConn("https://login.example.com/"), LeavingInput{Confirmed: true, Left: left}).shown
	if len(attempt) > maxLeavingValue {
		t.Errorf("a full list with an attempt is %d bytes, more than %d", len(attempt), maxLeavingValue)
	}
	if kept != maxLeftAddresses || decideLeaving(t, g, conns[11], LeavingInput{Left: left}).page != nil {
		t.Errorf("kept %d, want the last %d", kept, maxLeftAddresses)
	}

	c := conns[11]
	forged := NewLeavingGate([]byte("another key of thirty-two bytes!"), fakeOrigin{entered: true})
	forgedLeft := forged.leftAfter(c, decideLeaving(t, forged, c, LeavingInput{Confirmed: true}).shown)
	for name, v := range map[string]string{
		"another key": forgedLeft, "cut": left[:len(left)-46], "junk": "l.9999999999.AAAA", "huge": strings.Repeat("a", 1<<20), "empty": "",
	} {
		if decideLeaving(t, g, c, LeavingInput{Left: v}).page == nil {
			t.Errorf("%s: skipped", name)
		}
	}
	// Without a key nothing can be signed: the page is shown every time.
	noKey := NewLeavingGate(nil, fakeOrigin{entered: true})
	if d := decideLeaving(t, noKey, c, LeavingInput{Confirmed: true, Left: left}); d.shown != "" || decideLeaving(t, noKey, c, LeavingInput{Left: left}).page == nil {
		t.Error("a gate without a key kept something")
	}
}

// While the page is shown, no sign-in is started: no state, no browser
// binding and no address leave the server.
func TestAuthorize_LeavingPageStartsNothing(t *testing.T) {
	f := newSSOTestFixture(t, entraToken{})
	ctx := context.Background()
	ip, err := f.svc.ipRepo.GetByTenantAndProvider(ctx, f.tenant.ID().String(), "entra_id")
	if err != nil {
		t.Fatal(err)
	}
	ip.SetActive(true)
	rp, err := f.svc.resolveProvider(ctx, f.tenant.ID().String(), f.tenant.Slug(), "entra_id")
	if err != nil {
		t.Fatal(err)
	}
	if rp.id != ip.ID() {
		t.Fatalf("resolved provider id %q, want %q", rp.id, ip.ID())
	}
	// Microsoft's own address goes on at once, whoever entered the values.
	f.svc.SetLeavingGate(NewLeavingGate(leavingKey, fakeOrigin{entered: true}))
	res, err := f.svc.GenerateAuthorizeURL(ctx, SSOAuthorizeInput{OrgSlug: f.tenant.Slug(), Provider: "entra_id", RedirectURI: entraRedirect})
	if err != nil || res.Leave != nil || res.AuthorizationURL == "" {
		t.Fatalf("Microsoft: %+v %v", res, err)
	}

	rp.provider, rp.tenantIdentifier = "okta", "https://acme.okta.com"
	in := SSOAuthorizeInput{OrgSlug: f.tenant.Slug(), Provider: "okta", RedirectURI: entraRedirect}
	res, err = f.svc.authorizeWith(ctx, f.tenant, rp, in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Leave == nil || res.Leave.Host != "acme.okta.com" || res.AuthorizationURL != "" || res.State != "" || res.BrowserBinding != "" || res.Leaving != "" {
		t.Fatalf("a sign-in started before the page: %+v", res)
	}
	in.Leaving.Confirmed = true
	res, err = f.svc.authorizeWith(ctx, f.tenant, rp, in)
	if err != nil || res.Leave != nil || res.State == "" || res.Leaving == "" || !strings.HasPrefix(res.AuthorizationURL, "https://acme.okta.com/") {
		t.Fatalf("Continue: %+v %v", res, err)
	}
}

func TestSAMLLogin_LeavingPage(t *testing.T) {
	ctx := context.Background()
	tn := newTenantForSAML(t, "acme")
	repo := newFakeSAMLRepo()
	cfg := enabledSAMLConfig(t, tn, "")
	repo.byTenant[tn.ID()] = cfg
	svc := NewSAMLService(repo, multiTenantRepo{byID: map[shared.ID]*tenantdom.Tenant{tn.ID(): tn}}, nil, logger.NewNop())
	key := cfg.ID().String()
	login := func(in LeavingInput) *SAMLLogin {
		t.Helper()
		res, err := svc.Login(ctx, key, samlACSBase, false, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := login(LeavingInput{}); res.Leave != nil || res.RedirectURL == "" {
		t.Fatalf("a connection the platform set up: %+v", res)
	}

	svc.SetLeavingGate(NewLeavingGate(leavingKey, fakeOrigin{entered: true}))
	res := login(LeavingInput{})
	if res.Leave == nil || res.Leave.Host != "idp.example.com" || res.RedirectURL != "" || res.RequestID != "" || res.Leaving != "" {
		t.Fatalf("a sign-in started before the page: %+v", res)
	}
	res = login(LeavingInput{Confirmed: true})
	if res.Leave != nil || res.RedirectURL == "" || res.RequestID == "" || res.Leaving == "" {
		t.Fatalf("Continue: %+v", res)
	}
	left := svc.LeftAfter(ctx, key, res.Leaving)
	if left == "" || login(LeavingInput{Left: left}).Leave != nil {
		t.Fatal("the page was shown again after a sign-in")
	}

	// A new certificate shows the page again, also when it was saved between
	// Continue and the answer.
	repo.byTenant[tn.ID()] = samldom.Reconstruct(cfg.ID(), tn.ID(), cfg.IDPEntityID(), cfg.IDPSSOURL(),
		genTestCertPEM(t), nil, "viewer", false, true, time.Now(), time.Now())
	if login(LeavingInput{Left: left}).Leave == nil || svc.LeftAfter(ctx, key, res.Leaving) != "" {
		t.Fatal("a changed certificate kept the page away")
	}
}

// Without a server secret there is no key: a key made from nothing would be
// one that everybody can make.
func TestLeavingKey_NoneWithoutASecret(t *testing.T) {
	if k := LeavingKey(""); k != nil {
		t.Errorf("a key of %d bytes without a secret", len(k))
	}
	a, b := LeavingKey("secret-a"), LeavingKey("secret-b")
	if len(a) != 32 || string(a) == string(b) || string(a) == "secret-a" {
		t.Error("the key must be derived from the secret")
	}
}
