package outboundproxy

import (
	"context"
	"errors"
	"strings"
	"testing"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type applied struct {
	calls  int
	routes *httpsec.Routes
}

func (a *applied) apply(r *httpsec.Routes) { a.calls++; a.routes = r }

func newSvc(t *testing.T) (*Service, *cst.Repo, *cst.Audit, *cst.Notifier, *applied) {
	t.Helper()
	repo, audit, n, ap := cst.NewRepo(), &cst.Audit{}, &cst.Notifier{}, &applied{}
	svc := NewService(repo, cst.Cipher(t), cst.Recorder(audit, n), logger.NewNop())
	svc.SetApplier(ap.apply)
	return svc, repo, audit, n, ap
}

const proxyPassword = "pr0xy-Secret-77"

func consoleInput() Input {
	return Input{Mode: ModeConsole, Default: "main",
		Proxies: []ProxyInput{{ID: "main", URL: "http://proxy.example.com:3128", Username: "svc", Password: proxyPassword}},
		Routes:  map[string]string{string(httpsec.ClassIdentity): httpsec.RouteDirect},
		NoProxy: []string{" .internal.example.com ", ""}}
}

func routeOf(r *httpsec.Routes, c httpsec.Class) string {
	for _, v := range r.Views() {
		if v.Class == c {
			return v.Proxy
		}
	}
	return "?"
}

// A change is stored with the password encrypted, applied at once, audited
// critical without the password and told to every administrator; reads
// never return the password.
func TestUpdate_AppliesAuditsAndHidesPassword(t *testing.T) {
	ctx := context.Background()
	svc, repo, audit, n, ap := newSvc(t)
	v, err := svc.Update(ctx, cst.SuperAdmin(t), consoleInput(), "corporate proxy", 0, "198.51.100.7", "test")
	if err != nil {
		t.Fatal(err)
	}
	if ap.routes == nil || routeOf(ap.routes, httpsec.ClassAI) != "http://proxy.example.com:3128" || routeOf(ap.routes, httpsec.ClassIdentity) != "" {
		t.Fatalf("applied %+v", ap.routes.Views())
	}
	if raw := repo.Raw(SettingKey); strings.Contains(raw, proxyPassword) || !strings.Contains(raw, "credentials_encrypted") {
		t.Fatalf("stored value %s", raw)
	}
	if len(v.Proxies) != 1 || !v.Proxies[0].PasswordSet || v.Mode != ModeConsole || len(v.NoProxy) != 1 {
		t.Fatalf("view %+v", v)
	}
	if len(audit.Entries) != 1 || audit.Entries[0].Action != ActionChanged || n.Count() != 1 {
		t.Fatalf("audit %d notices %d", len(audit.Entries), n.Count())
	}
	js := audit.JSON(t)
	if strings.Contains(js, proxyPassword) || !strings.Contains(js, `"password_changed":true`) || !strings.Contains(js, "corporate proxy") {
		t.Fatalf("audit body %s", js)
	}
	if strings.Contains(n.All(), proxyPassword) {
		t.Fatal("notice carries the password")
	}

	// An empty password keeps the saved one; the audit says it did not change.
	in := consoleInput()
	in.Proxies[0].Password = ""
	v2, err := svc.Update(ctx, cst.SuperAdmin(t), in, "keep", v.Meta.Version, "", "")
	if err != nil || !v2.Proxies[0].PasswordSet {
		t.Fatalf("kept password lost: %v %+v", err, v2.Proxies)
	}
	if !strings.Contains(audit.JSON(t), `"password_changed":false`) {
		t.Fatal("unchanged password recorded as changed")
	}
	pw, _ := svc.passwords(mustStored(t, svc))
	if pw["main"] != proxyPassword {
		t.Fatal("stored password changed")
	}

	// Back to the environment's routes.
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), Input{Mode: ModeEnvironment}, "back", v2.Meta.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	if ap.routes != nil {
		t.Fatal("environment mode must apply the environment's routes (nil)")
	}
}

func mustStored(t *testing.T, s *Service) stored {
	t.Helper()
	st, _, err := s.store.Fresh(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestUpdate_Refusals(t *testing.T) {
	ctx := context.Background()
	svc, _, audit, _, ap := newSvc(t)
	if _, err := svc.Update(ctx, nil, consoleInput(), "x", 0, "", ""); !errors.Is(err, ErrNoActor) {
		t.Fatalf("no actor: %v", err)
	}
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), consoleInput(), " ", 0, "", ""); err == nil {
		t.Fatal("missing reason accepted")
	}
	bad := map[string]func(*Input){
		"metadata proxy": func(in *Input) { in.Proxies[0].URL = "http://169.254.169.254:80" },
		"bad scheme":     func(in *Input) { in.Proxies[0].URL = "ftp://proxy.example.com" },
		"unknown route":  func(in *Input) { in.Routes = map[string]string{string(httpsec.ClassAI): "nope"} },
		"unknown class":  func(in *Input) { in.Routes = map[string]string{"printers": "direct"} },
		"bad mode":       func(in *Input) { in.Mode = "sometimes" },
		"bad ca":         func(in *Input) { in.CABundle = "not a certificate" },
	}
	for name, f := range bad {
		in := consoleInput()
		f(&in)
		_, err := svc.Update(ctx, cst.SuperAdmin(t), in, "x", 0, "", "")
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), proxyPassword) {
			t.Errorf("%s: error carries the password", name)
		}
	}
	if len(audit.Entries) != 0 || ap.calls != 0 {
		t.Fatalf("refused changes applied or audited: %d %d", len(audit.Entries), ap.calls)
	}
	// Without an encryption key a password cannot be stored.
	noKey := NewService(cst.NewRepo(), nil, cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	noKey.SetApplier(func(*httpsec.Routes) {})
	if _, err := noKey.Update(ctx, cst.SuperAdmin(t), consoleInput(), "x", 0, "", ""); !errors.Is(err, ErrNoEncryptor) {
		t.Fatalf("no key: %v", err)
	}
}

// Refresh applies a saved value once, keeps it while unchanged, and falls
// back to the environment's routes when the stored value no longer
// decrypts.
func TestRefresh(t *testing.T) {
	ctx := context.Background()
	svc, repo, _, _, ap := newSvc(t)
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), consoleInput(), "x", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	calls := ap.calls
	if err := svc.Refresh(ctx); err != nil || ap.calls != calls {
		t.Fatalf("an unchanged value was applied again: %v %d", err, ap.calls)
	}
	other := NewService(repo, cst.OtherCipher(t), cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	oap := &applied{routes: &httpsec.Routes{}}
	other.SetApplier(oap.apply)
	if err := other.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if oap.calls != 1 || oap.routes == nil || len(oap.routes.HeldClasses()) == 0 {
		t.Fatal("a value that does not decrypt must hold the traffic, not send it another way")
	}
	if v, _ := other.Get(ctx); !v.StoredInvalid {
		t.Fatal("the console must say the saved value is not used")
	}
}

// The test uses the draft (with the saved password when the draft leaves it
// empty) and the class's default address.
func TestTestUsesDraft(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _ := newSvc(t)
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), consoleInput(), "x", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	var gotRoute, gotURL string
	svc.SetProber(func(_ context.Context, r *httpsec.Routes, c httpsec.Class, _ bool, url string) (httpsec.ProbeResult, error) {
		gotRoute, gotURL = routeOf(r, c), url
		return httpsec.ProbeResult{Problem: httpsec.EgressOK, Status: 200}, nil
	})
	draft := consoleInput()
	draft.Proxies[0].Password = ""
	draft.Proxies[0].URL = "http://proxy2.example.com:8080"
	res, err := svc.Test(ctx, TestInput{Class: httpsec.ClassAI, Draft: &draft})
	if err != nil || res.Problem != httpsec.EgressOK {
		t.Fatal(err)
	}
	if gotRoute != "http://proxy2.example.com:8080" || gotURL != httpsec.DefaultProbeURL(httpsec.ClassAI) {
		t.Fatalf("route %q url %q", gotRoute, gotURL)
	}
	if _, err := svc.Test(ctx, TestInput{Class: "printers"}); !errors.Is(err, ErrBadClass) {
		t.Fatalf("unknown class: %v", err)
	}
}

// A connection test runs without step-up: a draft that moves a proxy to
// another address never takes the saved password there; the same address
// (written differently) keeps it.
func TestTestNeverSendsSavedPasswordElsewhere(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _ := newSvc(t)
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), consoleInput(), "x", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	var sends bool
	svc.SetProber(func(_ context.Context, r *httpsec.Routes, _ httpsec.Class, _ bool, _ string) (httpsec.ProbeResult, error) {
		sends = r.ProxySendsPassword("main")
		return httpsec.ProbeResult{Problem: httpsec.EgressOK}, nil
	})
	cases := []struct {
		url  string
		want bool
	}{
		{"http://proxy.example.com:3128", true},
		{"HTTP://Proxy.Example.com:3128/", true},
		{"http://attacker.example.net:3128", false},
		{"http://proxy.example.com:8080", false},
		{"https://proxy.example.com:3128", false},
		{"socks5://proxy.example.com:3128", false},
	}
	for _, c := range cases {
		draft := consoleInput()
		draft.Proxies[0].Password = ""
		draft.Proxies[0].URL = c.url
		if _, err := svc.Test(ctx, TestInput{Class: httpsec.ClassAI, Draft: &draft}); err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		if sends != c.want {
			t.Errorf("%s: saved password sent = %v, want %v", c.url, sends, c.want)
		}
	}
	// A saved password never follows a renamed proxy either.
	draft := consoleInput()
	draft.Proxies[0].ID, draft.Default, draft.Proxies[0].Password = "other", "other", ""
	svc.SetProber(func(_ context.Context, r *httpsec.Routes, _ httpsec.Class, _ bool, _ string) (httpsec.ProbeResult, error) {
		sends = r.ProxySendsPassword("other")
		return httpsec.ProbeResult{Problem: httpsec.EgressOK}, nil
	})
	if _, err := svc.Test(ctx, TestInput{Class: httpsec.ClassAI, Draft: &draft}); err != nil || sends {
		t.Fatalf("renamed proxy: %v sends=%v", err, sends)
	}
	// A draft with its own password uses it.
	draft = consoleInput()
	draft.Proxies[0].URL = "http://proxy2.example.com:3128"
	svc.SetProber(func(_ context.Context, r *httpsec.Routes, _ httpsec.Class, _ bool, _ string) (httpsec.ProbeResult, error) {
		sends = r.ProxySendsPassword("main")
		return httpsec.ProbeResult{Problem: httpsec.EgressOK}, nil
	})
	if _, err := svc.Test(ctx, TestInput{Class: httpsec.ClassAI, Draft: &draft}); err != nil || !sends {
		t.Fatalf("draft password: %v sends=%v", err, sends)
	}
}
