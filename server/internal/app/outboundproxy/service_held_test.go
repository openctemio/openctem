package outboundproxy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// lockedApplied records every table applied, from any goroutine.
type lockedApplied struct {
	mu     sync.Mutex
	tables []*httpsec.Routes
}

func (a *lockedApplied) apply(r *httpsec.Routes) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tables = append(a.tables, r)
}

func (a *lockedApplied) all() []*httpsec.Routes {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.tables)
}

func held(r *httpsec.Routes, c httpsec.Class) bool {
	return r != nil && slices.Contains(r.HeldClasses(), c)
}

// otherKey is a second server on the same database whose encryption key
// cannot read the saved passwords.
func otherKey(t *testing.T, repo platformsetting.Repository) (*Service, *lockedApplied) {
	t.Helper()
	svc := NewService(repo, cst.OtherCipher(t), cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	ap := &lockedApplied{}
	svc.SetApplier(ap.apply)
	return svc, ap
}

func saved(t *testing.T) (*Service, *cst.Repo) {
	t.Helper()
	svc, repo, _, _, _ := newSvc(t)
	if _, err := svc.Update(context.Background(), cst.SuperAdmin(t), consoleInput(), "x", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	return svc, repo
}

func TestHold_UnreadablePasswords(t *testing.T) {
	ctx := context.Background()
	_, repo := saved(t)
	svc, ap := otherKey(t, repo)
	if err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	tables := ap.all()
	if len(tables) != 1 || tables[0] == nil {
		t.Fatalf("applied %v: the server's own routes took over", tables)
	}
	if !held(tables[0], httpsec.ClassAI) || held(tables[0], httpsec.ClassIdentity) {
		t.Fatalf("held %v", tables[0].HeldClasses())
	}
	v, err := svc.Get(ctx)
	if err != nil || !v.StoredInvalid || v.State != "passwords_unreadable" || v.Mode != ModeConsole {
		t.Fatalf("view %+v %v", v, err)
	}
}

// A proxy without a user name needs no password and keeps working.
func TestHold_ProxyWithoutSignInContinues(t *testing.T) {
	ctx := context.Background()
	svc, repo, _, _, _ := newSvc(t)
	in := consoleInput()
	in.Proxies = append(in.Proxies, ProxyInput{ID: "open", URL: "http://open.example.com:3128"})
	in.Routes[string(httpsec.ClassAI)] = "open"
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), in, "x", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	other, ap := otherKey(t, repo)
	if err := other.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	r := ap.all()[0]
	if r == nil || held(r, httpsec.ClassAI) || !held(r, httpsec.ClassSourceControl) || routeOf(r, httpsec.ClassAI) != "http://open.example.com:3128" {
		t.Fatalf("views %+v held %v", r.Views(), r.HeldClasses())
	}
}

func putRaw(t *testing.T, repo *cst.Repo, value string) {
	t.Helper()
	if ok, err := repo.CreateIfAbsent(context.Background(), SettingKey, platformsetting.State{Value: json.RawMessage(value)}); !ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestHold_InvalidStoredValue(t *testing.T) {
	for _, row := range []struct {
		name, value string
		identity    bool
	}{
		{name: "does not compile", value: `{"mode":"console","default":"nope","routes":{"identity":"direct"}}`},
		{name: "unknown mode", value: `{"mode":"later"}`, identity: true},
		{name: "does not decode", value: `[1]`, identity: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx := context.Background()
			svc, repo, _, _, ap := newSvc(t)
			putRaw(t, repo, row.value)
			if err := svc.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
			if ap.routes == nil || !held(ap.routes, httpsec.ClassAI) || held(ap.routes, httpsec.ClassIdentity) != row.identity {
				t.Fatalf("applied %+v", ap.routes)
			}
			v, err := svc.Get(ctx)
			if err != nil || v.State != "invalid" || !v.StoredInvalid || v.Meta.Version != 1 {
				t.Fatalf("view %+v %v", v, err)
			}
			// Saving a good value ends the hold.
			v, err = svc.Update(ctx, cst.SuperAdmin(t), consoleInput(), "fixed", v.Meta.Version, "", "")
			if err != nil || v.State != "ok" || v.StoredInvalid || held(ap.routes, httpsec.ClassAI) {
				t.Fatalf("after save %+v %v", v, err)
			}
		})
	}
}

func TestHold_SaveNeedsThePasswordAgain(t *testing.T) {
	ctx := context.Background()
	_, repo := saved(t)
	svc, ap := otherKey(t, repo)
	before := repo.Raw(SettingKey)
	in := consoleInput()
	in.Proxies[0].Password = ""
	_, err := svc.Update(ctx, cst.SuperAdmin(t), in, "save the page", 1, "", "")
	var invalid *InvalidError
	if !errors.As(err, &invalid) || !strings.Contains(invalid.Reason, "Enter the password of this proxy again") {
		t.Fatalf("got %v", err)
	}
	if repo.Raw(SettingKey) != before {
		t.Fatal("the stored value changed: the password was dropped")
	}
	// Going back to the server settings keeps the passwords and ends the hold.
	in.Mode = ModeEnvironment
	v, err := svc.Update(ctx, cst.SuperAdmin(t), in, "server settings", 1, "", "")
	if err != nil || v.State != "ok" {
		t.Fatalf("%+v %v", v, err)
	}
	if got := ap.all(); len(got) == 0 || got[len(got)-1] != nil {
		t.Fatalf("applied %v", got)
	}
	var st stored
	if err := json.Unmarshal([]byte(repo.Raw(SettingKey)), &st); err != nil || st.CredentialsEncrypted == "" {
		t.Fatalf("passwords dropped: %s", repo.Raw(SettingKey))
	}
}

// failingRepo fails the reads while down is above zero (or always, below).
type failingRepo struct {
	*cst.Repo
	mu   sync.Mutex
	down int
}

func (f *failingRepo) set(n int) { f.mu.Lock(); f.down = n; f.mu.Unlock() }

func (f *failingRepo) Get(ctx context.Context, key string) (platformsetting.State, error) {
	f.mu.Lock()
	fail := f.down != 0
	if f.down > 0 {
		f.down--
	}
	f.mu.Unlock()
	if fail {
		return platformsetting.State{}, errors.New("database away")
	}
	return f.Repo.Get(ctx, key)
}

// Until the setting was read once, nothing leaves by another route; after a
// good read a database that is away changes nothing.
func TestHold_UntilFirstRead(t *testing.T) {
	_, repo := saved(t)
	failing := &failingRepo{Repo: repo, down: 2}
	svc := NewService(failing, cst.Cipher(t), cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	ap := &lockedApplied{}
	svc.SetApplier(ap.apply)
	svc.startRetry = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for {
		tables := ap.all()
		if n := len(tables); n > 0 && routeOf(tables[n-1], httpsec.ClassAI) == "http://proxy.example.com:3128" && !held(tables[n-1], httpsec.ClassAI) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stored routes were not applied: %v", tables)
		}
		time.Sleep(time.Millisecond)
	}
	tables := ap.all()
	if len(tables) != 2 || !held(tables[0], httpsec.ClassAI) || !held(tables[0], httpsec.ClassIdentity) {
		t.Fatalf("before the first read the traffic was not held: %v", tables)
	}
	failing.set(-1)
	if err := svc.Refresh(ctx); err == nil || len(ap.all()) != 2 {
		t.Fatalf("a failed read changed the routes: %v %d", err, len(ap.all()))
	}
}
