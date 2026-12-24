package platformai

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const gatewayKey = "pk-fake-gateway-9876543210"

func withHeaders(kv ...string) Input {
	in, h := gateway(), map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		h[kv[i]] = kv[i+1]
	}
	in.Headers = &h
	return in
}

func TestHeaders_StoredShownByNameAndUsed(t *testing.T) {
	ctx := context.Background()
	svc, _, audit, _ := newSvc(t, false)
	got, err := svc.Update(ctx, cst.SuperAdmin(t), withHeaders("X-Gateway-Key", gatewayKey), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.HeaderNames, " ") != "x-gateway-key" || strings.Contains(fmt.Sprintf("%+v", got), gatewayKey) {
		t.Errorf("%+v", got)
	}
	if strings.Contains(audit.JSON(t), gatewayKey) {
		t.Error("the value is in the audit row")
	}
	st, _, err := svc.store.Fresh(ctx)
	if err != nil || strings.Contains(fmt.Sprintf("%+v", st), gatewayKey) || st.HeadersFP == "" {
		t.Fatalf("%+v %v", st, err)
	}
	p, ok := svc.Platform(ctx)
	if !ok || !maps.Equal(p.Headers, map[string]string{"x-gateway-key": gatewayKey}) || p.APIKey != apiKey {
		t.Errorf("not used: %v %v", p.Headers, ok)
	}

	// Left out, or the same ones again, they and the key stay, and nobody is asked.
	for _, in := range []Input{gateway(), withHeaders("x-gateway-key", gatewayKey)} {
		in.APIKey = nil
		if _, needed := svc.ApprovalNeeded(ctx, in); needed {
			t.Error("the same destination asks for another administrator")
		}
		pl, err := svc.plan(ctx, in)
		if err != nil || pl.next.HeadersEncrypted != st.HeadersEncrypted || pl.next.KeyEncrypted != st.KeyEncrypted {
			t.Errorf("changed: %v", err)
		}
	}
}

func TestHeaders_ArePartOfTheDestination(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newSvc(t, false)
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), withHeaders("x-gateway-key", gatewayKey), 0, "", ""); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]Input{"another value": withHeaders("x-gateway-key", "another"), "removed": withHeaders(),
		"one more": withHeaders("x-gateway-key", gatewayKey, "x-route", "b")} {
		target, needed := svc.ApprovalNeeded(ctx, in)
		if !needed || strings.Contains(target, gatewayKey) {
			t.Errorf("%s: approval %v, target %s", name, needed, target)
		}
		in.APIKey = nil
		if _, err := svc.plan(ctx, in); !errors.Is(err, ErrKeyAgain) {
			t.Errorf("%s: the key goes along: %v", name, err)
		}
	}
	other := gateway()
	other.BaseURL = "https://10.0.0.6/v1"
	if _, err := svc.plan(ctx, other); !errors.Is(err, ErrHeadersAgain) {
		t.Errorf("the headers go along: %v", err)
	}
	if _, err := svc.plan(ctx, withHeaders("Host", gatewayKey)); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), gatewayKey) {
		t.Errorf("%v", err)
	}
	hosted := gateway()
	hosted.Provider, hosted.BaseURL = "openai", ""
	if pl, err := svc.plan(ctx, hosted); err != nil || pl.next.HeadersEncrypted != "" || pl.next.HeaderNames != nil {
		t.Errorf("a hosted provider keeps them: %v", err)
	}
}

// The mark "internal model" was given for one receiver.
func TestHeaders_EndTheInternalMark(t *testing.T) {
	prev := stored{Provider: "openai_compatible", BaseURL: "https://10.0.0.5/v1", Model: "m", HeadersFP: "a", Internal: &internalMark{}}
	next := prev
	next.HeadersFP = "b"
	next.keepMark(prev, time.Now())
	if next.Internal != nil {
		t.Error("the mark went along to another receiver")
	}
}

func TestHeaders_ThatDoNotDecryptTurnItOff(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newSvc(t, false)
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), withHeaders("x-gateway-key", gatewayKey), 0, "", ""); err != nil {
		t.Fatal(err)
	}
	st, m, err := svc.store.Fresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st.HeadersEncrypted = "AAAA"
	if _, err := svc.store.Put(ctx, st, m.Version, cst.SuperAdmin(t).ID()); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Platform(ctx); ok {
		t.Error("the request goes without its headers")
	}
}

// A request to the model marked as internal may hold real data. It goes with
// the extra headers, or it does not go.
func TestHeaders_GoToTheInternalModel(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newSvc(t, false)
	set, err := svc.Update(ctx, cst.SuperAdmin(t), withHeaders("x-gateway-key", gatewayKey), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MarkInternal(ctx, cst.SuperAdmin(t), markIt, set.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	mark := markOf(t, svc)
	p, err := svc.InternalPlatform(ctx, mark)
	if err != nil || !maps.Equal(p.Headers, map[string]string{"x-gateway-key": gatewayKey}) || p.APIKey != apiKey {
		t.Fatalf("headers %v, key set %v, %v", p.Headers, p.APIKey != "", err)
	}

	now := time.Now()
	organization := tenant.AISettings{Mode: tenant.AIModePlatform, EnabledAt: &now, Internal: tenant.AIInternalModel{Mark: mark}}
	f := llm.NewFactory(config.AITriageConfig{TimeoutSeconds: 1})
	f.SetPlatformSource(svc)
	if _, err := f.CreateProviderForTenant("t1", organization); err != nil {
		t.Fatal(err)
	}
	st, m, err := svc.store.Fresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st.HeadersEncrypted = "AAAA"
	if _, err := svc.store.Put(ctx, st, m.Version, cst.SuperAdmin(t).ID()); err != nil {
		t.Fatal(err)
	}
	if p, err := svc.InternalPlatform(ctx, mark); err == nil || p.BaseURL != "" {
		t.Errorf("given without its headers: %v", err)
	}
	if _, err := f.CreateProviderForTenant("t1", organization); err == nil {
		t.Error("the request goes without its headers")
	}
}
