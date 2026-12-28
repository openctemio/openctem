package platformai

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// The platform's connection through a gateway (docs/specs/ai-api-standards.md).

// certificate returns a self-signed certificate and its private key as PEM.
func certificate(t *testing.T, authority bool) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: authority, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

func gateway() Input {
	return Input{Enabled: true, Provider: llm.ProviderAnthropicCompatible, Model: "@vendor/fast", BaseURL: "https://10.0.0.5/v1", AllowPrivate: true,
		SignIn: "Api-Key", APIKey: cst.Strp(apiKey), PerMinute: 120, TenantPerMinute: 30, AnswerSeconds: 360, MaxParallel: 4, Reason: "gateway"}
}

func TestGateway_StoredAndUsed(t *testing.T) {
	ctx := context.Background()
	svc, _, audit, _ := newSvc(t, false)
	ca, _ := certificate(t, true)
	in := gateway()
	in.CAPEM = ca
	got, err := svc.Update(ctx, cst.SuperAdmin(t), in, 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.SignIn != "api-key" || got.PerMinute != 120 || got.TenantPerMinute != 30 || got.AnswerSeconds != 360 || got.CAPEM != strings.TrimSpace(ca) || !got.KeySet ||
		len(got.Authorities) != 1 || !strings.Contains(got.Authorities[0].Name, "Example CA") || got.Authorities[0].Expired {
		t.Fatalf("got %+v", got)
	}
	c, ok := svc.PlatformConnection(ctx)
	if !ok || c.Provider != llm.ProviderAnthropicCompatible || c.Model != "@vendor/fast" || c.APIKey != apiKey || c.SignIn != "api-key" ||
		c.AnswerTime != 6*time.Minute || c.Roots == nil || c.PerMinute != 120 || c.TenantPerMinute != 30 || c.Parallel != 4 {
		t.Fatalf("the client gets %+v, %v", c, ok)
	}
	row := audit.JSON(t)
	if strings.Contains(row, apiKey) || strings.Contains(row, "BEGIN CERTIFICATE") {
		t.Error("the audit row holds the key or the certificate")
	}
	for _, field := range []string{"sign_in", "calls_per_minute", "tenant_calls_per_minute", "answer_seconds", "ca_sha256"} {
		if !strings.Contains(row, field) {
			t.Errorf("the audit row does not say %s", field)
		}
	}
}

func TestGateway_Refusals(t *testing.T) {
	ca, key := certificate(t, true)
	leaf, _ := certificate(t, false)
	for name, change := range map[string]func(*Input){
		"sign-in that steers":        func(i *Input) { i.SignIn = "Host" },
		"requests a minute":          func(i *Input) { i.PerMinute = 6001 },
		"share above the whole":      func(i *Input) { i.TenantPerMinute = 121 },
		"time for an answer":         func(i *Input) { i.AnswerSeconds = 601 },
		"text, not a certificate":    func(i *Input) { i.CAPEM = "hello" },
		"certificate of a server":    func(i *Input) { i.CAPEM = leaf },
		"private key":                func(i *Input) { i.CAPEM = key },
		"authority and private key":  func(i *Input) { i.CAPEM = ca + key },
		"address of the server host": func(i *Input) { i.BaseURL = "http://127.0.0.1:4000/v1" },
	} {
		svc, repo, _, _ := newSvc(t, false)
		in := gateway()
		change(&in)
		if _, err := svc.Update(context.Background(), cst.SuperAdmin(t), in, 0, "", ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want refused", name, err)
		}
		if repo.Raw(SettingKey) != "" {
			t.Errorf("%s: something was stored", name)
		}
	}
}

// destinations are the changes that make another destination.
func destinations(t *testing.T) map[string]func(*Input) {
	ca, _ := certificate(t, true)
	return map[string]func(*Input){
		"address":               func(i *Input) { i.BaseURL = "https://10.0.0.6/v1" },
		"format":                func(i *Input) { i.Provider = llm.ProviderOpenAICompatible },
		"sign-in":               func(i *Input) { i.SignIn = "bearer" },
		"private switch":        func(i *Input) { i.BaseURL, i.AllowPrivate = "https://93.184.216.34/v1", false },
		"certificate authority": func(i *Input) { i.CAPEM = ca },
	}
}

// Scenario 14: a stored key goes nowhere else, on or off.
func TestGateway_KeyAgain(t *testing.T) {
	ctx := context.Background()
	for name, change := range destinations(t) {
		t.Run(name, func(t *testing.T) {
			svc, _, audit, _ := newSvc(t, false)
			actor := cst.SuperAdmin(t)
			got, err := svc.Update(ctx, actor, gateway(), 0, "", "")
			if err != nil {
				t.Fatal(err)
			}
			in := gateway()
			in.APIKey = nil
			change(&in)
			if _, err := svc.Update(ctx, actor, in, got.Version, "", ""); !errors.Is(err, ErrKeyAgain) {
				t.Fatalf("on: %v, want the key again", err)
			}
			if len(audit.Entries) != 1 {
				t.Error("a refused change was audited")
			}
			in.Enabled = false
			off, err := svc.Update(ctx, actor, in, got.Version, "", "")
			if err != nil || off.KeySet {
				t.Fatalf("off: key kept %v, %v", off.KeySet, err)
			}
			in.Enabled, in.APIKey = true, cst.Strp(apiKey)
			on, err := svc.Update(ctx, actor, in, off.Version, "", "")
			if err != nil || !on.KeySet {
				t.Fatalf("with the key: %+v, %v", on, err)
			}
		})
	}
	// Speed and time are no destination: the key stays.
	svc, _, _, _ := newSvc(t, false)
	got, err := svc.Update(ctx, cst.SuperAdmin(t), gateway(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	in := gateway()
	in.APIKey, in.PerMinute, in.TenantPerMinute, in.AnswerSeconds = nil, 10, 0, 0
	if got, err = svc.Update(ctx, cst.SuperAdmin(t), in, got.Version, "", ""); err != nil || !got.KeySet {
		t.Fatalf("speed: %+v, %v", got, err)
	}
	// No key at all: none is kept.
	in.SignIn = "none"
	if got, err = svc.Update(ctx, cst.SuperAdmin(t), in, got.Version, "", ""); err != nil || got.KeySet {
		t.Fatalf("no key: %+v, %v", got, err)
	}
}

// Scenario 16: another destination needs the second administrator, who sees what
// it is.
func TestGateway_SecondApproval(t *testing.T) {
	ctx := context.Background()
	for name, change := range destinations(t) {
		svc, _, _, _ := newSvc(t, false)
		if _, err := svc.Update(ctx, cst.SuperAdmin(t), gateway(), 0, "", ""); err != nil {
			t.Fatal(err)
		}
		same := gateway()
		if _, needed := svc.ApprovalNeeded(ctx, same); needed {
			t.Fatal("nothing changed and an approval is asked for")
		}
		in := gateway()
		change(&in)
		target, needed := svc.ApprovalNeeded(ctx, in)
		if !needed || !admin.ApprovalPlatformAIDestination.ValidTarget(target) {
			t.Errorf("%s: approval needed %v, target %q", name, needed, target)
		}
		label := admin.PlatformAIDestinationLabel(target)
		for change, words := range map[string]string{"sign-in": "sign-in bearer", "certificate authority": "own certificate authority"} {
			if name == change && !strings.Contains(label, words) {
				t.Errorf("%s: the second administrator reads %q", name, label)
			}
		}
	}
}

// Scenario 15: the mark ends with each of them. The key is typed again, so that
// only the mark is in question.
func TestGateway_MarkEnds(t *testing.T) {
	ctx := context.Background()
	changes := destinations(t)
	changes["model"] = func(i *Input) { i.Model = "another" }
	for name, change := range changes {
		svc, _, _, _ := newSvc(t, false)
		set, err := svc.Update(ctx, cst.SuperAdmin(t), gateway(), 0, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if set, err = svc.MarkInternal(ctx, cst.SuperAdmin(t), markIt, set.Version, "", ""); err != nil {
			t.Fatalf("the Anthropic format cannot be marked: %v", err)
		}
		in := gateway()
		change(&in)
		if _, err := svc.Update(ctx, cst.SuperAdmin(t), in, set.Version, "", ""); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if markOf(t, svc) != "" {
			t.Errorf("%s: the mark is still in force", name)
		}
	}
}

// Destination changes with every part of where the questions go, so that a
// trial made with one place does not count for another. It holds no secret.
func TestGateway_Destination(t *testing.T) {
	ctx := context.Background()
	for name, change := range destinations(t) {
		svc, _, _, _ := newSvc(t, false)
		set, err := svc.Update(ctx, cst.SuperAdmin(t), withHeaders("x-gateway-key", gatewayKey), 0, "", "")
		if err != nil {
			t.Fatal(err)
		}
		before, err := svc.Destination(ctx)
		if err != nil || before == "" || strings.Contains(before, gatewayKey) || strings.Contains(before, apiKey) {
			t.Fatalf("%q %v", before, err)
		}
		in := withHeaders("x-gateway-key", gatewayKey)
		change(&in)
		if _, err := svc.Update(ctx, cst.SuperAdmin(t), in, set.Version, "", ""); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if after, err := svc.Destination(ctx); err != nil || after == before {
			t.Errorf("%s: the same destination %v", name, err)
		}
	}
	svc, _, _, _ := newSvc(t, false)
	set, err := svc.Update(ctx, cst.SuperAdmin(t), withHeaders("x-gateway-key", gatewayKey), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := svc.Destination(ctx)
	if set, err = svc.Update(ctx, cst.SuperAdmin(t), withHeaders("x-gateway-key", "another"), set.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	after, _ := svc.Destination(ctx)
	if after == before {
		t.Error("extra headers: the same destination")
	}
	in := withHeaders("x-gateway-key", "another")
	in.PerMinute, in.TenantPerMinute, in.MaxParallel, in.APIKey = 10, 5, 2, cst.Strp("sk-another-key-0123456789")
	if _, err = svc.Update(ctx, cst.SuperAdmin(t), in, set.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	if again, _ := svc.Destination(ctx); again != after {
		t.Error("speed or another key: another destination")
	}
}
