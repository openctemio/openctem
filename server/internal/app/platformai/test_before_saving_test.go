package platformai

import (
	"context"
	"errors"
	"strings"
	"testing"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// tested is a service with a saved gateway; sent holds what tests were sent to.
func tested(t *testing.T) (svc *Service, repo *cst.Repo, audit *cst.Audit, sent *[]Platform, next func() *admin.AdminUser) {
	t.Helper()
	svc, repo, audit, _ = newSvc(t, false)
	sent = &[]Platform{}
	svc.SetTester(func(_ context.Context, p Platform) (TestAnswer, error) {
		*sent = append(*sent, p)
		return TestAnswer{UsageMissing: true}, nil
	})
	in := gateway()
	in.Headers = &map[string]string{"x-gateway-key": "hdr-secret-0123456789"}
	if _, err := svc.Update(t.Context(), cst.SuperAdmin(t), in, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	return svc, repo, audit, sent, func() *admin.AdminUser { return cst.SuperAdmin(t) }
}

// What is on the page is tested, and nothing is stored.
func TestTest_UnsavedValues(t *testing.T) {
	svc, repo, audit, sent, actor := tested(t)
	before, rows := repo.Raw(SettingKey), len(audit.Entries)
	in := gateway()
	in.BaseURL, in.Model, in.APIKey = "https://10.0.0.9/v1", "other", cst.Strp("sk-typed-9876543210")
	in.Headers = &map[string]string{"x-gateway-key": "hdr-typed-9876543210"}
	in.CAPEM, _ = certificate(t, true)
	in.Enabled, in.Reason = false, ""
	got, err := svc.Test(t.Context(), actor(), &in, "", "")
	if err != nil || !got.UsageMissing || len(*sent) != 1 {
		t.Fatalf("%+v %v %d", got, err, len(*sent))
	}
	p := (*sent)[0]
	if p.BaseURL != in.BaseURL || p.Model != "other" || p.APIKey != "sk-typed-9876543210" || p.Headers["x-gateway-key"] != "hdr-typed-9876543210" || p.Roots == nil || !p.AllowPrivate {
		t.Errorf("sent to %s %s", p.BaseURL, p.Model)
	}
	if repo.Raw(SettingKey) != before {
		t.Error("a test stored something")
	}
	if len(audit.Entries) != rows+1 {
		t.Fatalf("%d audit rows, want one more than %d", len(audit.Entries), rows)
	}
	row := audit.JSON(t)
	if !strings.Contains(row, ActionTested) || !strings.Contains(row, "10.0.0.9") {
		t.Errorf("audit: %s", row)
	}
	for _, secret := range []string{"sk-typed", "hdr-typed", "BEGIN CERTIFICATE"} {
		if strings.Contains(row, secret) {
			t.Errorf("the audit has %s", secret)
		}
	}
}

// The stored key and headers go only where they were entered for: anything else on
// the page needs them again, and nothing is sent.
func TestTest_StoredKeyStaysWithItsDestination(t *testing.T) {
	other, _ := certificate(t, true)
	keep := func(change func(*Input)) *Input {
		in := gateway()
		in.APIKey = nil
		change(&in)
		return &in
	}
	for name, change := range map[string]func(*Input){
		"address":   func(in *Input) { in.BaseURL = "https://10.0.0.9/v1" },
		"format":    func(in *Input) { in.Provider = llm.ProviderOpenAICompatible },
		"sign-in":   func(in *Input) { in.SignIn = "bearer" },
		"authority": func(in *Input) { in.CAPEM = other },
		"private":   func(in *Input) { in.BaseURL, in.AllowPrivate = "https://93.184.216.34/v1", false },
		"headers":   func(in *Input) { in.Headers = &map[string]string{"x-gateway-key": "another-0123456789"} },
	} {
		t.Run(name, func(t *testing.T) {
			svc, _, _, sent, actor := tested(t)
			if _, err := svc.Test(t.Context(), actor(), keep(change), "", ""); !errors.Is(err, ErrKeyAgain) || len(*sent) != 0 {
				t.Errorf("%v, %d sent", err, len(*sent))
			}
			in := keep(change)
			in.APIKey = cst.Strp("sk-typed-9876543210")
			if in.Headers != nil {
				return
			}
			if _, err := svc.Test(t.Context(), actor(), in, "", ""); !errors.Is(err, ErrHeadersAgain) || len(*sent) != 0 {
				t.Errorf("headers: %v, %d sent", err, len(*sent))
			}
		})
	}
	svc, _, _, sent, actor := tested(t)
	if _, err := svc.Test(t.Context(), actor(), keep(func(in *Input) { in.Model = "other" }), "", ""); err != nil || len(*sent) != 1 || (*sent)[0].APIKey != apiKey {
		t.Errorf("another model of the same destination: %v, %d sent", err, len(*sent))
	}
}

// The address rules are those of a save, and the page gets the name of the problem.
func TestTest_AddressRules(t *testing.T) {
	for base, want := range map[string]string{
		"https://169.254.169.254/v1": llm.ProblemBlockedAddress, "https://127.0.0.1/v1": llm.ProblemBlockedAddress,
		"https://gw.invalid/v1": llm.ProblemNameNotFound,
	} {
		svc, _, audit, sent, actor := tested(t)
		in := gateway()
		in.BaseURL, in.Headers = base, &map[string]string{}
		_, err := svc.Test(t.Context(), actor(), &in, "", "")
		var failed *TestError
		if !errors.As(err, &failed) || failed.Problem != want || len(*sent) != 0 {
			t.Errorf("%s: %v, want %s", base, err, want)
		}
		if !strings.Contains(audit.JSON(t), want) {
			t.Errorf("%s: no audit row with the result", base)
		}
	}
	// A user in the address can be a secret.
	svc, _, audit, _, actor := tested(t)
	in := gateway()
	in.BaseURL = "https://me:pass-0123456789@10.0.0.5/v1"
	if _, err := svc.Test(t.Context(), actor(), &in, "", ""); !errors.Is(err, ErrInvalid) || strings.Contains(audit.JSON(t), "pass-0123456789") {
		t.Errorf("%v", err)
	}
}

// Three at once for each administrator.
func TestTest_Limit(t *testing.T) {
	svc, _, _, sent, next := tested(t)
	one := next()
	for range 3 {
		if _, err := svc.Test(t.Context(), one, nil, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.Test(t.Context(), one, nil, "", ""); !errors.Is(err, ErrTooManyTests) || len(*sent) != 3 {
		t.Errorf("the fourth: %v, %d sent", err, len(*sent))
	}
	if _, err := svc.Test(t.Context(), next(), nil, "", ""); err != nil {
		t.Errorf("another administrator: %v", err)
	}
}

// A test needs no model at an own address; a save that turns AI on does.
func TestTest_WithoutAModel(t *testing.T) {
	svc, _, _, sent, actor := tested(t)
	in := gateway()
	in.Model, in.AllowedModels, in.APIKey, in.Headers = "", nil, nil, nil
	if _, err := svc.Test(t.Context(), actor(), &in, "", ""); err != nil || len(*sent) != 1 || (*sent)[0].Model != "" || (*sent)[0].APIKey != apiKey {
		t.Fatalf("%v, %d sent", err, len(*sent))
	}
	if _, err := svc.Update(t.Context(), actor(), in, 1, "", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("saved without a model: %v", err)
	}
	in = Input{Provider: "claude", APIKey: cst.Strp("sk-typed-9876543210")}
	if _, err := svc.Test(t.Context(), actor(), &in, "", ""); !errors.Is(err, ErrNotConfigured) || len(*sent) != 1 {
		t.Errorf("a provider by name: %v, %d sent", err, len(*sent))
	}
}

// Scenario 5 of docs/specs/ai-format-search.md: only what was typed is tried in
// another format.
func TestTest_SearchesOnlyWithTypedSecrets(t *testing.T) {
	svc, _, _, sent, actor := tested(t)
	typedKey, headers := cst.Strp("sk-typed-9876543210"), &map[string]string{"x-gateway-key": "hdr-typed-9876543210"}
	stored, both, onlyKey := gateway(), gateway(), gateway()
	stored.APIKey, stored.Headers = nil, nil
	both.APIKey, both.Headers = typedKey, headers
	onlyKey.APIKey, onlyKey.Headers = typedKey, nil
	for i, tc := range []struct {
		in   *Input
		want bool
	}{{nil, false}, {&stored, false}, {&onlyKey, false}, {&both, true}} {
		// Another administrator each time: a test has a limit for each.
		if _, err := svc.Test(t.Context(), actor(), tc.in, "", ""); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		if got := (*sent)[len(*sent)-1].FindFormat; got != tc.want {
			t.Errorf("%d: search %v", i, got)
		}
	}
}
