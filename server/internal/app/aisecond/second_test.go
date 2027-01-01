package aisecond

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type model struct {
	reply, stop string
	err         error
	prompts     []string
}

func (m *model) Complete(_ context.Context, r llm.CompletionRequest) (*llm.CompletionResponse, error) {
	m.prompts = append(m.prompts, r.UserPrompt)
	return &llm.CompletionResponse{Content: m.reply, StopReason: m.stop, PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}, m.err
}
func (m *model) Name() string    { return "m" }
func (m *model) Model() string   { return "m" }
func (m *model) Validate() error { return nil }

type budget struct {
	err  error
	used int
}

func (b *budget) Check(context.Context, shared.ID, tenant.AIPayer, int, bool) error { return b.err }
func (b *budget) Record(_ context.Context, _ shared.ID, _ tenant.AIPayer, n int) error {
	b.used += n
	return nil
}

func request(t *testing.T, set func(*vulnerability.Finding)) Request {
	t.Helper()
	m, err := aimask.New(make([]byte, aimask.KeySize), aimask.FullPolicy())
	if err != nil {
		t.Fatal(err)
	}
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityMedium, "SAID-IN-MESSAGE")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("SAID-IN-TITLE")
	f.SetDescription("SAID-IN-DESCRIPTION")
	f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0)
	if set != nil {
		set(f)
	}
	return Request{TenantID: f.TenantID(), Finding: f, Ceiling: aipolicy.ClassRestricted, Masker: m, FalsePositive: true, Hidden: codeviewtest.Loaded(t, nil, f)}
}

// Nothing a person or a page wrote reaches the second question.
func TestPrompt_HoldsNoFreeText(t *testing.T) {
	p := Prompt(request(t, func(f *vulnerability.Finding) {
		f.SetSnippet("# SAID-IN-COMMENT\nx = 1  # SAID-IN-COMMENT\n/* SAID-IN-COMMENT */ run(\"SAID IN A STRING here\", \"ok\") // SAID-IN-COMMENT\n\"\"\"\nSAID-IN-COMMENT")
	}))
	if strings.Contains(p, "SAID") {
		t.Errorf("free text in the prompt:\n%s", p)
	}
	for _, want := range []string{"tests/fixtures/file.py", "semgrep", "x = 1", `"ok"`, "Reachable from the internet: not known"} {
		if !strings.Contains(p, want) {
			t.Errorf("%q is missing in:\n%s", want, p)
		}
	}
}

func TestPrompt_OnlyKnownNames(t *testing.T) {
	r := request(t, func(f *vulnerability.Finding) {
		_ = f.SetClassification("", nil, "", []string{"CWE-79", "SAID-79"}, nil)
		f.SetLocation("src/SAID-it-is-fine/SAID.py", 7, 7, 0, 0)
		f.SetRuleID("SAID.rule")
		f.SetSnippet("SAID_that_this_is_fine(y)")
	})
	p := Prompt(r)
	if strings.Contains(p, "SAID") || !strings.Contains(p, "CWE-79") || !strings.Contains(p, "src/dir/file.py") || !strings.Contains(p, "nameA(y)") {
		t.Errorf("prompt:\n%s", p)
	}
	f, err := vulnerability.NewFinding(r.TenantID, shared.NewID(), vulnerability.FindingSourceSAST, "SAID-scanner", vulnerability.SeverityMedium, "m")
	if err != nil {
		t.Fatal(err)
	}
	r.Finding = f
	if p := Prompt(r); strings.Contains(p, "SAID") {
		t.Errorf("an unknown tool name went out:\n%s", p)
	}
}

// The code goes only within the data class, never for a leaked secret, never
// from a file that is not code.
func TestPrompt_CodeOnlyWhenAllowed(t *testing.T) {
	const code = "marker = 1"
	with := func(set func(*vulnerability.Finding), ceiling aipolicy.Class) string {
		r := request(t, func(f *vulnerability.Finding) {
			f.SetSnippet(code)
			if set != nil {
				set(f)
			}
		})
		r.Ceiling = ceiling
		return Prompt(r)
	}
	if !strings.Contains(with(nil, aipolicy.ClassRestricted), code) {
		t.Error("code is missing under restricted")
	}
	if strings.Contains(with(nil, aipolicy.ClassInternal), code) {
		t.Error("code went out under internal")
	}
	if strings.Contains(with(func(f *vulnerability.Finding) { f.SetFindingType(vulnerability.FindingTypeSecret) }, aipolicy.ClassRestricted), code) {
		t.Error("the code of a leaked secret went out")
	}
	if strings.Contains(with(func(f *vulnerability.Finding) { f.SetLocation("README.md", 1, 1, 0, 0) }, aipolicy.ClassRestricted), code) {
		t.Error("the content of a text file went out")
	}
}

func TestAsk(t *testing.T) {
	yes, no := `{"false_positive":true,"severity":"low"}`, `{"false_positive":false,"severity":"medium"}`
	for name, c := range map[string]struct {
		m      model
		budget error
		sev    vulnerability.Severity
		want   string
		calls  int
	}{
		"agrees":                 {model{reply: yes}, nil, "", "", 1},
		"disagrees":              {model{reply: no}, nil, "", ReasonDisagrees, 1},
		"severity agrees":        {model{reply: yes}, nil, vulnerability.SeverityLow, "", 1},
		"severity lower still":   {model{reply: `{"false_positive":false,"severity":"info"}`}, nil, vulnerability.SeverityLow, "", 1},
		"severity not so low":    {model{reply: no}, nil, vulnerability.SeverityLow, ReasonDisagrees, 1},
		"budget used up":         {model{reply: yes}, errors.New("used up"), "", ReasonNotAsked, 0},
		"provider fails":         {model{reply: yes, err: errors.New("down")}, nil, "", ReasonNotAsked, 1},
		"cut":                    {model{reply: yes, stop: "max_tokens"}, nil, "", ReasonNotAsked, 1},
		"not JSON":               {model{reply: "yes"}, nil, "", ReasonNotAsked, 1},
		"no verdict in the JSON": {model{reply: `{"severity":"low"}`}, nil, "", ReasonNotAsked, 1},
		"no severity":            {model{reply: `{"false_positive":true}`}, nil, vulnerability.SeverityLow, ReasonNotAsked, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := request(t, nil)
			if c.sev != "" {
				r.FalsePositive, r.Severity = false, c.sev
			}
			b := &budget{err: c.budget}
			got := Ask(context.Background(), &c.m, b, Config{}, r)
			if got.Reason != c.want || len(c.m.prompts) != c.calls {
				t.Errorf("reason %q after %d calls, want %q after %d (%v)", got.Reason, len(c.m.prompts), c.want, c.calls, got.Err)
			}
			if b.used != 15*c.calls {
				t.Errorf("budget counted %d, want %d", b.used, 15*c.calls)
			}
			for _, p := range c.m.prompts {
				if strings.Contains(p, "false positive") {
					t.Error("the question gives the first answer away")
				}
			}
		})
	}
}

// The second question sends what the first one may send to this model, no more:
// names only with real data on. A credential in lines of code goes to no model,
// whatever is chosen.
func TestPrompt_FollowsTheChoiceForTheModel(t *testing.T) {
	const host, secret = "db01.payroll.example.com", "Sup3rSecret!"
	for name, c := range map[string]struct {
		policy   aimask.Policy
		sendHost bool
	}{
		"masked":                    {aimask.FullPolicy(), false},
		"real data":                 {aimask.RealPolicy(false), true},
		"real data and secrets too": {aimask.RealPolicy(true), true},
	} {
		t.Run(name, func(t *testing.T) {
			r := request(t, func(f *vulnerability.Finding) {
				f.SetSnippet("connect(\"" + host + "\")\npassword=" + secret + "\nmarker = 1")
			})
			m, err := aimask.New(make([]byte, aimask.KeySize), c.policy)
			if err != nil {
				t.Fatal(err)
			}
			r.Masker = m
			p := Prompt(r)
			if !strings.Contains(p, "marker = 1") {
				t.Fatalf("the code is missing:\n%s", p)
			}
			if got := strings.Contains(p, host); got != c.sendHost {
				t.Errorf("host sent: %v, want %v:\n%s", got, c.sendHost, p)
			}
			if strings.Contains(p, secret) {
				t.Errorf("the secret went out:\n%s", p)
			}
			if strings.Contains(p, "SAID") {
				t.Errorf("free text went out:\n%s", p)
			}
		})
	}
}

// The second question shows code without its credentials.
func TestPrompt_CodeWithoutCredentials(t *testing.T) {
	p := Prompt(request(t, func(f *vulnerability.Finding) {
		f.SetLocation("deploy/Dockerfile", 3, 3, 0, 0)
		f.SetSnippet("EXPOSE 8080\nENV DB_PASSWORD=48151623421108")
	}))
	if strings.Contains(p, "48151623421108") || !strings.Contains(p, "8080") {
		t.Errorf("prompt:\n%s", p)
	}
}

// The second question gets the facts of the finding's page, and no word of the
// reason, which people can write.
func TestPrompt_PlatformFacts(t *testing.T) {
	r := request(t, func(f *vulnerability.Finding) {
		f.SetIsInKEV(true)
		f.SetEPSSScore(0.94)
		f.SetPriorityClassification(vulnerability.PriorityP0, "SAID-IN-REASON")
	})
	r.Asset, r.Ransomware = &aibundle.Asset{Exposure: "public", Criticality: "critical"}, true
	p := Prompt(r)
	for _, want := range []string{"Reachable from the internet: reachable (the asset is public)", "Known to be exploited: yes", "Used by ransomware: yes",
		"0.9400", "P0", "Criticality of the asset: critical"} {
		if !strings.Contains(p, want) {
			t.Errorf("%q is missing in:\n%s", want, p)
		}
	}
	if strings.Contains(p, "SAID") || strings.Contains(p, "false") {
		t.Errorf("free text or a made up no:\n%s", p)
	}
	if p := Prompt(request(t, nil)); strings.Contains(p, "exploited") {
		t.Errorf("nobody said it is not exploited:\n%s", p)
	}
}
