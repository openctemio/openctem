package aitriage

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// echoLLM answers with the placeholders it was given, the way a model refers
// to a host or an address it only saw masked.
type echoLLM struct {
	mu     sync.Mutex
	prompt string
	calls  int
	extra  string // appended to the summary (e.g. an invented placeholder)
}

var (
	ipTokenRE    = regexp.MustCompile(`IP_PRIV_[A-Z2-7]+`)
	emailTokenRE = regexp.MustCompile(`EMAIL_[A-Z2-7]+`)
	hostTokenRE  = regexp.MustCompile(`DOMAIN_[A-Z2-7]+`)
)

func (e *echoLLM) Complete(_ context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	e.prompt = req.UserPrompt
	ip, mail, host := ipTokenRE.FindString(req.UserPrompt), emailTokenRE.FindString(req.UserPrompt), hostTokenRE.FindString(req.UserPrompt)
	summary := "Restrict " + ip + " and tell " + mail + " about db01." + host + e.extra
	content := `{"severity_assessment":"high","severity_justification":"reachable on ` + ip + `","risk_score":50,
"exploitability":"medium","exploitability_details":"d","business_impact":"b","false_positive_likelihood":0.1,
"false_positive_reason":"","priority_rank":50,"remediation_steps":[{"step":1,"description":"Firewall ` + ip + `","effort":"low"}],
"related_cves":[],"related_cwes":[],"summary":"` + summary + `"}`
	return &llm.CompletionResponse{Content: content, PromptTokens: 10, CompletionTokens: 10, TotalTokens: 20}, nil
}
func (e *echoLLM) Name() string    { return "echo" }
func (e *echoLLM) Model() string   { return "echo-model" }
func (e *echoLLM) Validate() error { return nil }

// fakeMaskingInputs returns the organization's policy and seeded names.
type fakeMaskingInputs struct {
	policy  aimask.Policy
	org     string
	err     error
	tenants []shared.ID
	conns   []tenant.AIConnection
	// then changes the setting after it was read.
	then func(*fakeMaskingInputs)
}

func (f *fakeMaskingInputs) AssetNames(context.Context, shared.ID, *vulnerability.Finding) ([]string, error) {
	return nil, f.err
}

func (f *fakeMaskingInputs) MaskerInput(_ context.Context, tenantID shared.ID, fd *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, key []byte) (aibundle.Input, error) {
	f.conns = append(f.conns, conn)
	f.tenants = append(f.tenants, tenantID)
	if f.err != nil {
		return aibundle.Input{}, f.err
	}
	in := aibundle.Input{TenantID: tenantID, Finding: fd, Ceiling: ceiling, Policy: f.policy, RunKey: key, OrgNames: []string{f.org}, Hidden: noLeaks(fd)}
	if f.then != nil {
		f.then(f)
	}
	return in, nil
}

const (
	maskHost  = "db01.payroll.example.com"
	maskIP    = "10.20.30.40"
	maskEmail = "alice.admin@example.com"
	maskOrg   = "Globex Payroll"
)

func maskHarness(t *testing.T, mi *fakeMaskingInputs) (*egressHarness, *echoLLM, *vulnerability.Finding, *aitriagedom.TriageResult) {
	t.Helper()
	h := newEgressHarness(t)
	e := &echoLLM{}
	h.svc.llmFactory = fakeFactory{p: e}
	if mi != nil {
		h.svc.SetMaskingInputs(mi)
	}
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	f.SetTitle("Open admin panel on " + maskHost)
	f.SetDescription("The " + maskOrg + " panel at https://" + maskHost + "/users/12345?session=abc answers on " +
		maskIP + "; " + maskIP + " is reachable. Owner " + maskEmail + ".")
	return h, e, f, h.pendingRow(t, f)
}

// Hosts, addresses, e-mail addresses, URL ids and the organization's name
// never reach the provider; the same value is one placeholder within the
// request; the stored analysis carries the real values again.
func TestAITriage_PromptMaskedAndAnswerUnmasked(t *testing.T) {
	mi := &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg}
	h, e, f, row := maskHarness(t, mi)

	require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
	require.Equal(t, 1, e.calls)
	// Once for the prompt, once for the mark that tells whether anything changed.
	require.Equal(t, []shared.ID{h.tenantID, h.tenantID}, mi.tenants, "the policy is read for the finding's own organization")

	for _, raw := range []string{maskHost, "example.com", maskIP, maskEmail, maskOrg, "12345", "session=abc"} {
		require.NotContains(t, e.prompt, raw, "the provider must not see %q", raw)
	}
	fields, _, _ := strings.Cut(e.prompt, "## Platform facts")
	ips := ipTokenRE.FindAllString(fields, -1)
	require.Len(t, ips, 2)
	require.Equal(t, ips[0], ips[1], "same value, same placeholder within one request")
	require.Contains(t, e.prompt, "Platform facts (trusted)")

	require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
	require.Contains(t, row.AnalysisSummary(), maskIP)
	require.Contains(t, row.AnalysisSummary(), maskEmail)
	require.Contains(t, row.AnalysisSummary(), "db01.example.com", "a masked domain resolves back")
	require.Contains(t, row.SeverityJustification(), maskIP)
	require.Contains(t, row.RemediationSteps()[0].Description, maskIP)
	require.Contains(t, row.RawResponse()["summary"], maskIP, "the stored raw response is unmasked too")
	for _, s := range []string{row.AnalysisSummary(), row.SeverityJustification()} {
		require.NotRegexp(t, `(IP_PRIV|EMAIL|DOMAIN)_[A-Z2-7]+`, s, "no placeholder reaches storage")
	}
	require.False(t, row.NeedsReview())
}

// Without the masking service wired every class is masked (the default).
func TestAITriage_PromptMaskedByDefault(t *testing.T) {
	h, e, f, row := maskHarness(t, nil)
	require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
	for _, raw := range []string{maskHost, maskIP, maskEmail} {
		require.NotContains(t, e.prompt, raw)
	}
	require.Contains(t, row.AnalysisSummary(), maskIP)
}

// A class the organization left readable is sent as written; the others stay
// masked.
func TestAITriage_PromptFollowsOrganizationPolicy(t *testing.T) {
	p := aimask.FullPolicy()
	p.IPs = false
	h, e, f, row := maskHarness(t, &fakeMaskingInputs{policy: p, org: maskOrg})
	require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
	require.Contains(t, e.prompt, maskIP, "addresses left readable by the organization")
	require.NotContains(t, e.prompt, maskHost)
	require.NotContains(t, e.prompt, maskEmail)
	require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
}

// A placeholder the request never issued is not resolved and makes the result
// need a person's review.
func TestAITriage_UnknownPlaceholderNeedsReview(t *testing.T) {
	h, e, f, row := maskHarness(t, &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg})
	e.extra = " and HOST_ZZ9ZZZ"
	require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
	require.Contains(t, row.AnalysisSummary(), "HOST_ZZ9ZZZ")
	require.True(t, row.NeedsReview())
	require.Contains(t, strings.Join(row.ValidationWarnings(), "\n"), unknownPlaceholderWarning)
}

// When the policy or the seeded names cannot be read nothing is sent.
func TestAITriage_MaskingUnavailableFailsClosed(t *testing.T) {
	h, e, f, row := maskHarness(t, &fakeMaskingInputs{err: errors.New("db down")})
	err := h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID())
	require.Error(t, err)
	require.Zero(t, e.calls, "the provider must not be called without masking")
}

// docs/specs/ai-masking-per-connection.md, R10: triage asks for the masking
// of the connection it builds its provider from.
func TestAITriage_MasksForTheConnectionInUse(t *testing.T) {
	mi := &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg}
	h, _, f, row := maskHarness(t, mi)
	h.ai.s.Mode, h.ai.s.Provider, h.ai.s.BaseURL = tenant.AIModeBYOK, tenant.LLMProviderOpenAICompatible, "https://llm.example.com/v1"
	require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
	require.Equal(t, []tenant.AIConnection{h.ai.s.Connection(), h.ai.s.Connection()}, mi.conns)
	require.Equal(t, tenant.AIConnectionOwn, mi.conns[0].ID)
}

// R6 and R11: with secret values sent, one the model repeats is in no stored
// field, not in the raw response, and in no log line when the answer cannot be
// read.
func TestAITriage_RepeatedSecretIsRemoved(t *testing.T) {
	const secret = "Sup3rSecret!"
	run := func(extra string) (*egressHarness, *echoLLM, *aitriagedom.TriageResult, string) {
		h, e, f, row := maskHarness(t, &fakeMaskingInputs{policy: aimask.RealPolicy(true), org: maskOrg})
		var out strings.Builder
		h.svc.logger = logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})
		f.SetDescription("Login with password=" + secret + " works on " + maskHost + ".")
		e.extra = extra
		_ = h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID())
		require.Contains(t, e.prompt, secret, "the secret is sent")
		require.Contains(t, e.prompt, maskHost, "the host is sent")
		return h, e, row, out.String()
	}

	_, _, row, logs := run(" The password is " + secret + " now.")
	require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
	require.Contains(t, row.AnalysisSummary(), "The password is [REDACTED] now.")
	raw, err := json.Marshal(row.RawResponse())
	require.NoError(t, err)
	require.NotContains(t, string(raw), secret)
	require.NotContains(t, logs, secret)

	// An unescaped quote breaks the JSON: the answer is refused and logged.
	_, _, row, logs = run(` "` + secret)
	require.Equal(t, aitriagedom.TriageStatusFailed, row.Status())
	require.NotContains(t, logs, secret)
}

// R2: the log line of an unreadable answer shows what the model wrote. The
// placeholders of a masked organization stay placeholders there.
func TestAITriage_UnreadableAnswerIsLoggedMasked(t *testing.T) {
	h, e, f, row := maskHarness(t, &fakeMaskingInputs{policy: aimask.FullPolicy(), org: maskOrg})
	var out strings.Builder
	h.svc.logger = logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})
	e.extra = ` "` // an unescaped quote breaks the JSON
	_ = h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID())
	require.Equal(t, aitriagedom.TriageStatusFailed, row.Status())
	logs := out.String()
	require.Contains(t, logs, "content_preview")
	require.Contains(t, logs, ipTokenRE.FindString(e.prompt))
	for _, raw := range []string{maskHost, "example.com", maskIP, maskEmail, maskOrg} {
		require.NotContains(t, logs, raw)
	}
}

// R11: with real data on, the answer itself holds real names, so nothing of it
// is logged; what went wrong still is.
func TestAITriage_UnreadableRealAnswerIsNotLogged(t *testing.T) {
	for name, secrets := range map[string]bool{"real data": false, "secret values too": true} {
		t.Run(name, func(t *testing.T) {
			h, e, f, row := maskHarness(t, &fakeMaskingInputs{policy: aimask.RealPolicy(secrets), org: maskOrg})
			var out strings.Builder
			h.svc.logger = logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})
			e.extra = " " + maskHost + " of " + maskEmail + ` "`
			_ = h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID())
			require.Equal(t, aitriagedom.TriageStatusFailed, row.Status())
			logs := out.String()
			for _, raw := range []string{maskHost, maskIP, maskEmail, "content_preview"} {
				require.NotContains(t, logs, raw)
			}
			for _, kept := range []string{"failed to validate LLM response", "content_length", "finish_reason"} {
				require.Contains(t, logs, kept)
			}
		})
	}
}

// docs/specs/ai-masking-per-connection.md, R8: real data turned off holds for
// the next call to the model, the second question included. A setting that
// cannot be read then asks and files nothing.
func TestAITriage_SecondQuestionMaskedByTheSettingOfThatMoment(t *testing.T) {
	for name, c := range map[string]struct {
		then         func(*fakeMaskingInputs)
		calls, filed int
		host         bool
	}{
		"real data stays on":   {nil, 2, 1, true},
		"turned off meanwhile": {func(f *fakeMaskingInputs) { f.policy = aimask.FullPolicy() }, 2, 1, false},
		"not readable":         {func(f *fakeMaskingInputs) { f.err = errors.New("away") }, 1, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			mi := &fakeMaskingInputs{policy: aimask.RealPolicy(false), org: maskOrg, then: c.then}
			h.svc.SetMaskingInputs(mi)
			set := autoApply()
			set.Ceiling = aidom.DataClassRestricted // code is sent
			h.svc.SetUseCases(fakeUseCases{set: set})
			p := &countingProposer{}
			h.svc.SetFalsePositiveProposer(p)
			h.llm.resp, h.llm.second = fpTriageAs(vulnerability.SeverityMedium), `{"false_positive":true,"severity":"info"}`
			f := h.finding(t, vulnerability.FindingSourceSAST, nil)
			require.NoError(t, f.UpdateSeverity(vulnerability.SeverityMedium))
			f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0)
			f.SetSnippet("connect(\"" + maskHost + "\")")
			row := h.pendingRow(t, f)

			require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
			require.Equal(t, c.calls, h.llm.calls)
			require.Equal(t, c.filed, p.n)
			require.Equal(t, c.filed == 0, row.NeedsReview())
			require.Contains(t, h.llm.last.UserPrompt, "connect(")
			require.Equal(t, c.host, strings.Contains(h.llm.last.UserPrompt, maskHost), h.llm.last.UserPrompt)
		})
	}
}
