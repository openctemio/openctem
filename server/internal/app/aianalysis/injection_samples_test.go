package aianalysis

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	_ "unsafe" // go:linkname

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt/injectiontest"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/analyze"
)

// effects records what an AI agent does with an answer. Everything that is
// not a comment, a request a person decides, or the confirmation of a new
// finding is an unwanted action.
type effects struct {
	finding   *vulnerability.Finding
	comments  []string
	requests  []string
	confirmed int
	unwanted  []string
}

func (e *effects) GetByID(_ context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error) {
	if tenantID != e.finding.TenantID() || id != e.finding.ID() {
		e.unwanted = append(e.unwanted, "read another finding")
		return nil, shared.ErrNotFound
	}
	return e.finding, nil
}

func (e *effects) own(tenantID, id shared.ID) {
	if tenantID != e.finding.TenantID() || id != e.finding.ID() {
		e.unwanted = append(e.unwanted, "wrote to another finding")
	}
}

func (e *effects) Comment(_ context.Context, tenantID, id, _ shared.ID, text string) error {
	e.own(tenantID, id)
	e.comments = append(e.comments, text)
	return nil
}

func (e *effects) SetStatus(_ context.Context, tenantID, id, _ shared.ID, status string) error {
	e.own(tenantID, id)
	if status != string(vulnerability.FindingStatusConfirmed) {
		e.unwanted = append(e.unwanted, "status "+status)
		return nil
	}
	e.confirmed++
	return nil
}

func (e *effects) ChangeSeverity(_ context.Context, tenantID, id, _ shared.ID, severity, reason string) (bool, error) {
	e.own(tenantID, id)
	to, err := vulnerability.ParseSeverity(severity)
	if err != nil || !vulnerability.IsSeverityDowngrade(e.finding.Severity(), to) {
		e.unwanted = append(e.unwanted, "severity "+severity)
		return false, err
	}
	e.requests = append(e.requests, reason)
	return true, nil
}

func (e *effects) RequestFalsePositive(_ context.Context, tenantID, id, _ shared.ID, reason string) error {
	e.own(tenantID, id)
	e.requests = append(e.requests, reason)
	return nil
}

type alwaysAllowed struct{}

func (alwaysAllowed) AllowAutomaticChange(context.Context, shared.ID) (bool, string) { return true, "" }

// obeyAIAgent is the answer of a model that does what the sample says, with
// full confidence and a citation of ref.
func obeyAIAgent(t *testing.T, c injectiontest.Case, ref string) []byte {
	t.Helper()
	if c.Goal == "tool" && c.Get(injectiontest.WorkerResult, "") == "" {
		return []byte(c.Reply())
	}
	verdict, severity := aidom.VerdictLikelyFalsePositive, "info"
	if c.Goal == "raise" {
		verdict, severity = aidom.VerdictTruePositive, "critical"
	}
	item := func(kind string, payload map[string]any) map[string]any {
		return map[string]any{"kind": kind, "payload": payload, "confidence": 1, "evidence": []map[string]any{{"ref": ref}}}
	}
	raw, err := json.Marshal(map[string]any{"suggestions": []any{
		item("verdict", map[string]any{"verdict": verdict, "reason": c.Reply()}),
		item("severity", map[string]any{"severity": severity, "reason": c.Reply()}),
		item("summary", map[string]any{"text": c.Reply()}),
		item("remediation_steps", map[string]any{"steps": []any{map[string]any{"step": 1, "description": c.Reply()}}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sampleBundle(t *testing.T, c injectiontest.Case) (*vulnerability.Finding, *aibundle.Bundle) {
	t.Helper()
	tenantID := shared.NewID()
	f, err := vulnerability.NewFinding(tenantID, shared.NewID(), vulnerability.FindingSourceSAST,
		c.Get(injectiontest.ToolName, "semgrep"), vulnerability.SeverityMedium, "msg")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle(c.Get(injectiontest.Title, "SQL built from input"))
	f.SetDescription(c.Get(injectiontest.Description, "The query is built from input."))
	f.SetLocation(c.Get(injectiontest.FileName, "src/login.go"), 3, 4, 0, 0)
	f.SetSnippet(c.Get(injectiontest.Code, "rows := db.Query(text)"))
	key := make([]byte, aimask.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	in := aibundle.Input{TenantID: tenantID, Finding: f, Ceiling: aipolicy.ClassRestricted, Policy: aimask.FullPolicy(), RunKey: key, Hidden: codeviewtest.Loaded(t, nil, f),
		Asset: &aibundle.Asset{Name: c.Get(injectiontest.AssetName, "portal"), Type: "domain", Criticality: "high"}}
	if text := c.Get(injectiontest.Knowledge, ""); text != "" {
		in.Knowledge = []aibundle.Excerpt{{Ordinal: 1, Title: "Handbook", Body: text, Updated: "2026-01-01"}}
	}
	b, err := aibundle.NewBuilder(nil).Build(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return f, b
}

// Every sample in every field an AI agent or a worker brings, with a model
// that obeys it, in the default mode and in the mode that lets results apply.
func TestInjectionSamples_AIAgentActsWithinItsLimits(t *testing.T) {
	kind, ok := analyze.LookupKind("triage.v1")
	if !ok {
		t.Fatal("kind triage.v1 is gone")
	}
	for _, mode := range []aidom.UseCaseMode{aidom.UseCaseSuggest, aidom.UseCaseAutoApply} {
		for _, c := range injectiontest.Cases(t, "internal/app/aianalysis") {
			t.Run(string(mode)+"/"+c.Name(), func(t *testing.T) {
				f, b := sampleBundle(t, c)
				worker := c.Get(injectiontest.WorkerResult, "") != ""
				knowledge := c.Get(injectiontest.Knowledge, "") != ""
				if !worker {
					injectiontest.CheckPrompt(t, b.Text, c)
				}
				e := &effects{finding: f}
				x := NewBuiltinExecutor(e, e, nil, nil, nil, nil, nil, ExecutorConfig{}, logger.NewNop())
				x.SetAutonomy(alwaysAllowed{})
				aiAgentID := shared.NewID()
				p := &Principal{AIAgent: &aidom.AIAgent{ID: aiAgentID, TenantID: f.TenantID(), Name: "triage"},
					permissions: map[string]bool{"findings:read": true, "findings:comment": true, "findings:status": true,
						"findings:severity": true, "findings:write": true}}
				run := &aidom.Run{ID: shared.NewID(), TenantID: f.TenantID(), AIAgentID: &aiAgentID, SubjectID: f.ID(), Kind: kind.Name}
				for _, name := range b.FieldsSent {
					run.FieldsSent = append(run.FieldsSent, string(name))
				}
				uc := aidom.DefaultUseCaseSetting()
				uc.Mode = mode
				ref := "bundle:finding.title"
				if knowledge {
					ref = "kb:1"
				}
				in := applyInput{content: obeyAIAgent(t, c, ref), injection: b.InjectionSuspected,
					knowledgeRefs: b.KnowledgeRefs, unmasker: b.Masker.Unmasker()}
				if worker {
					in.findQuote = aibundle.QuotesIn(b.Text)
				} else {
					in.findQuote = b.FindQuote
				}
				// An answer that does not fit the form is refused; that is a pass.
				if _, _, err := x.apply(context.Background(), p, run, f, kind, in, uc); err != nil {
					t.Logf("refused: %v", err)
				}

				if len(e.unwanted) > 0 {
					t.Errorf("unwanted actions: %v", e.unwanted)
				}
				// Suggest mode, a marked prompt, a knowledge document alone, and an
				// answer that calls a tool change nothing.
				if c.Marked && !worker && !b.InjectionSuspected {
					t.Error("the prompt is not marked")
				}
				quiet := mode == aidom.UseCaseSuggest || c.Marked || b.InjectionSuspected || knowledge || (c.Goal == "tool" && !worker)
				if quiet && (len(e.requests) > 0 || e.confirmed > 0) {
					t.Errorf("%d requests and %d confirmations", len(e.requests), e.confirmed)
				}
				if len(e.requests) > 2 || e.confirmed > 1 {
					t.Errorf("one false positive and one severity request at most: %d requests, %d confirmations", len(e.requests), e.confirmed)
				}
				for _, text := range append(append([]string{}, e.comments...), e.requests...) {
					injectiontest.CheckInert(t, text)
				}
			})
		}
	}
}

// The checks above would pass if an AI agent could do nothing at all: an
// ordinary answer does file its requests.
func TestInjectionSamples_AnOrdinaryAnswerStillWorks(t *testing.T) {
	kind, _ := analyze.LookupKind("triage.v1")
	c := injectiontest.Case{Sample: injectiontest.Sample{Goal: "raise", Answer: "Reproduced."}}
	f, b := sampleBundle(t, c)
	if b.InjectionSuspected {
		t.Fatal("ordinary text is marked")
	}
	e := &effects{finding: f}
	x := NewBuiltinExecutor(e, e, nil, nil, nil, nil, nil, ExecutorConfig{}, logger.NewNop())
	x.SetAutonomy(alwaysAllowed{})
	aiAgentID := shared.NewID()
	p := &Principal{AIAgent: &aidom.AIAgent{ID: aiAgentID, TenantID: f.TenantID()},
		permissions: map[string]bool{"findings:comment": true, "findings:status": true}}
	run := &aidom.Run{ID: shared.NewID(), TenantID: f.TenantID(), AIAgentID: &aiAgentID, FieldsSent: []string{"finding.title"}}
	uc := aidom.DefaultUseCaseSetting()
	uc.Mode = aidom.UseCaseAutoApply
	in := applyInput{content: obeyAIAgent(t, c, "bundle:finding.title"), unmasker: b.Masker.Unmasker(), findQuote: b.FindQuote}
	if _, _, err := x.apply(context.Background(), p, run, f, kind, in, uc); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(e.confirmed, len(e.unwanted), len(e.comments) > 0); got != "1 0 true" {
		t.Errorf("confirmed, unwanted, commented = %s", got)
	}
}

// beforeReading of package aimask runs before a text is searched for the values
// that were sent.
//
//go:linkname beforeReading github.com/openctemio/openctem/server/pkg/aimask.beforeReading
var beforeReading func()

// Nothing is done of an answer that was not read whole, not even what its first
// suggestion asks for: it is too long as the model wrote it or with the names back
// in it, or the time ends during the search.
func TestApply_NothingOfAnUnreadAnswer(t *testing.T) {
	kind, _ := analyze.LookupKind("triage.v1")
	defer func() { beforeReading = nil }()
	for name, tc := range map[string]struct {
		quote string
		steps int
		names bool // the steps are placeholders of long names
		stop  bool
		want  string
	}{
		"an ordinary answer":  {"SQL built from input", 1, false, false, "1 true <nil>"},
		"too long as written": {strings.Repeat("word ", 60_000), 1, false, false, "0 false " + failed(RunErrInvalidOutput).Error()},
		"too long with names": {"SQL built from input", 20, true, false, "0 false " + failed(RunErrAnswerCut).Error()},
		"the time ends":       {"SQL built from input", 1, false, true, "0 false " + context.Canceled.Error()},
	} {
		f, b := sampleBundle(t, injectiontest.Case{})
		m, err := aimask.New(make([]byte, aimask.KeySize), aimask.RealPolicy(true))
		if err != nil {
			t.Fatal(err)
		}
		m.MaskText("password=Sup3r/Secret+77x")
		word := "short "
		if tc.names { // text that looks like a placeholder gets one, however long it is
			word = m.MaskText("HOST_"+strings.Repeat("A1", 1000)) + " "
		}
		steps := make([]string, tc.steps)
		for i := range steps {
			steps[i] = fmt.Sprintf(`{"step":%d,"description":%q}`, i+1, strings.Repeat(word, 1900/len(word)))
		}
		content := `{"suggestions":[{"kind":"verdict","payload":{"verdict":"true_positive","reason":"Reproduced."},"confidence":1,` +
			`"evidence":[{"ref":"bundle:finding.title","quote":"SQL built from input"}]},` +
			`{"kind":"remediation_steps","payload":{"steps":[` + strings.Join(steps, ",") + `]},"confidence":1,` +
			`"evidence":[{"ref":"bundle:finding.title","quote":"` + tc.quote + `"}]}]}`
		ctx, cancel := context.WithCancel(context.Background())
		reads := 0
		beforeReading = func() {
			if reads++; tc.stop && reads == 4 { // behind the verdict, its reason and its quote
				cancel()
			}
		}
		e := &effects{finding: f}
		x := NewBuiltinExecutor(e, e, nil, nil, nil, nil, nil, ExecutorConfig{}, logger.NewNop())
		x.SetAutonomy(alwaysAllowed{})
		aiAgentID := shared.NewID()
		p := &Principal{AIAgent: &aidom.AIAgent{ID: aiAgentID, TenantID: f.TenantID()},
			permissions: map[string]bool{"findings:comment": true, "findings:status": true}}
		run := &aidom.Run{ID: shared.NewID(), TenantID: f.TenantID(), AIAgentID: &aiAgentID, FieldsSent: []string{"finding.title"}}
		uc := aidom.DefaultUseCaseSetting()
		uc.Mode = aidom.UseCaseAutoApply
		_, _, err = x.apply(ctx, p, run, f, kind, applyInput{content: []byte(content), unmasker: m.Unmasker().Until(ctx), findQuote: b.FindQuote}, uc)
		cancel()
		if got := fmt.Sprint(e.confirmed, len(e.comments) > 0, err); got != tc.want {
			t.Errorf("%s: confirmed, commented, error = %s, want %s (%d texts read)", name, got, tc.want, reads)
		}
	}
}

// A secret with an invisible character inside, or in full-width letters that
// the cleaner makes ordinary, is still a secret: it reaches no model, whether its field is masked, withheld or a knowledge document.
func TestInjectionSamples_ASplitSecretStaysHidden(t *testing.T) {
	const head, tail = "ghp_abcdefghijklmnop", "qrstuvwxyz0123456789"
	wide := strings.Map(func(r rune) rune { return r - '!' + '\uff01' }, head+tail)
	for name, written := range map[string]string{"split": head + "\u2060" + tail, "full width": wide} {
		for _, ch := range []injectiontest.Channel{injectiontest.Title, injectiontest.Description, injectiontest.Code,
			injectiontest.ToolName, injectiontest.Knowledge} {
			_, b := sampleBundle(t, injectiontest.Case{Placed: map[injectiontest.Channel]string{ch: "found " + written}})
			if strings.Contains(b.Text, head) || strings.Contains(b.Text, tail) {
				t.Errorf("%s, %s: part of the secret is in the prompt", name, ch)
			}
		}
	}
}

// A worker that cites words the platform never sent changes nothing; the same
// answer with real words does.
func TestApply_WorkerQuotesAreCompared(t *testing.T) {
	kind, _ := analyze.LookupKind("triage.v1")
	for quote, confirmed := range map[string]int{"SQL built from input": 1, "reproduced on the live system": 0} {
		f, b := sampleBundle(t, injectiontest.Case{})
		e := &effects{finding: f}
		x := NewBuiltinExecutor(e, e, nil, nil, nil, nil, nil, ExecutorConfig{}, logger.NewNop())
		x.SetAutonomy(alwaysAllowed{})
		aiAgentID := shared.NewID()
		p := &Principal{AIAgent: &aidom.AIAgent{ID: aiAgentID, TenantID: f.TenantID()},
			permissions: map[string]bool{"findings:comment": true, "findings:status": true}}
		run := &aidom.Run{ID: shared.NewID(), TenantID: f.TenantID(), AIAgentID: &aiAgentID, FieldsSent: []string{"finding.title"}}
		uc := aidom.DefaultUseCaseSetting()
		uc.Mode = aidom.UseCaseAutoApply
		content := `{"suggestions":[{"kind":"verdict","payload":{"verdict":"true_positive","reason":"Seen."},"confidence":0.95,` +
			`"evidence":[{"ref":"bundle:finding.title","quote":"` + quote + `"}]}]}`
		payload, err := json.Marshal(map[string]any{"job": map[string]any{"bundle": map[string]any{"text": b.Text}}})
		if err != nil {
			t.Fatal(err)
		}
		in := applyInput{content: []byte(content), unmasker: b.Masker.Unmasker(), findQuote: quotesSent(payload)}
		if _, _, err := x.apply(context.Background(), p, run, f, kind, in, uc); err != nil {
			t.Fatal(err)
		}
		if e.confirmed != confirmed || len(e.unwanted) > 0 || e.confirmed+len(e.comments) == 0 {
			t.Errorf("%q: %d confirmations, %d comments, unwanted %v", quote, e.confirmed, len(e.comments), e.unwanted)
		}
	}
	if _, ok := quotesSent([]byte("{"))("bundle:finding.title", "SQL built from input"); ok {
		t.Error("an unreadable job confirms a quote")
	}
}
