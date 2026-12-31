package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	_ "unsafe" // go:linkname

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// beforeReading of package aimask runs before an answer is searched for the
// values that were sent.
//
//go:linkname beforeReading github.com/openctemio/openctem/server/pkg/aimask.beforeReading
var beforeReading func()

const (
	sentValue  = "Kettle7Quarry9Lamp"
	answerMark = "quillwort meadow"
)

// readingRig is the whole stack with an organization that sends real values to
// its own model.
type readingRig struct {
	*xoStack
	model  *scriptedModel
	output *os.File // what the services log
}

func newReadingRig(t *testing.T) *readingRig {
	f, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	stdout, before, r := os.Stdout, triageProviders, &readingRig{model: &scriptedModel{}, output: f}
	os.Stdout = f
	t.Cleanup(func() { os.Stdout, triageProviders, beforeReading = stdout, before, nil; _ = f.Close() })
	triageProviders = func(*llm.Factory) aitriage.ProviderFactory { return r.model }
	t.Setenv("XO_LOG_LEVEL", "debug")
	r.xoStack = newXOStack(t)
	r.exec(`INSERT INTO tenant_ai_settings (tenant_id, source, provider, base_url, model, enabled_at, enabled_by, use_cases, masking)
		VALUES ($1, 'own', 'openai_compatible', 'https://ai.example.com/v1', 'scripted-1', now(), 'admin',
			'{"triage": {"mode": "suggest", "ceiling": "restricted", "min_confidence": 0.8,
				"restricted_for": {"connection": "own", "provider": "openai_compatible", "base_url": "https://ai.example.com/v1", "model": "scripted-1"}}}',
			'{"connections": {"own": {"provider": "openai_compatible", "base_url": "https://ai.example.com/v1", "model": "scripted-1", "secrets": true}}}')`,
		r.tenantA.String())
	r.useAI(r.tenantA, r.userA, aiaccessdom.Use, r.userA)
	return r
}

func (r *readingRig) logs() string {
	r.t.Helper()
	b, err := os.ReadFile(r.output.Name())
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func (r *readingRig) finding() string {
	asset, id := shared.NewID().String(), shared.NewID().String()
	r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, asset, r.tenantA.String(), asset+".example.com")
	r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, title, description, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'va', 'tool', 'rule-1', 'What the scan says', 'What the scan says', $4, 'medium', $1::text, 'confirmed')`,
		id, r.tenantA.String(), asset, "The service takes password="+sentValue+" from anybody.")
	return id
}

func (r *readingRig) text(q string, args ...any) (s string) {
	r.t.Helper()
	if err := r.db.QueryRowContext(context.Background(), q, args...).Scan(&s); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
	return s
}

// holding counts in every table the rows with the mark of an answer or the value,
// as text or as bytes.
func (r *readingRig) holding() map[string]string {
	r.t.Helper()
	tables := strings.Fields(r.text(`SELECT string_agg(format('%I.%I', schemaname, tablename), ' ') FROM pg_tables
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`))
	if len(tables) < 100 {
		r.t.Fatalf("%d tables", len(tables))
	}
	out := map[string]string{}
	for _, table := range tables {
		for _, text := range []string{answerMark, sentValue} {
			n := r.text(`SELECT count(*)::text FROM `+table+` x WHERE strpos(x::text, $1) > 0 OR strpos(x::text, $2) > 0`, text, hex.EncodeToString([]byte(text)))
			if n != "0" {
				out[table+": "+text] = n
			}
		}
	}
	return out
}

// ask has the finding looked at, alone or in an AI check, and returns when done does.
// A check is ended afterwards: an organization has one at a time.
func (r *readingRig) ask(t *testing.T, inCheck bool, finding string, done func() bool) {
	t.Helper()
	check := ""
	if inCheck {
		code, body := r.call(r.tokenA, http.MethodPost, "/api/v1/findings/ai-checks", map[string]any{"finding_ids": []string{finding},
			"level": "advise", "limit_tokens": 1_000_000, "ask_without_proof": true})
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || code != http.StatusAccepted {
			t.Fatalf("%d %s %v", code, body, err)
		}
		check = out.ID
		t.Cleanup(func() {
			if code, body := r.call(r.tokenA, http.MethodPost, "/api/v1/findings/ai-checks/"+check+"/cancel", nil); code >= 300 {
				t.Errorf("cancel: %d %s", code, body)
			}
		})
	} else if code, body := r.call(r.tokenA, http.MethodPost, "/api/v1/findings/"+finding+"/ai-triage", map[string]any{}); code >= 300 {
		t.Fatalf("%d %s", code, body)
	}
	for end := time.Now().Add(30 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not done: %s", r.ended(finding))
		}
		if check != "" {
			r.stepCheck(check)
			if r.text(`SELECT state FROM ai_checks WHERE id = $1`, check) == string(aicheck.StateReady) {
				if code, body := r.call(r.tokenA, http.MethodPost, "/api/v1/findings/ai-checks/"+check+"/start", nil); code >= 300 {
					t.Fatalf("start: %d %s", code, body)
				}
			}
		}
	}
}

// ended is how the runs of a finding stand.
func (r *readingRig) ended(finding string) string {
	return r.text(`SELECT COALESCE(string_agg(DISTINCT status || ' ' || COALESCE(error_message, ''), ', '), 'no run') FROM ai_triage_results WHERE finding_id = $1`, finding)
}

// unusableAnswer is one that both questions could read: it calls the finding no
// problem. before comes first in it.
func unusableAnswer(before string) string {
	words := "The " + answerMark + " shows " + sentValue
	return fmt.Sprintf(`{"first": %q, "verdict": "likely_false_positive", "reasons": [{"text": %q, "quote": "What the scan says"}], "missing": [%q],
		"severity_assessment": "info", "severity_justification": %q, "risk_score": 1, "exploitability": "low", "exploitability_details": %q,
		"business_impact": %q, "false_positive_likelihood": 0.99, "false_positive_reason": %q, "priority_rank": 1, "remediation_steps": [],
		"related_cves": [], "related_cwes": [], "summary": %q}`, before, words, words, words, words, words, words, words)
}

// docs/specs/ai-masking-per-connection.md, R11: when the search for sent values
// fails, does not end in time or gets an answer that is too long, nothing of the
// answer is in any table or log line, and the finding stays as it is.
func TestAIAnswer_NothingIsKeptOfOneThatWasNotRead_DB(t *testing.T) {
	r := newReadingRig(t)
	queue := r.services.AIQueueWorker
	says := func(answer string) { r.model.script(slices.Repeat([]any{answer}, 20)...) } // however often it is asked
	over := func(finding string) func() bool {
		return func() bool {
			s := r.ended(finding)
			return strings.Contains(s, "completed") || strings.Contains(s, "failed")
		}
	}

	// An answer that is read is kept without the value: the search over the tables
	// finds what is there.
	says(unusableAnswer(""))
	first := r.finding()
	queue.Start(t.Context())
	r.ask(t, false, first, over(first))
	queue.Stop()
	if p := r.model.prompts(); len(p) == 0 || !strings.Contains(p[0], sentValue) {
		t.Fatal("the model did not get the value")
	}
	held := r.holding()
	t.Logf("an ordinary answer is in %v", held)
	if held["public.ai_triage_results: "+answerMark] != "1" {
		t.Fatalf("it ended as %q and is not found", r.ended(first))
	}
	for where := range held {
		if strings.HasSuffix(where, sentValue) && where != "public.findings: "+sentValue {
			t.Errorf("the value is in %s", where)
		}
	}
	if !strings.Contains(r.logs(), `"level"`) && !strings.Contains(r.logs(), "level=") {
		t.Fatal("no log line was caught")
	}

	nothingKept := func(t *testing.T, finding string, before map[string]string, from int) {
		t.Helper()
		after := r.holding()
		if !maps.Equal(before, after) {
			t.Errorf("rows that hold it: %v, before the answer %v", after, before)
		}
		for _, text := range []string{answerMark, sentValue} {
			if strings.Contains(r.logs()[from:], text) {
				t.Errorf("%q is in the log", text)
			}
		}
		if got := r.text(`SELECT status || ' ' || severity FROM findings WHERE id = $1`, finding); got != "confirmed medium" {
			t.Errorf("the finding is %s", got)
		}
		if got := r.text(`SELECT count(*)::text FROM finding_status_approvals WHERE finding_id = $1`, finding); got != "0" {
			t.Errorf("%s requests", got)
		}
	}
	during := func(t *testing.T, inCheck bool, ctx context.Context, then func()) {
		t.Helper()
		var began atomic.Bool
		says(unusableAnswer(""))
		f := r.finding()
		before, from := r.holding(), len(r.logs())
		beforeReading = func() { began.Store(true); then() }
		queue.Start(ctx)
		r.ask(t, inCheck, f, began.Load)
		queue.Stop()
		beforeReading = nil
		t.Logf("the run is %q", r.ended(f))
		nothingKept(t, f, before, from)
		// Nobody takes the run up again during the next cases.
		r.exec(`UPDATE ai_triage_results SET status = 'failed', error_message = 'internal_error' WHERE finding_id = $1 AND status IN ('pending', 'processing')`, f)
	}

	edge := strings.Repeat("word ", llm.MaxAnswer/5)
	at := llm.MaxAnswer - strings.Index(unusableAnswer(""), sentValue) - 5
	for _, inCheck := range []bool{false, true} {
		kind := map[bool]string{false: "one finding", true: "AI check"}[inCheck]
		t.Run(kind+", the search fails", func(t *testing.T) {
			from := len(r.logs())
			during(t, inCheck, t.Context(), func() { panic("cannot read " + unusableAnswer("")) })
			if l := r.logs()[from:]; !strings.Contains(l, "ai-queue:run") || !strings.Contains(l, "an answer was not read") {
				t.Error("the failure is not in the log")
			}
		})
		t.Run(kind+", the time ends during the search", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			during(t, inCheck, ctx, cancel)
		})
		for name, answer := range map[string]string{
			"the verdict behind the limit":     unusableAnswer(edge),
			"a value across the limit":         unusableAnswer(strings.Repeat("a", at)),
			"a whole answer before the limit":  unusableAnswer("") + strings.Repeat(" ", llm.MaxAnswer),
			"another verdict behind the limit": unusableAnswer("") + edge + unusableAnswer(""),
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				says(answer)
				f := r.finding()
				before, from := r.holding(), len(r.logs())
				queue.Start(t.Context())
				r.ask(t, inCheck, f, over(f))
				queue.Stop()
				// A check asks once more, and that run can wait already.
				if got := strings.TrimSuffix(r.ended(f), ", pending "); got != "failed "+aitriage.FailAnswerCut {
					t.Errorf("the run ended as %q", got)
				}
				nothingKept(t, f, before, from)
			})
		}
	}
}
