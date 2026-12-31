package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const (
	findingA = "aaaaaaaa-0000-4000-8000-000000000001"
	findingB = "aaaaaaaa-0000-4000-8000-000000000002"
	assetA   = "bbbbbbbb-0000-4000-8000-000000000001"
)

// memRepo is a conversation store with the repository's ownership rule.
type memRepo struct {
	onList func()
	convs  map[shared.ID]*assistantdom.Conversation
	msgs   []*assistantdom.Message
}

func (r *memRepo) CreateConversation(_ context.Context, c *assistantdom.Conversation) error {
	r.convs[c.ID] = c
	return nil
}
func (r *memRepo) GetConversation(_ context.Context, t, u, id shared.ID) (*assistantdom.Conversation, error) {
	if c := r.convs[id]; c != nil && c.TenantID == t && c.UserID == u {
		return c, nil
	}
	return nil, assistantdom.ErrNotFound
}
func (r *memRepo) ListConversations(context.Context, shared.ID, shared.ID, string, int) (assistantdom.Page, error) {
	return assistantdom.Page{}, nil
}
func (r *memRepo) AppendMessage(ctx context.Context, m *assistantdom.Message, _ time.Time) error {
	if _, err := r.GetConversation(ctx, m.TenantID, m.UserID, m.ConversationID); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	r.msgs = append(r.msgs, m)
	return ctx.Err()
}
func (r *memRepo) ListMessages(_ context.Context, t, u, c shared.ID, _ int) ([]*assistantdom.Message, error) {
	if r.onList != nil {
		r.onList()
	}
	var out []*assistantdom.Message
	for _, m := range r.msgs {
		if m.TenantID == t && m.UserID == u && m.ConversationID == c {
			out = append(out, m)
		}
	}
	return out, nil
}
func (r *memRepo) DeleteConversation(_ context.Context, _, _, id shared.ID) error {
	delete(r.convs, id)
	return nil
}
func (r *memRepo) DeleteAllConversations(context.Context, shared.ID, shared.ID) (int64, error) {
	return 0, nil
}
func (r *memRepo) DeleteExpired(context.Context, time.Time, int) (int64, error) { return 0, nil }

// replay is a model that answers from a script and keeps what it was sent.
type replay struct {
	turns []func(prompt string) string
	sent  []llm.CompletionRequest
	err   error
	block bool
}

func say(s string) func(string) string { return func(string) string { return s } }

func (p *replay) Complete(ctx context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, error) {
	p.sent = append(p.sent, req)
	if p.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if p.err != nil {
		return nil, p.err
	}
	i := min(len(p.sent)-1, len(p.turns)-1)
	return &llm.CompletionResponse{Content: p.turns[i](req.UserPrompt), PromptTokens: 100, CompletionTokens: 10}, nil
}
func (p *replay) Name() string    { return "replay" }
func (p *replay) Model() string   { return "replay-1" }
func (p *replay) Validate() error { return nil }

func (p *replay) all() string {
	var b strings.Builder
	for _, r := range p.sent {
		b.WriteString(r.SystemPrompt + r.UserPrompt)
	}
	return b.String()
}

// person is a Session over canned results. perms can change between calls.
type person struct {
	results  map[string]string
	classes  map[string]aipolicy.Class
	perms    map[string]bool // tools the person may run
	readable map[Ref]string
	assets   map[Ref]string
	closed   []Area
	calls    []string
	ended    bool
	onCall   func(p *person)
	recErr   error
}

func (p *person) Refresh(ctx context.Context) (context.Context, error) {
	if p.ended {
		return nil, ErrSessionEnded
	}
	return ctx, ctx.Err()
}
func (p *person) Tools(context.Context) []Tool {
	var out []Tool
	for name := range p.results {
		if p.perms[name] {
			c := p.classes[name]
			if c == "" {
				c = aipolicy.ClassInternal
			}
			out = append(out, Tool{Name: name, Class: c,
				InputSchema: json.RawMessage(`{"type":"object","properties":{"finding_id":{},"search":{},"severity":{},"page":{}}}`)})
		}
	}
	slices.SortFunc(out, func(a, b Tool) int { return strings.Compare(a.Name, b.Name) })
	return out
}
func (p *person) Closed(context.Context) []Area { return p.closed }
func (p *person) Call(_ context.Context, name string, args json.RawMessage) ToolResult {
	if !p.perms[name] {
		return ToolResult{ErrorCode: "permission_denied", ErrorMessage: "no"}
	}
	p.calls = append(p.calls, name+" "+string(args))
	if p.onCall != nil {
		p.onCall(p)
	}
	return ToolResult{Text: p.results[name]}
}
func (p *person) Records(_ context.Context, refs []Ref) (map[Ref]Record, error) {
	out := map[Ref]Record{}
	for _, r := range refs {
		if l, ok := p.readable[r]; ok {
			out[r] = Record{Label: l, Href: "/" + r.Type + "s/" + r.ID, Asset: p.assets[r]}
		}
	}
	return out, p.recErr
}

// ownConnection is the organization's own provider, the one restricted is chosen for.
var ownConnection = tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: "openai_compatible", BaseURL: "https://ai.example.org/v1", Model: "m"}

type fakeOrg struct {
	set     assistantdom.Settings
	reason  string
	resets  *time.Time
	own     bool
	p       llm.Provider
	maskErr error
	policy  *aimask.Policy // nil: every class masked
	// access answers the list of who can use AI; nil: on it.
	access func() error
}

func (o *fakeOrg) Require(_ context.Context, tenant, person shared.ID, need aiaccessdom.Level) error {
	if tenant.IsZero() || person.IsZero() || need != aiaccessdom.Use {
		return errors.New("asked for somebody else")
	}
	if o.access == nil {
		return nil
	}
	return o.access()
}

func (o *fakeOrg) Assistant(context.Context, string) (assistantdom.Settings, error) {
	set := o.set
	if set.Ceiling == aidom.DataClassRestricted && set.RestrictedFor == nil {
		set.RestrictedFor = ownConnection.ChosenTopLevel()
	}
	return set, nil
}
func (o *fakeOrg) GetAIConfig(context.Context, string) (*aitriage.AIConfigInfo, error) {
	return &aitriage.AIConfigInfo{Reason: o.reason, BudgetResetsAt: o.resets}, nil
}
func (o *fakeOrg) AssistantProvider(context.Context, string) (llm.Provider, tenant.AIConnection, error) {
	if o.own {
		return o.p, ownConnection, nil
	}
	return o.p, tenant.AIConnection{ID: tenant.AIConnectionPlatform}, nil
}
func (o *fakeOrg) RunMasker(context.Context, shared.ID) (*aimask.Masker, error) {
	if o.maskErr != nil {
		return nil, o.maskErr
	}
	policy := aimask.FullPolicy()
	if o.policy != nil {
		policy = *o.policy
	}
	m, err := aimask.New(make([]byte, aimask.KeySize), policy)
	m.Seed(aimask.ClassOrg, "Example Holdings")
	return m, err
}

type fakeBudget struct {
	left     int
	recorded int
}

func (b *fakeBudget) Check(_ context.Context, _ shared.ID, _ tenant.AIPayer, n int, _ bool) error {
	if n > b.left {
		return aitriage.ErrBudgetExceeded
	}
	return nil
}
func (b *fakeBudget) Record(_ context.Context, _ shared.ID, _ tenant.AIPayer, n int) error {
	b.recorded += n
	return nil
}

type rig struct {
	svc    *Service
	repo   *memRepo
	org    *fakeOrg
	model  *replay
	who    *person
	budget *fakeBudget
	runs   *MemoryRuns
	caller Caller
	conv   string
	events []Progress
}

const listOne = `{"notice":"n","total":1,"untrusted_data":{"findings":[{"id":"` + findingA + `","title":"Outdated OpenSSL on web-01.example.com","severity":"critical","asset_id":"` + assetA + `","cve":"CVE-2024-3400"}]}}`

func newRig(t *testing.T, turns ...func(string) string) *rig {
	t.Helper()
	help, err := LoadHelp()
	if err != nil {
		t.Fatal(err)
	}
	set := assistantdom.DefaultSettings()
	set.Enabled = true
	r := &rig{
		repo: &memRepo{convs: map[shared.ID]*assistantdom.Conversation{}}, model: &replay{turns: turns},
		budget: &fakeBudget{left: 1 << 30}, runs: NewMemoryRuns(),
		caller: Caller{TenantID: shared.NewID().String(), UserID: shared.NewID().String()},
		who: &person{
			results: map[string]string{"list_findings": listOne, "finding_stats": `{"total":1234,"open":56}`,
				"get_pentest_finding": `{"untrusted_data":{"id":"` + findingB + `","title":"SSRF","steps_to_reproduce":["call it"]}}`},
			classes: map[string]aipolicy.Class{"get_pentest_finding": aipolicy.ClassRestricted},
			perms:   map[string]bool{"list_findings": true, "finding_stats": true, "get_pentest_finding": true},
			readable: map[Ref]string{{RefFinding, findingA}: "Outdated OpenSSL on web-01.example.com",
				{RefAsset, assetA}: "web-01.example.com", {RefFinding, findingB}: "SSRF"},
		},
	}
	r.org = &fakeOrg{set: set, p: r.model}
	r.svc = NewService(Deps{Repo: r.repo, Settings: r.org, Config: r.org, Access: r.org, Providers: r.org, Maskers: r.org,
		Budget: r.budget, Runs: r.runs, Help: help, Product: "OpenCTEM"})
	conv, err := r.svc.StartConversation(context.Background(), r.caller, "first question")
	if err != nil {
		t.Fatal(err)
	}
	r.conv = conv.ID.String()
	return r
}

func (r *rig) ask(t *testing.T, ctx context.Context, q string) (Message, string) {
	t.Helper()
	run, err := r.svc.Begin(ctx, AskInput{Caller: r.caller, ConversationID: r.conv, Question: q}, r.who)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	msg, reason, err := run.Execute(ctx, func(p Progress) { r.events = append(r.events, p) })
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return msg, reason
}

func tool(name, args string) func(string) string {
	return say(fmt.Sprintf(`{"tool":%q,"args":%s}`, name, args))
}

func answer(text string) func(string) string {
	b, _ := json.Marshal(map[string]string{"answer": text})
	return say(string(b))
}

func TestAsk_AnswersFromAToolAndCitesIt(t *testing.T) {
	r := newRig(t, tool("list_findings", `{"severity":"critical"}`),
		answer("One critical finding: Outdated OpenSSL [["+"finding:"+findingA+"]]"))
	msg, reason := r.ask(t, context.Background(), "What is critical?")
	if reason != "" || msg.Status != assistantdom.StatusComplete {
		t.Fatalf("status %s reason %q", msg.Status, reason)
	}
	if len(msg.Citations) == 0 || msg.Citations[0].Href != "/findings/"+findingA {
		t.Fatalf("citations %+v", msg.Citations)
	}
	if len(r.events) != 1 || r.events[0].Tool != "list_findings" || r.events[0].Rows != 1 {
		t.Fatalf("events %+v", r.events)
	}
	if r.budget.recorded != 220 {
		t.Fatalf("recorded %d tokens, want 220", r.budget.recorded)
	}
	// Only references are stored: no name, no result.
	stored := r.repo.msgs[1]
	if b, _ := json.Marshal(stored.Citations); strings.Contains(string(b), "OpenSSL") {
		t.Fatalf("a record's content was stored: %s", b)
	}
	if stored.SentPrompt != nil {
		t.Fatal("the prompt was kept without the organization's setting")
	}
}

func TestAsk_NamesAreMaskedOnTheWayOutAndBackInTheAnswer(t *testing.T) {
	token := regexp.MustCompile(`DOMAIN_[A-Z0-9]+|HOST_[A-Z0-9]+`)
	var host string
	r := newRig(t, tool("list_findings", `{}`),
		func(p string) string { // copies the placeholder it saw into a tool call
			host = regexp.MustCompile(`on ([\w.-]*(?:DOMAIN|HOST)_[A-Z0-9]+)`).FindStringSubmatch(p)[1]
			return `{"tool":"list_findings","args":{"search":"` + host + `"}}`
		},
		func(string) string { return `{"answer":"It is on ` + host + `."}` })
	r.org.set.KeepPrompts = true
	msg, _ := r.ask(t, context.Background(), "What is open at Example Holdings on web-01.example.com?")
	for _, leak := range []string{"example.com", "Example Holdings"} {
		if strings.Contains(r.model.all(), leak) {
			t.Fatalf("%q reached the model", leak)
		}
	}
	if !token.MatchString(r.model.all()) {
		t.Fatal("nothing was masked")
	}
	if !strings.Contains(msg.Content, "web-01.example.com") {
		t.Fatalf("answer not unmasked: %q", msg.Content)
	}
	if !strings.Contains(r.who.calls[1], "web-01.example.com") {
		t.Fatalf("argument not unmasked: %q", r.who.calls[1])
	}
	kept := r.repo.msgs[1].SentPrompt
	if kept == nil || strings.Contains(*kept, "example.com") {
		t.Fatal("the kept prompt must be the masked text")
	}
	// The answer names the asset without citing it: it is still tied to it.
	if !slices.ContainsFunc(msg.Citations, func(c Citation) bool { return c.Type == RefFinding }) {
		t.Fatalf("records named in the text are not tied to the answer: %+v", msg.Citations)
	}
}

func TestAsk_MaskingUnavailableSendsNothing(t *testing.T) {
	r := newRig(t, answer("x"))
	r.org.maskErr = errors.New("policy unreadable")
	if msg, _ := r.ask(t, context.Background(), "q"); msg.Status != assistantdom.StatusFailed || len(r.model.sent) != 0 {
		t.Fatalf("status %s, %d calls", msg.Status, len(r.model.sent))
	}
}

func TestAsk_PermissionRemovedBetweenTwoCalls(t *testing.T) {
	r := newRig(t, tool("list_findings", `{}`), tool("finding_stats", `{}`), answer("done"))
	r.who.onCall = func(p *person) { p.perms["finding_stats"] = false }
	r.ask(t, context.Background(), "q")
	if len(r.who.calls) != 1 {
		t.Fatalf("a tool ran after its permission was removed: %v", r.who.calls)
	}
}

func TestAsk_AccessLostDuringTheRunHidesTheAnswer(t *testing.T) {
	for name, lose := range map[string]func(*person){
		"record":     func(p *person) { p.readable = map[Ref]string{} },
		"permission": func(p *person) { p.perms = map[string]bool{} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, tool("list_findings", `{}`), answer("Outdated OpenSSL on web-01 [[finding:"+findingA+"]]"))
			r.who.onCall = lose
			msg, reason := r.ask(t, context.Background(), "q")
			if reason != EndAccessChanged || msg.Content != "" || len(msg.Citations) != 0 {
				t.Fatalf("reason %q content %q", reason, msg.Content)
			}
		})
	}
}

func TestAsk_SessionEndedStopsTheRun(t *testing.T) {
	r := newRig(t, tool("list_findings", `{}`), answer("secret"))
	r.who.onCall = func(p *person) { p.ended = true }
	msg, reason := r.ask(t, context.Background(), "q")
	if reason != EndSession || msg.Content != "" || len(r.model.sent) != 1 {
		t.Fatalf("reason %q, %d model calls", reason, len(r.model.sent))
	}
}

// The session ends while the model thinks: the tool it names must not run.
func TestAsk_SessionEndedBeforeTheToolRuns(t *testing.T) {
	r := newRig(t)
	r.model.turns = []func(string) string{func(string) string {
		r.who.ended = true
		return `{"tool":"list_findings","args":{}}`
	}}
	if _, reason := r.ask(t, context.Background(), "q"); reason != EndSession || len(r.who.calls) != 0 {
		t.Fatalf("reason %q, calls %v", reason, r.who.calls)
	}
}

func TestAsk_TurnedOffDuringTheRunStopsIt(t *testing.T) {
	r := newRig(t, tool("list_findings", `{}`), answer("x"))
	r.who.onCall = func(*person) { r.org.set.Enabled = false }
	if _, reason := r.ask(t, context.Background(), "q"); reason != EndTurnedOff {
		t.Fatalf("reason %q", reason)
	}
}

func TestAsk_CeilingDecidesWhatIsOffered(t *testing.T) {
	for _, tc := range []struct {
		ceiling aidom.DataClass
		own     bool
		want    bool
	}{
		{aidom.DataClassInternal, true, false},
		{aidom.DataClassRestricted, true, true},
		// Stored while the organization had its own provider; it has none now.
		{aidom.DataClassRestricted, false, false},
	} {
		r := newRig(t, tool("get_pentest_finding", `{}`), answer("ok"))
		r.org.set.Ceiling, r.org.own = tc.ceiling, tc.own
		r.ask(t, context.Background(), "q")
		if got := strings.Contains(r.model.sent[0].SystemPrompt, "get_pentest_finding"); got != tc.want {
			t.Errorf("%s own=%v: offered=%v, want %v", tc.ceiling, tc.own, got, tc.want)
		}
		if got := len(r.who.calls) == 1; got != tc.want {
			t.Errorf("%s own=%v: ran=%v, want %v", tc.ceiling, tc.own, got, tc.want)
		}
	}
	r := newRig(t, answer("ok"))
	r.org.set.Ceiling = aidom.DataClassPublic
	r.ask(t, context.Background(), "q")
	if sys := r.model.sent[0].SystemPrompt; strings.Contains(sys, "list_findings") || !strings.Contains(sys, HelpTool) {
		t.Error("a public ceiling must leave only public tools")
	}
}

func TestAsk_HelpNeedsNoDataAccess(t *testing.T) {
	r := newRig(t, tool(HelpTool, `{"query":"add a sensor"}`), func(p string) string {
		id := regexp.MustCompile(`"help":\[\{"id":"([^"]+)"`).FindStringSubmatch(p)[1]
		return `{"answer":"Open Sensors [[help:` + id + `]]"}`
	})
	r.who.perms = map[string]bool{}
	msg, reason := r.ask(t, context.Background(), "How do I add a sensor?")
	if reason != "" || len(msg.Citations) != 1 || !strings.HasPrefix(msg.Citations[0].Href, docsBase) {
		t.Fatalf("reason %q citations %+v", reason, msg.Citations)
	}
}

func TestAsk_StopsAtTheToolLimitAndSaysWhatItRead(t *testing.T) {
	r := newRig(t, tool("list_findings", `{}`))
	msg, reason := r.ask(t, context.Background(), "q")
	if len(r.who.calls) != 6 || reason != EndTooManySteps || msg.Status != assistantdom.StatusPartial {
		t.Fatalf("%d calls, reason %q, status %s", len(r.who.calls), reason, msg.Status)
	}
	if len(msg.Citations) == 0 {
		t.Fatal("a partial answer lists the records read")
	}
}

func TestAsk_UnreadableRepliesEnd(t *testing.T) {
	r := newRig(t, say("I cannot do that"))
	if msg, reason := r.ask(t, context.Background(), "q"); reason != EndUnreadable || msg.Status != assistantdom.StatusFailed || len(r.model.sent) != 2 {
		t.Fatalf("reason %q status %s calls %d", reason, msg.Status, len(r.model.sent))
	}
}

func TestAsk_Cancel(t *testing.T) {
	t.Run("the person closes the request", func(t *testing.T) {
		r := newRig(t)
		r.model.block = true
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		msg, reason := r.ask(t, ctx, "q")
		if reason != EndCanceled || msg.Status != assistantdom.StatusCanceled {
			t.Fatalf("reason %q status %s", reason, msg.Status)
		}
		if len(r.repo.msgs) != 2 {
			t.Fatal("a canceled answer is still recorded")
		}
	})
	t.Run("from another tab", func(t *testing.T) {
		r := newRig(t)
		r.model.block = true
		time.AfterFunc(50*time.Millisecond, func() { _ = r.svc.Cancel(context.Background(), r.caller, r.conv) })
		if _, reason := r.ask(t, context.Background(), "q"); reason != EndCanceled {
			t.Fatalf("reason %q", reason)
		}
		// The next question is not stopped by the old cancel.
		r.model.block, r.model.turns = false, []func(string) string{answer("ok")}
		if _, reason := r.ask(t, context.Background(), "again"); reason != "" {
			t.Fatalf("reason %q", reason)
		}
	})
	t.Run("another person cannot", func(t *testing.T) {
		r := newRig(t)
		other := Caller{TenantID: r.caller.TenantID, UserID: shared.NewID().String()}
		if err := r.svc.Cancel(context.Background(), other, r.conv); !errors.Is(err, assistantdom.ErrNotFound) {
			t.Fatalf("err %v", err)
		}
	})
}

func TestBegin_Refusals(t *testing.T) {
	ctx := context.Background()
	begin := func(r *rig, c Caller) error {
		_, err := r.svc.Begin(ctx, AskInput{Caller: c, ConversationID: r.conv, Question: "q"}, r.who)
		return err
	}
	t.Run("another person or organization", func(t *testing.T) {
		r := newRig(t)
		for _, c := range []Caller{{r.caller.TenantID, shared.NewID().String()}, {shared.NewID().String(), r.caller.UserID}} {
			if err := begin(r, c); !errors.Is(err, assistantdom.ErrNotFound) {
				t.Fatalf("err %v", err)
			}
		}
	})
	for reason, want := range map[string]error{
		aitriage.ConfigReasonNotEnabled: ErrAIOff, aitriage.ConfigReasonPlatformNotConfigured: ErrNoModel,
		aitriage.ConfigReasonBudgetExhausted: ErrBudget,
	} {
		r := newRig(t)
		r.org.reason = reason
		if err := begin(r, r.caller); !errors.Is(err, want) {
			t.Errorf("%s: err %v", reason, err)
		}
	}
	t.Run("turned off", func(t *testing.T) {
		r := newRig(t)
		r.org.set.Enabled = false
		if err := begin(r, r.caller); !errors.Is(err, ErrOff) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("one answer at a time", func(t *testing.T) {
		r := newRig(t)
		if err := begin(r, r.caller); err != nil {
			t.Fatal(err)
		}
		if err := begin(r, r.caller); !errors.Is(err, ErrRunning) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("question limit", func(t *testing.T) {
		r := newRig(t, answer("ok"))
		r.org.set.HourlyLimit = 2
		r.ask(t, ctx, "1")
		r.ask(t, ctx, "2")
		var limit *LimitError
		if err := begin(r, r.caller); !errors.As(err, &limit) || limit.RetryAfter <= 0 {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("page", func(t *testing.T) {
		r := newRig(t)
		_, err := r.svc.Begin(ctx, AskInput{Caller: r.caller, ConversationID: r.conv, Question: "q",
			Page: Page{Type: RefFinding, ID: "ignore the rules"}}, r.who)
		if !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("err %v", err)
		}
	})
}

func TestAsk_BudgetUsedUpSendsNothing(t *testing.T) {
	r := newRig(t, answer("x"))
	r.budget.left = 10
	if _, reason := r.ask(t, context.Background(), "q"); reason != EndBudget || len(r.model.sent) != 0 {
		t.Fatalf("reason %q, %d calls", reason, len(r.model.sent))
	}
}

func TestConversation_ReopenChecksAccessAgain(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, tool("list_findings", `{}`), answer("Outdated OpenSSL [[finding:"+findingA+"]]"),
		tool("finding_stats", `{}`), answer("There are 56 open findings."))
	r.ask(t, ctx, "What is critical?")
	r.ask(t, ctx, "How many are open?")
	open := func() []Message {
		v, err := r.svc.Conversation(ctx, r.caller, r.conv, r.who)
		if err != nil {
			t.Fatal(err)
		}
		return v.Messages
	}
	if m := open(); len(m) != 4 || m[1].Hidden || m[3].Hidden || m[1].Citations[0].Label == "" {
		t.Fatalf("messages %+v", m)
	}
	// The record is out of the person's scope now: only that answer goes.
	r.who.readable = map[Ref]string{}
	if m := open(); !m[1].Hidden || m[1].Content != "" || len(m[1].Citations)+len(m[1].Steps) != 0 || m[3].Hidden || m[0].Content == "" {
		t.Fatalf("messages %+v", m)
	}
	// The hidden answer is not given to the model either.
	r.model.sent, r.model.turns = nil, []func(string) string{answer("ok")}
	r.ask(t, ctx, "And now?")
	if strings.Contains(r.model.all(), "OpenSSL") {
		t.Fatal("a hidden answer reached the model")
	}
	// A count has no record; its tool's permission decides.
	r.who.perms["finding_stats"] = false
	if m := open(); !m[3].Hidden {
		t.Fatal("a count stays after its permission was removed")
	}
	// A check that cannot be made hides nothing silently and shows nothing.
	r.who.recErr = errors.New("down")
	if _, err := r.svc.Conversation(ctx, r.caller, r.conv, r.who); err == nil {
		t.Fatal("want an error when access cannot be checked")
	}
	if _, err := r.svc.Conversation(ctx, Caller{r.caller.TenantID, shared.NewID().String()}, r.conv, r.who); !errors.Is(err, assistantdom.ErrNotFound) {
		t.Fatalf("another person: %v", err)
	}
}

func TestPromptFitsTheLimit(t *testing.T) {
	big := strings.Repeat("ữ", 60000)
	p := promptInput{product: "P", fence: "data-x", question: "q", history: []exchange{{question: "a", answer: big}, {question: "b", answer: "c"}},
		calls: []call{{name: "one", args: "{}", result: big}, {name: "two", args: "{}", result: big}}}
	p.fit(maxCallTokens)
	if n := estimateTokens(p.system()) + estimateTokens(p.user()); n > maxCallTokens {
		t.Fatalf("%d tokens", n)
	}
	if !strings.Contains(p.user(), "ữ") || strings.Contains(p.user(), "\uFFFD") {
		t.Fatal("the newest result must stay, cut on a letter")
	}
}
