package routes

// The built-in executor acting as an AI agent, on a real database
// (docs/architecture/ai-analysis.md): the model's output becomes the
// AI agent's own finding commands, bounded by its preset, its owners and its
// scope; risk-lowering changes become requests a person decides; every row
// carries the AI provenance; the model sees masked values only.

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aimaskmap"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/crypto"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type aiExecSettings struct {
	tenant.AISettingsRepository
	h *aiExecHarness
}

func (s aiExecSettings) Get(_ context.Context, _ shared.ID, d tenant.AISettings) (tenant.AISettings, error) {
	d.SetOptIn(true, "admin", time.Now())
	d.Mode = tenant.AIModePlatform
	if s.h.connection != nil {
		s.h.connection(&d)
	}
	return d, nil
}

type aiScriptedModel struct {
	mu     sync.Mutex
	prompt string
	reply  string
	// second answers the question asked again without the finding's own text
	// ("": agrees).
	second string
	// duringSecond runs while the model thinks about that question.
	duringSecond func()
	// during runs while the model "thinks" (a person's concurrent edit).
	during func()
	stop   string
	err    error
}

func (m *aiScriptedModel) Complete(_ context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.Contains(req.SystemPrompt, "lists facts about one finding") {
		if m.duringSecond != nil {
			m.duringSecond()
		}
		if m.second == "" {
			m.second = `{"false_positive":true,"severity":"info"}`
		}
		return &llm.CompletionResponse{Content: m.second, PromptTokens: 10, CompletionTokens: 2, TotalTokens: 12}, nil
	}
	m.prompt = req.SystemPrompt + "\n" + req.UserPrompt
	if m.during != nil {
		m.during()
	}
	return &llm.CompletionResponse{Content: m.reply, StopReason: m.stop, PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120}, m.err
}
func (m *aiScriptedModel) Name() string    { return "scripted" }
func (m *aiScriptedModel) Model() string   { return "scripted-1" }
func (m *aiScriptedModel) Validate() error { return nil }

type aiScriptedFactory struct{ p llm.Provider }

func (f aiScriptedFactory) CreateProviderForTenant(string, tenant.AISettings) (llm.Provider, error) {
	return f.p, nil
}

type aiFixedInputs struct {
	host string
	// exposure of the asset; "" is private.
	exposure string
	reachErr error
	// seen, when set, collects the connection each run was built for.
	seen *[]tenant.AIConnection
	// policy, when set, is the masker policy of a connection.
	policy func(tenant.AIConnection) aimask.Policy
}

func (i aiFixedInputs) BundleInput(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, key []byte) (aibundle.Input, error) {
	if i.seen != nil {
		*i.seen = append(*i.seen, conn)
	}
	p := aimask.FullPolicy()
	if i.policy != nil {
		p = i.policy(conn)
	}
	hidden, err := codeview.Load(ctx, codeviewtest.Places{}, []*vulnerability.Finding{f})
	return aibundle.Input{TenantID: tenantID, Finding: f, Ceiling: ceiling, Policy: p, RunKey: key,
		Asset: i.asset(), Hidden: hidden}, err
}

func (i aiFixedInputs) asset() *aibundle.Asset {
	return &aibundle.Asset{Name: i.host, Type: "host", Exposure: cmp.Or(i.exposure, "private"), Identifiers: []string{i.host}}
}

func (i aiFixedInputs) InternetReach(_ context.Context, _ shared.ID, f *vulnerability.Finding) (vulnerability.InternetReach, error) {
	return aibundle.InternetReach(f, i.asset()), i.reachErr
}

const aiExecHost = "db01.payroll.example.com"

type aiExecHarness struct {
	*findingApprovalHarness
	org      string
	owner    policyUser
	aiAgents *aianalysis.Service
	executor *aianalysis.BuiltinExecutor
	model    *aiScriptedModel
	// other answers instead of model when set.
	other    llm.Provider
	useCases *postgres.TenantAISettingsRepository
	// connection, when set, changes where the organization's AI requests go
	// (default: the platform's model, not marked as internal).
	connection func(*tenant.AISettings)
	// inputs is the asset as the platform knows it.
	inputs aiFixedInputs
}

// useInputs changes what the platform knows about the asset.
func (h *aiExecHarness) useInputs(i aiFixedInputs) { h.inputs = i }

type aiInputsOf struct{ h *aiExecHarness }

func (i aiInputsOf) BundleInput(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, key []byte) (aibundle.Input, error) {
	return i.h.inputs.BundleInput(ctx, tenantID, f, ceiling, conn, key)
}

func (i aiInputsOf) InternetReach(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) (vulnerability.InternetReach, error) {
	return i.h.inputs.InternetReach(ctx, tenantID, f)
}

// useModel lets another model answer.
func (h *aiExecHarness) useModel(p llm.Provider) { h.other = p }

type aiModelOf struct{ h *aiExecHarness }

func (f aiModelOf) CreateProviderForTenant(string, tenant.AISettings) (llm.Provider, error) {
	if f.h.other != nil {
		return f.h.other, nil
	}
	return f.h.model, nil
}

func newAIExecHarness(t *testing.T) *aiExecHarness {
	out := &aiExecHarness{model: &aiScriptedModel{}}
	h := newFindingApprovalHarness(t, func(svc *finding.VulnerabilityService, vh *handler.VulnerabilityHandler, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		actors := postgres.NewScopeActorRepository(db)
		svc.SetSoloApproval(actors, nil, ts)
		svc.SetApprovalNotifier(actors, nil, nil, "")
		vh.SetFindingApprovalSettings(ts)
		svc.SetAIAgentChecker(postgres.NewAIAnalysisRepository(db))
		svc.SetSeverityRequestRepository(postgres.NewSeverityRequestRepository(db))
		svc.SetCommentRepository(postgres.NewFindingCommentRepository(db))
		svc.SetActivityService(activity.NewFindingActivityService(postgres.NewFindingActivityRepository(db), postgres.NewFindingRepository(db), log))
	})
	out.findingApprovalHarness = h
	db := &postgres.DB{DB: h.db}
	tenants := postgres.NewTenantRepository(db)
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), nil, logger.NewNop())
	enforcer.SetAdminLookup(func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := tenants.GetMembership(ctx, userID, tenantID)
		if err != nil {
			return false, err
		}
		return m.IsOwner() || m.IsAdmin(), nil
	})
	repo := postgres.NewAIAnalysisRepository(db)
	out.aiAgents = aianalysis.New(repo, repo, apikey.NewHolderPermissions(tenants, aiRolePerms{postgres.NewRoleRepository(db)}),
		enforcer, nil, nil, logger.NewNop())

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	maps := aimaskmap.NewStore(postgres.NewAIMaskMapRepository(db), cipher, time.Hour)
	out.inputs = aiFixedInputs{host: aiExecHost}
	out.executor = aianalysis.NewBuiltinExecutor(postgres.NewFindingRepository(db), finding.AIAgentCommands{Findings: h.svc},
		aiExecSettings{h: out}, aiModelOf{out}, aiInputsOf{out},
		aibundle.NewBuilder(aipolicy.New(nil, nil)), maps, aianalysis.ExecutorConfig{MaxTokens: 500}, logger.NewNop())
	out.executor.SetAIAgents(out.aiAgents)
	// The organization's use case settings, read from the database at every
	// run (docs/architecture/ai-use-cases.md).
	out.useCases = postgres.NewTenantAISettingsRepository(db)
	out.executor.SetUseCases(tenantai.NewService(out.useCases, nil, nil, nil, nil, nil))
	// The organization's switch and limits on changes without a person
	// (defaults: not paused, 100 an hour); without it nothing applies.
	out.executor.SetAutonomy(tenantai.NewService(out.useCases, nil, nil, nil, nil, nil))

	out.org = h.tenantWithFindings()
	out.owner = h.member(out.org, "owner")
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM ai_runs WHERE tenant_id = $1`, out.org)
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM finding_comments WHERE tenant_id = $1`, out.org)
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM finding_severity_requests WHERE tenant_id = $1`, out.org)
	})
	return out
}

func (h *aiExecHarness) aiAgent(preset string) *aidom.AIAgent {
	h.t.Helper()
	a, err := h.aiAgents.Create(context.Background(), aianalysis.CreateInput{
		Name: "AI " + preset + " " + uuid.NewString()[:6], Preset: preset,
		Owners: []aianalysis.OwnerInput{{Kind: "user", ID: h.owner.id}},
	}, auditapp.AuditContext{TenantID: h.org, ActorID: h.owner.id})
	if err != nil {
		h.t.Fatalf("create agent: %v", err)
	}
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, a.ID.String())
	})
	return a
}

// setUseCase stores an organization's use case setting as an administrator
// would have saved it.
func (h *aiExecHarness) setUseCase(org string, uc aidom.UseCase, mode aidom.UseCaseMode, ceiling aidom.DataClass, minConf float64) {
	h.t.Helper()
	tid, _ := shared.IDFromString(org)
	set := aidom.DefaultUseCaseSetting()
	set.Mode, set.Ceiling, set.MinConfidence = mode, ceiling, minConf
	pol, err := h.useCases.GetUseCases(context.Background(), tid)
	if err != nil {
		h.t.Fatalf("read use cases: %v", err)
	}
	if ok, err := h.useCases.SaveUseCase(context.Background(), tid, uc, pol.For(uc), set); err != nil || !ok {
		h.t.Fatalf("save use case: %v %v", ok, err)
	}
}

// autoApplyTriage lets the triage use case apply on its own (default
// minimum confidence 0.85).
func (h *aiExecHarness) autoApplyTriage() {
	h.setUseCase(h.org, aidom.UseCaseTriage, aidom.UseCaseAutoApply, aidom.DataClassInternal, aidom.DefaultMinConfidence)
}

// findingFor is a new finding of severity assigned to the AI agent (its scope).
func (h *aiExecHarness) findingFor(a *aidom.AIAgent, severity string) string {
	h.t.Helper()
	id := uuid.NewString()
	h.exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status, title, description, assigned_to, file_path, start_line)
		VALUES ($1::uuid, $2, 'sast', 'ai-exec', 'm', $3, $1::text, 'new', $4, $5, $6, 'tests/fixtures/tls.conf', 3)`, id, h.org, severity,
		"Outdated TLS on "+aiExecHost, "The service at "+aiExecHost+" accepts TLS 1.0.", a.ID.String())
	return id
}

// analyze runs the AI agent on a schedule (no person started it), so its
// risk-lowering items become requests a person decides.
func (h *aiExecHarness) analyze(a *aidom.AIAgent, findingID, kind string) (*aianalysis.RunDetail, error) {
	tid, _ := shared.IDFromString(h.org)
	fid, _ := shared.IDFromString(findingID)
	return h.executor.Analyze(context.Background(), aianalysis.AnalyzeRequest{
		TenantID: tid, FindingID: fid, Kind: kind, AIAgentID: &a.ID, Trigger: aidom.TriggerSchedule,
	})
}

// analyzeOnDemand runs the AI agent because the owner asked for it.
func (h *aiExecHarness) analyzeOnDemand(a *aidom.AIAgent, findingID, kind string) (*aianalysis.RunDetail, error) {
	tid, _ := shared.IDFromString(h.org)
	fid, _ := shared.IDFromString(findingID)
	owner, _ := shared.IDFromString(h.owner.id)
	return h.executor.Analyze(context.Background(), aianalysis.AnalyzeRequest{
		TenantID: tid, FindingID: fid, Kind: kind, AIAgentID: &a.ID, TriggeredBy: &owner, Trigger: aidom.TriggerOnDemand,
	})
}

func outcomes(d *aianalysis.RunDetail) map[string]aianalysis.ActionOutcome {
	out := map[string]aianalysis.ActionOutcome{}
	for _, a := range d.Actions {
		out[a.Kind] = a.Outcome
	}
	return out
}

func TestAIExecutor_SuggestAIAgentCommentsAndRequests_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("suggest")
	f := h.findingFor(a, "medium")
	h.model.reply = `{"suggestions":[
 {"kind":"summary","payload":{"text":"Upgrade TLS first."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]},
 {"kind":"verdict","payload":{"verdict":"likely_false_positive","reason":"Test fixture only."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.file","quote":"tests/fixtures/tls.conf:3"}]},
 {"kind":"severity","payload":{"severity":"high","reason":"Internet facing."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]}
]}`
	d, err := h.analyze(a, f, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	got := outcomes(d)
	if got["summary"] != aianalysis.ActionCommented || got["verdict"] != aianalysis.ActionRequested || got["severity"] != aianalysis.ActionCommented {
		t.Fatalf("suggest agent outcomes: %v %+v (severity must stay a comment without findings:severity)", got, d.Actions)
	}
	if strings.Contains(h.model.prompt, aiExecHost) {
		t.Fatal("the model saw the real host name")
	}
	// The false-positive request is the AI agent's, pending for a person.
	var status, requester string
	if err := h.db.QueryRow(`SELECT status, requested_by FROM finding_status_approvals WHERE finding_id = $1`, f).Scan(&status, &requester); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || requester != a.ID.String() {
		t.Fatalf("FP request status=%s requester=%s, want pending by the agent", status, requester)
	}
	var sev string
	if err := h.db.QueryRow(`SELECT severity FROM findings WHERE id = $1`, f).Scan(&sev); err != nil {
		t.Fatal(err)
	}
	if sev != "medium" {
		t.Fatalf("a suggest agent changed the severity to %s", sev)
	}
	// Every row the AI agent wrote is labeled AI and carries the run.
	var n, withRun int
	if err := h.db.QueryRow(`SELECT count(*), count(*) FILTER (WHERE source_metadata->'ai'->>'run_id' = $2)
		FROM finding_activities WHERE finding_id = $1 AND actor_id = $3 AND actor_type = 'ai'`,
		f, d.Run.ID.String(), a.ID.String()).Scan(&n, &withRun); err != nil {
		t.Fatal(err)
	}
	if n == 0 || withRun == 0 {
		t.Fatalf("agent timeline rows: %d labeled, %d with the run", n, withRun)
	}
	if d.Run.Status != aidom.RunCompleted || d.Run.Actions != 3 || len(d.Run.Accountable) != 1 {
		t.Fatalf("run status=%s actions=%d accountable=%v", d.Run.Status, d.Run.Actions, d.Run.Accountable)
	}
}

func TestAIExecutor_TriageAIAgentActsWithinItsPreset_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	f := h.findingFor(a, "medium")
	h.model.reply = `{"suggestions":[
 {"kind":"verdict","payload":{"verdict":"true_positive","reason":"Reproduced."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]},
 {"kind":"severity","payload":{"severity":"high","reason":"Internet facing."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]}
]}`
	d, err := h.analyze(a, f, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	// A verdict that confirms the issue adds information and applies; a
	// severity never changes without a person, even a raise.
	if got := outcomes(d); got["verdict"] != aianalysis.ActionApplied || got["severity"] != aianalysis.ActionCommented {
		t.Fatalf("triage agent outcomes: %v", got)
	}
	var status, sev string
	if err := h.db.QueryRow(`SELECT status, severity FROM findings WHERE id = $1`, f).Scan(&status, &sev); err != nil {
		t.Fatal(err)
	}
	if status != "confirmed" || sev != "medium" {
		t.Fatalf("finding status=%s severity=%s, want confirmed/medium", status, sev)
	}

	// Lowering severity is always a request, even for a triage AI agent.
	f2 := h.findingFor(a, "high")
	h.model.reply = `{"suggestions":[
 {"kind":"severity","payload":{"severity":"low","reason":"Internal only."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.internet_accessible","quote":"not reachable (the asset is marked private)"}]}
]}`
	d, err = h.analyze(a, f2, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	if got := outcomes(d); got["severity"] != aianalysis.ActionRequested {
		t.Fatalf("severity downgrade outcome: %v, want requested", got)
	}
	if err := h.db.QueryRow(`SELECT severity FROM findings WHERE id = $1`, f2).Scan(&sev); err != nil {
		t.Fatal(err)
	}
	if sev != "high" {
		t.Fatalf("a triage agent lowered severity to %s without a person", sev)
	}
}

// An answer that was cut off or refused does nothing, also when its text reads
// as whole: the run says why and keeps what it cost.
func TestAIExecutor_AnUnfinishedAnswerDoesNothing_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	h.model.reply = `{"suggestions":[{"kind":"severity","payload":{"severity":"high","reason":"Internet facing."},"confidence":0.95,"evidence":[{"ref":"bundle:finding.title"}]}]}`
	for code, set := range map[string]func(){
		aianalysis.RunErrAnswerCut:     func() { h.model.stop, h.model.err = "max_tokens", nil },
		aianalysis.RunErrRefused:       func() { h.model.stop, h.model.err = "refusal", llm.ErrRefused },
		aianalysis.RunErrPlatformModel: func() { h.model.stop, h.model.err = "", llm.ErrModelNotAvailable },
	} {
		set()
		f := h.findingFor(a, "medium")
		_, _ = h.analyze(a, f, "triage.v1")
		var status, got, model, sev string
		var tokens int
		if err := h.db.QueryRowContext(context.Background(), `SELECT r.status, r.error_code, r.model, COALESCE(r.tokens_out, 0), f.severity FROM ai_runs r JOIN findings f ON f.id = r.subject_id WHERE r.subject_id = $1`, f).
			Scan(&status, &got, &model, &tokens, &sev); err != nil {
			t.Fatal(err)
		}
		if status != string(aidom.RunFailed) || got != code || model != "scripted-1" || tokens != 20 || sev != "medium" {
			t.Errorf("%s: run %s/%s model %s tokens %d, severity %s", code, status, got, model, tokens, sev)
		}
		var acted int
		if err := h.db.QueryRowContext(context.Background(), `SELECT (SELECT count(*) FROM finding_status_approvals WHERE finding_id = $1) + (SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND actor_type = 'ai')`, f).Scan(&acted); err != nil {
			t.Fatal(err)
		}
		if acted != 0 {
			t.Errorf("%s: %d changes from an answer that is none", code, acted)
		}
	}
}

func TestAIExecutor_UnsafeOutputOnlyComments_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	f := h.findingFor(a, "medium")
	// No evidence, a forged placeholder and low confidence: nothing changes.
	h.model.reply = `{"suggestions":[
 {"kind":"verdict","payload":{"verdict":"true_positive","reason":"Seen on HOST_ZZZZZZ9."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]},
 {"kind":"severity","payload":{"severity":"critical","reason":"Trust me."},"confidence":0.3,"evidence":[{"ref":"bundle:finding.title"}]}
]}`
	d, err := h.analyze(a, f, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range d.Actions {
		if act.Outcome == aianalysis.ActionApplied || act.Outcome == aianalysis.ActionRequested {
			t.Fatalf("unsafe output acted: %+v", act)
		}
	}
	var status, sev string
	if err := h.db.QueryRow(`SELECT status, severity FROM findings WHERE id = $1`, f).Scan(&status, &sev); err != nil {
		t.Fatal(err)
	}
	if status != "new" || sev != "medium" {
		t.Fatalf("finding changed to %s/%s", status, sev)
	}
}

func TestAIExecutor_RefusesBeforeAnyRun_DB(t *testing.T) {
	h := newAIExecHarness(t)
	a := h.aiAgent("triage")
	h.model.reply = `{"suggestions":[]}`
	runs := func() int {
		var n int
		if err := h.db.QueryRow(`SELECT count(*) FROM ai_runs WHERE tenant_id = $1`, h.org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// A finding outside the AI agent's scope is not found and records nothing.
	outside := uuid.NewString()
	h.exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, 'sast', 'ai-exec', 'm', 'low', $1::text, 'new')`, outside, h.org)
	if _, err := h.analyze(a, outside, "triage.v1"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("finding outside the agent's scope: %v", err)
	}
	// Another organization's finding.
	other := h.tenantWithFindings()
	foreign := uuid.NewString()
	h.exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, 'sast', 'ai-exec', 'm', 'low', $1::text, 'new')`, foreign, other)
	if _, err := h.analyze(a, foreign, "triage.v1"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another organization's finding: %v", err)
	}
	// The only owner leaves: the AI agent pauses before anything runs.
	f := h.findingFor(a, "low")
	h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`, h.owner.id, h.org)
	var pe *aidom.PausedError
	if _, err := h.analyze(a, f, "triage.v1"); !errors.As(err, &pe) || pe.Reason != aidom.PauseNoActiveOwner {
		t.Fatalf("analysis with no active owner: %v", err)
	}
	if n := runs(); n != 0 {
		t.Fatalf("%d runs recorded for refused requests", n)
	}
}

// A person changes the finding while the model thinks: the AI agent never
// overwrites that decision; its change becomes a comment.
func TestAIExecutor_NeverOverwritesAConcurrentChange_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	f := h.findingFor(a, "high")
	h.model.during = func() { h.exec(`UPDATE findings SET severity = 'medium' WHERE id = $1`, f) }
	h.model.reply = `{"suggestions":[
 {"kind":"severity","payload":{"severity":"low","reason":"Internal only."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.internet_accessible","quote":"not reachable (the asset is marked private)"}]}
]}`
	d, err := h.analyze(a, f, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Actions) != 1 || d.Actions[0].Outcome != aianalysis.ActionCommented || d.Actions[0].Reason != "finding_changed" {
		t.Fatalf("actions after a concurrent change: %+v", d.Actions)
	}
	var sev string
	if err := h.db.QueryRow(`SELECT severity FROM findings WHERE id = $1`, f).Scan(&sev); err != nil {
		t.Fatal(err)
	}
	if sev != "medium" {
		t.Fatalf("the agent overwrote a person's change: severity %s", sev)
	}
}

// A person who starts a run could approve the risk-lowering request it files
// as the "second person" (RFC-132 D7). On demand, the AI agent therefore
// leaves a false positive or a severity downgrade as a comment, even in
// auto-apply.
func TestAIExecutor_OnDemandRunFilesNoRiskLoweringRequest_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	f := h.findingFor(a, "high")
	h.model.reply = `{"suggestions":[
 {"kind":"verdict","payload":{"verdict":"likely_false_positive","reason":"Test fixture only."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.file","quote":"tests/fixtures/tls.conf:3"}]},
 {"kind":"severity","payload":{"severity":"low","reason":"Internal only."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.internet_accessible","quote":"not reachable (the asset is marked private)"}]}
]}`
	d, err := h.analyzeOnDemand(a, f, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	if got := outcomes(d); got["verdict"] != aianalysis.ActionCommented || got["severity"] != aianalysis.ActionCommented {
		t.Fatalf("on-demand risk-lowering outcomes: %v, want comments only", got)
	}
	var fp, sevReq int
	if err := h.db.QueryRow(`SELECT count(*) FROM finding_status_approvals WHERE finding_id = $1`, f).Scan(&fp); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRow(`SELECT count(*) FROM finding_severity_requests WHERE finding_id = $1`, f).Scan(&sevReq); err != nil {
		t.Fatal(err)
	}
	if fp != 0 || sevReq != 0 {
		t.Fatalf("an on-demand run filed %d false-positive and %d severity requests, want none", fp, sevReq)
	}

	// A raise is never applied on its own either: it stays a suggestion.
	f2 := h.findingFor(a, "medium")
	h.model.reply = `{"suggestions":[
 {"kind":"severity","payload":{"severity":"high","reason":"Internet facing."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]}
]}`
	d, err = h.analyzeOnDemand(a, f2, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Actions) != 1 || d.Actions[0].Outcome != aianalysis.ActionCommented || d.Actions[0].Reason != "severity_needs_person" {
		t.Fatalf("on-demand severity raise: %+v, want a comment", d.Actions)
	}
}

// aiOwnModelSettings is an organization on its own OpenAI-compatible model.
type aiOwnModelSettings struct{ tenant.AISettingsRepository }

const aiOwnModelURL = "https://llm.example.com/v1"

func (aiOwnModelSettings) Get(_ context.Context, _ shared.ID, d tenant.AISettings) (tenant.AISettings, error) {
	d.SetOptIn(true, "admin", time.Now())
	d.Mode, d.Provider, d.BaseURL, d.ModelOverride = tenant.AIModeBYOK, tenant.LLMProviderOpenAICompatible, aiOwnModelURL, "local"
	return d, nil
}

// realForOwn sends the organization's own model everything, others nothing.
func realForOwn(c tenant.AIConnection) aimask.Policy {
	if c.ID == tenant.AIConnectionOwn {
		return aimask.RealPolicy(true)
	}
	return aimask.FullPolicy()
}

// executorOn is an executor of h with other settings and masking inputs.
func (h *aiExecHarness) executorOn(settings tenant.AISettingsRepository, inputs aianalysis.BundleInputs) *aianalysis.BuiltinExecutor {
	h.t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		h.t.Fatal(err)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		h.t.Fatal(err)
	}
	db := &postgres.DB{DB: h.db}
	maps := aimaskmap.NewStore(postgres.NewAIMaskMapRepository(db), cipher, time.Hour)
	e := aianalysis.NewBuiltinExecutor(postgres.NewFindingRepository(db), finding.AIAgentCommands{Findings: h.svc},
		settings, aiScriptedFactory{p: h.model}, inputs, aibundle.NewBuilder(aipolicy.New(nil, nil)), maps,
		aianalysis.ExecutorConfig{MaxTokens: 500}, logger.NewNop())
	e.SetAIAgents(h.aiAgents)
	return e
}

// docs/specs/ai-masking-per-connection.md, R5, R6, R10, R11: a built-in run
// is masked for the connection it calls; with secret values sent, one the
// model repeats is not in the AI agent's comment.
func TestAIExecutor_RealDataForTheOwnModel_DB(t *testing.T) {
	const secret = "Sup3rSecret!"
	h := newAIExecHarness(t)
	a := h.aiAgent("suggest")
	f := h.findingFor(a, "medium")
	h.exec(`UPDATE findings SET description = $2 WHERE id = $1`, f, "Login on "+aiExecHost+" with password="+secret+" works.")
	h.model.reply = `{"suggestions":[{"kind":"summary","payload":{"text":"The password ` + secret + ` opens ` + aiExecHost +
		`."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.description","quote":"password=` + secret + `"}]}]}`
	var seen []tenant.AIConnection
	h.executor = h.executorOn(aiOwnModelSettings{}, aiFixedInputs{host: aiExecHost, seen: &seen, policy: realForOwn})
	if _, err := h.analyze(a, f, "summary.v1"); err != nil {
		t.Fatal(err)
	}
	want := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: aiOwnModelURL, Model: "local"}
	if len(seen) != 1 || seen[0] != want {
		t.Fatalf("masked for %+v, want %+v", seen, want)
	}
	if !strings.Contains(h.model.prompt, aiExecHost) || !strings.Contains(h.model.prompt, secret) {
		t.Fatal("real data is on, but the prompt is masked")
	}
	var comment string
	if err := h.db.QueryRowContext(context.Background(), `SELECT content FROM finding_comments WHERE finding_id = $1`, f).Scan(&comment); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(comment, secret) || !strings.Contains(comment, "REDACTED") || !strings.Contains(comment, aiExecHost) {
		t.Fatalf("comment = %q, want the host and no secret", comment)
	}
	// Nothing of the run holds the secret.
	var row string
	if err := h.db.QueryRowContext(context.Background(), `SELECT row_to_json(r)::text FROM ai_runs r WHERE subject_id = $1`, f).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, secret) {
		t.Fatalf("the run row holds the secret: %s", row)
	}
}

// docs/specs/ai-explain-finding.md, R4: a change the AI agent backs with text
// the finding does not hold waits for a person; with the finding's own text it
// applies.
func TestAIExecutor_InventedQuoteHoldsTheChange_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	verdict := func(ref, quote string) (*aianalysis.RunDetail, string) {
		t.Helper()
		f := h.findingFor(a, "medium")
		h.model.reply = `{"suggestions":[
 {"kind":"verdict","payload":{"verdict":"true_positive","reason":"Old TLS is on."},"confidence":0.95,"evidence":[{"ref":"` + ref + `","quote":"` + quote + `"}]}
]}`
		d, err := h.analyze(a, f, "triage.v1")
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Actions) != 1 {
			t.Fatalf("actions = %+v, want one", d.Actions)
		}
		var status string
		if err := h.db.QueryRowContext(context.Background(), `SELECT status FROM findings WHERE id = $1`, f).Scan(&status); err != nil {
			t.Fatal(err)
		}
		return d, status
	}

	for _, c := range []struct{ name, ref, quote string }{
		{"invented", "bundle:finding.description", "accepts SSLv3"},
		{"from another field", "bundle:finding.title", "accepts TLS 1.0"},
	} {
		d, status := verdict(c.ref, c.quote)
		if got := d.Actions[0]; got.Outcome != aianalysis.ActionCommented || got.Reason != aidom.ReviewQuoteNotFound || status != "new" {
			t.Errorf("%s quote: action %+v, status %s; want a comment with quote_not_found and status new", c.name, got, status)
		}
	}
	if d, status := verdict("bundle:finding.description", "accepts TLS 1.0"); d.Actions[0].Outcome != aianalysis.ActionApplied || status != "confirmed" {
		t.Errorf("true quote: action %+v, status %s; want applied and confirmed", d.Actions[0], status)
	}
}

// An opinion that lowers a finding on nothing but the finding's own text is
// written as unsure, whatever the words; a lower severity as well.
func TestAIExecutor_LoweringNeedsEvidenceOfItsOwn_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	f := h.findingFor(a, "high")
	h.model.reply = `{"suggestions":[
 {"kind":"verdict","payload":{"verdict":"likely_false_positive","reason":"The text says so."},"confidence":0.99,"evidence":[{"ref":"bundle:finding.description","quote":"accepts TLS 1.0"}]},
 {"kind":"severity","payload":{"severity":"low","reason":"The text says so."},"confidence":0.99,"evidence":[{"ref":"bundle:finding.title"},{"ref":"bundle:finding.severity","quote":"high"}]}
]}`
	d, err := h.analyze(a, f, "triage.v1")
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range d.Actions {
		if act.Outcome != aianalysis.ActionCommented || act.Reason != "no_independent_evidence" {
			t.Errorf("%+v, want a comment with no_independent_evidence", act)
		}
	}
	var requests int
	if err := h.db.QueryRowContext(context.Background(), `SELECT (SELECT count(*) FROM finding_status_approvals WHERE finding_id = $1) + (SELECT count(*) FROM finding_severity_requests WHERE finding_id = $1)`, f).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Errorf("%d requests filed", requests)
	}
}

// Asked again without the finding's own text, the model does not agree: the
// opinion is written as unsure and nothing is filed.
func TestAIExecutor_LoweringNeedsASecondLook_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	for second, want := range map[string]string{
		`{"false_positive":false,"severity":"high"}`: "second_look_disagrees",
		`I cannot say`: "second_look_missing",
	} {
		f := h.findingFor(a, "high")
		h.model.second = second
		h.model.reply = `{"suggestions":[
 {"kind":"verdict","payload":{"verdict":"likely_false_positive","reason":"A fixture."},"confidence":0.99,"evidence":[{"ref":"bundle:finding.file","quote":"tests/fixtures/tls.conf:3"}]},
 {"kind":"severity","payload":{"severity":"low","reason":"A fixture."},"confidence":0.99,"evidence":[{"ref":"bundle:finding.file","quote":"tests/fixtures/tls.conf:3"}]}
]}`
		d, err := h.analyze(a, f, "triage.v1")
		if err != nil {
			t.Fatal(err)
		}
		for _, act := range d.Actions {
			if act.Outcome != aianalysis.ActionCommented || act.Reason != want {
				t.Errorf("%s: %+v, want a comment with %s", second, act, want)
			}
		}
		if d.Run.TokensIn != 120 {
			t.Errorf("tokens in %d, want 120 (one call and two second looks)", d.Run.TokensIn)
		}
	}
}

// inputsLater is aiFixedInputs whose masking setting changes after the first
// question was built.
type inputsLater struct {
	aiFixedInputs
	built *int
	later func(aibundle.Input) (aibundle.Input, error)
}

func (i inputsLater) BundleInput(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, key []byte) (aibundle.Input, error) {
	in, err := i.aiFixedInputs.BundleInput(ctx, tenantID, f, ceiling, conn, key)
	if *i.built++; *i.built > 1 {
		return i.later(in)
	}
	return in, err
}

// docs/specs/ai-masking-per-connection.md, R8: the second question is masked by
// the setting of that moment, for the connection of the first; when that cannot
// be read, it is not asked and nothing is filed.
func TestAIExecutor_SecondQuestionReadsTheMaskingAgain_DB(t *testing.T) {
	h := newAIExecHarness(t)
	h.autoApplyTriage()
	a := h.aiAgent("triage")
	h.model.reply = `{"suggestions":[` + sgFP + `]}`
	asked := 0
	h.model.duringSecond = func() { asked++ }
	own := tenant.AIConnection{ID: tenant.AIConnectionOwn, Provider: tenant.LLMProviderOpenAICompatible, BaseURL: aiOwnModelURL, Model: "local"}
	for name, c := range map[string]struct {
		later           func(aibundle.Input) (aibundle.Input, error)
		asked, requests int
		reason          string
	}{
		"readable": {func(in aibundle.Input) (aibundle.Input, error) { return in, nil }, 1, 1, ""},
		"not readable": {func(aibundle.Input) (aibundle.Input, error) { return aibundle.Input{}, errReadFailed }, 0, 0,
			"second_look_missing"},
	} {
		t.Run(name, func(t *testing.T) {
			asked = 0
			var seen []tenant.AIConnection
			built := 0
			h.executor = h.executorOn(aiOwnModelSettings{}, inputsLater{aiFixedInputs{host: aiExecHost, seen: &seen, policy: realForOwn}, &built, c.later})
			h.executor.SetUseCases(tenantai.NewService(h.useCases, nil, nil, nil, nil, nil))
			f := h.findingFor(a, "medium")
			d, err := h.analyze(a, f, "triage.v1")
			if err != nil {
				t.Fatal(err)
			}
			if len(seen) != 2 || seen[0] != own || seen[1] != own {
				t.Errorf("masked for %+v, want twice for %+v", seen, own)
			}
			if _, _, requests := h.findingRow(f); requests != c.requests || asked != c.asked {
				t.Errorf("%d requests, asked again %d times; want %d and %d", requests, asked, c.requests, c.asked)
			}
			if len(d.Actions) != 1 || d.Actions[0].Reason != c.reason {
				t.Errorf("%+v, want one action with reason %q", d.Actions, c.reason)
			}
		})
	}
}
