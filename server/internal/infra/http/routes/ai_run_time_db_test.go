package routes

// How long a run a person asked for may take, and what is left when that person
// does not wait for it (docs/architecture/ai-analysis.md). The route runs as
// registered, behind the server's request time limit.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// slowModel answers after a time. Given up before, it says what the question
// cost, like the real providers do.
type slowModel struct {
	aiScriptedModel
	takes time.Duration
	asked chan struct{}
	limit atomic.Int64
}

func (m *slowModel) Complete(ctx context.Context, req llm.CompletionRequest) (*llm.CompletionResponse, error) {
	if d, ok := ctx.Deadline(); ok {
		m.limit.Store(int64(time.Until(d)))
	}
	m.asked <- struct{}{}
	select {
	case <-time.After(m.takes):
		return m.aiScriptedModel.Complete(ctx, req)
	case <-ctx.Done():
		return &llm.CompletionResponse{PromptTokens: 100, TotalTokens: 100, UsageEstimated: true}, llm.ErrContextCanceled
	}
}

// ctxTokens counts like the database does: not for a request that is over.
type ctxTokens struct{ used atomic.Int64 }

func (*ctxTokens) Check(context.Context, shared.ID, tenant.AIPayer, int, bool) error { return nil }

func (c *ctxTokens) Record(ctx context.Context, _ shared.ID, _ tenant.AIPayer, tokens int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.used.Add(int64(tokens))
	return nil
}

func TestAIRun_OutlivesTheRequestLimit_DB(t *testing.T) {
	const requestLimit = 300 * time.Millisecond
	h := newAIExecHarness(t)
	noTenantMiddlewares(t)
	model := &slowModel{takes: 4 * requestLimit, asked: make(chan struct{}, 4)}
	model.reply = `{"suggestions":[{"kind":"summary","payload":{"text":"Upgrade TLS first."},"confidence":0.9,"evidence":[{"ref":"bundle:finding.title"}]}]}`
	h.useModel(model)
	tokens := &ctxTokens{}
	h.executor.SetBudget(tokens)
	a := h.aiAgent("suggest")

	owner, err := userdom.NewLocalUserWithID(shared.MustIDFromString(h.owner.id), "owner@example.com", "An")
	if err != nil {
		t.Fatal(err)
	}
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, h.owner.id)
			ctx = context.WithValue(ctx, middleware.LocalUserKey, owner)
			ctx = context.WithValue(ctx, middleware.TenantIDKey, h.org)
			ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
			ctx = context.WithValue(ctx, middleware.PermissionsKey,
				[]string{permission.FindingsRead.String(), permission.AITriageTrigger.String()})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	ai := handler.NewAIAnalysisHandler(h.aiAgents, logger.NewNop())
	ai.SetExecutor(h.executor)
	router := infrahttp.NewChiRouter()
	letEverybodyUseAI(t)
	registerAIAnalysisRoutes(router, ai, auth, nil, func(next http.Handler) http.Handler { return next }, nil)
	server := middleware.TimeoutWithStreams(requestLimit, handler.StreamTimeout, logger.NewNop())(
		router.(interface{ Handler() http.Handler }).Handler())
	ask := func(ctx context.Context, finding string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/findings/"+finding+"/ai/analyze",
			strings.NewReader(`{"kind":"triage.v1","ai_agent_id":"`+a.ID.String()+`"}`))
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		return rec
	}
	// ended waits for the finding's run to end, and gives its state.
	ended := func(finding string) (status string, used int64) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if err := h.db.QueryRowContext(context.Background(), `SELECT status, COALESCE(tokens_in, 0) + COALESCE(tokens_out, 0) FROM ai_runs WHERE subject_id = $1`, finding).Scan(&status, &used); err != nil {
				t.Fatal(err)
			}
			if !aidom.RunStatus(status).IsLive() || time.Now().After(end) {
				return status, used
			}
		}
	}

	t.Run("a model slower than the request limit", func(t *testing.T) {
		tokens.used.Store(0)
		f := h.findingFor(a, "medium")
		rec := ask(context.Background(), f)
		if len(model.asked) == 0 {
			t.Fatalf("the model was not asked: %d %s", rec.Code, rec.Body)
		}
		<-model.asked
		if status, used := ended(f); status != string(aidom.RunCompleted) || used != 120 {
			t.Errorf("the run ended %s with %d tokens, want completed with 120", status, used)
		}
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"completed"`) {
			t.Errorf("answered %d %s, want the completed run", rec.Code, rec.Body)
		}
		if n := tokens.used.Load(); n != 120 {
			t.Errorf("%d tokens counted, want 120", n)
		}
		// The connection chose no time of its own: the run's 150 seconds hold.
		if left := time.Duration(model.limit.Load()); left > 150*time.Second || left < 140*time.Second {
			t.Errorf("the model had %s for its answer, want 150 seconds", left)
		}
	})

	t.Run("the person leaves while the model answers", func(t *testing.T) {
		tokens.used.Store(0)
		f := h.findingFor(a, "medium")
		ctx, leave := context.WithCancel(context.Background())
		defer leave()
		go func() {
			<-model.asked
			leave()
		}()
		ask(ctx, f)
		if status, used := ended(f); status != string(aidom.RunCompleted) || used != 120 {
			t.Errorf("the run ended %s with %d tokens, want completed with 120", status, used)
		}
		if n := tokens.used.Load(); n != 120 {
			t.Errorf("%d tokens counted, want 120", n)
		}
		var comments int
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM finding_comments WHERE finding_id = $1`, f).Scan(&comments); err != nil || comments != 1 {
			t.Errorf("%d comments of the AI agent (%v), want the one that was paid for", comments, err)
		}
	})
}
