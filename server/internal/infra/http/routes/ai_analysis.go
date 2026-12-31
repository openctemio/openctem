package routes

import (
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// registerAIAnalysisRoutes wires AI agents and their runs
// (docs/architecture/ai-analysis.md):
//
//   - reading AI agents: ai_triage:read (every member who uses AI may see who
//     the AI agents are and who answers for them);
//   - creating, deleting, changing owners, the preset or where it runs
//     (built in or on the organization's AI workers), and resuming:
//     service_accounts:manage plus a recent sign-in (an AI agent is a service
//     account); the role grant ceiling and the owners' ceiling apply in the
//     service;
//   - disabling (the kill switch): service_accounts:manage;
//   - pausing, and attesting (with a recent sign-in): ai_triage:read on the route, and in the service
//     an accountable owner, or service_accounts:manage (pause) or an
//     administrator (attest);
//   - the runs of a finding: findings:read, as a colleague's comment; what was sent
//     and what it cost only with ai_triage:read. One run with all of it: both.
//     The caller's data scope on the run's subject in the service;
//   - asking for an analysis: findings:read and ai_triage:trigger, the
//     finding in the caller's scope, rate-limited; the AI agent does what
//     both it and the caller may do.
func registerAIAnalysisRoutes(router Router, h *handler.AIAnalysisHandler, authMiddleware, userSyncMiddleware, moduleGate Middleware, rateLimiter *middleware.AITriageRateLimiter) {
	if h == nil {
		return
	}
	tenant := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	gated := append(append([]Middleware{}, tenant...), moduleGate)
	manage := middleware.Require(permission.ServiceAccountsManage)
	router.Group("/api/v1/ai/agents", func(r Router) {
		r.GET("/", h.ListAIAgents, middleware.Require(permission.AITriageRead))
		r.POST("/", h.CreateAIAgent, manage, requireStepUpSensitive())
		r.GET("/{id}", h.GetAIAgent, middleware.Require(permission.AITriageRead))
		r.DELETE("/{id}", h.DeleteAIAgent, manage, requireStepUpSensitive())
		r.PUT("/{id}/owners", h.SetOwners, manage, requireStepUpSensitive())
		r.PUT("/{id}/preset", h.SetPreset, manage, requireStepUpSensitive())
		r.PUT("/{id}/executor", h.ChangeExecutor, manage, requireStepUpSensitive())
		r.POST("/{id}/reactivate", h.Resume, manage, requireStepUpSensitive())
		r.POST("/{id}/disable", h.Disable, manage)
		r.POST("/{id}/suspend", h.Pause, middleware.Require(permission.AITriageRead))
		r.POST("/{id}/attest", h.Attest, middleware.Require(permission.AITriageRead), requireStepUpSensitive())
	}, gated...)
	router.Group("/api/v1/ai/runs", func(r Router) {
		r.GET("/{id}", h.GetRun, middleware.RequireAll(permission.FindingsRead, permission.AITriageRead))
	}, gated...)
	// Asking an AI agent to analyze a finding spends model tokens:
	// ai_triage:trigger, the finding in the caller's scope, rate-limited like
	// AI triage (the limiter runs before the permission check on that route
	// only). What the AI agent then does is bounded by its own principal and by
	// the caller's rights (the service checks both). Only a session gets here:
	// the run is not bounded by the scopes of an API key or an MCP token. One
	// group: the router refuses to mount a prefix twice.
	analyzeChecks := []Middleware{}
	if rateLimiter != nil {
		analyzeChecks = append(analyzeChecks, rateLimiter.RequestMiddleware())
	}
	analyzeChecks = append(analyzeChecks, middleware.RequireAll(permission.FindingsRead, permission.AITriageTrigger), requireAI(aiaccess.Use))
	router.Group("/api/v1/findings/{id}/ai", func(r Router) {
		r.GET("/runs", h.ListFindingRuns, middleware.Require(permission.FindingsRead))
		r.POST("/analyze", h.AnalyzeFinding, analyzeChecks...)
	}, gated...)
}

// registerAIKnowledgeRoutes wires the knowledge organizations give their AI
// agents (docs/architecture/ai-knowledge.md):
//
//   - reading sources (what is in use and open to the caller without manage): ai_knowledge:read;
//   - every change, and previewing what an AI agent would retrieve (which
//     shows text): ai_knowledge:manage;
//   - approving (text starts reaching AI agents) and deleting a source: also
//     a recent sign-in. The service refuses an approval by the person who
//     added the text, unless they are the organization owner.
//
// The tenant always comes from the token; AI agents never hold these
// permissions (deny list).
func registerAIKnowledgeRoutes(router Router, h *handler.AIKnowledgeHandler, authMiddleware, userSyncMiddleware, moduleGate Middleware) {
	if h == nil {
		return
	}
	tenant := buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware)
	gated := append(append([]Middleware{}, tenant...), moduleGate)
	read := middleware.Require(permission.AIKnowledgeRead)
	manage := middleware.Require(permission.AIKnowledgeManage)
	router.Group("/api/v1/ai/knowledge", func(r Router) {
		r.GET("/sources", h.ListSources, read)
		r.POST("/sources", h.CreateSource, manage)
		r.GET("/sources/{id}", h.GetSource, read)
		r.PATCH("/sources/{id}", h.UpdateSource, manage)
		r.DELETE("/sources/{id}", h.DeleteSource, manage, requireStepUpSensitive())
		r.POST("/sources/{id}/approve", h.ApproveSource, manage, requireStepUpSensitive())
		r.POST("/sources/{id}/reject", h.RejectSource, manage)
		r.POST("/sources/{id}/disable", h.DisableSource, manage)
		r.POST("/sources/{id}/documents", h.AddDocument, manage)
		r.DELETE("/documents/{id}", h.DeleteDocument, manage)
		r.POST("/preview", h.Preview, manage)

		// The workspace: one document at a time, with its draft.
		r.GET("/sources/{id}/readers", h.ListReaders, read)
		r.GET("/files", h.ListFiles, read)
		r.POST("/files", h.CreateFile, manage)
		r.GET("/files/{id}", h.GetFile, read)
		r.PATCH("/files/{id}", h.UpdateFile, manage)
		r.DELETE("/files/{id}", h.DeleteFile, manage)
		r.GET("/files/{id}/versions/{version_id}", h.GetFileVersion, read)
		r.PUT("/files/{id}/draft", h.SaveDraft, manage)
		r.DELETE("/files/{id}/draft", h.DiscardDraft, manage)
		r.POST("/files/{id}/draft", h.RestoreFile, manage)
		r.POST("/files/{id}/versions", h.SendFile, manage)
		r.POST("/files/{id}/approve", h.ApproveFile, manage, requireStepUpSensitive())
		r.POST("/files/{id}/reject", h.RejectFile, manage)
	}, gated...)
}
