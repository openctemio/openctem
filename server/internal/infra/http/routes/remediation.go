package routes

import (
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// registerRemediationCampaignRoutes registers remediation campaign routes.
func registerRemediationCampaignRoutes(
	router Router,
	h *handler.RemediationCampaignHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/remediation/campaigns", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.RemediationRead))
		r.POST("/", h.Create, middleware.Require(permission.RemediationWrite))
		r.GET("/{id}", h.Get, middleware.Require(permission.RemediationRead))
		r.PATCH("/{id}", h.Update, middleware.Require(permission.RemediationWrite))
		r.PATCH("/{id}/status", h.UpdateStatus, middleware.Require(permission.RemediationWrite))
		// A campaign holds tasks, never findings: the service checks the
		// caller may change the campaign and every task added or removed.
		r.POST("/{id}/tasks", h.AddTasks, middleware.Require(permission.RemediationWrite))
		r.DELETE("/{id}/tasks/{task_id}", h.RemoveTask, middleware.Require(permission.RemediationWrite))
		r.POST("/{id}/create-ticket", h.CreateTicket, middleware.Require(permission.RemediationWrite))
		r.DELETE("/{id}", h.Delete, middleware.Require(permission.RemediationWrite))
	}, tenantMiddlewares...)
}

// registerRemediationTaskRoutes registers remediation task routes
// (docs/rfcs/RFC-098-remediation-tasks.md). The service adds the data scope:
// a restricted member sees a task through its in-scope findings only and
// changes only a task whose findings are all in their scope.
func registerRemediationTaskRoutes(
	router Router,
	h *handler.RemediationTaskHandler,
	jiraHandler *handler.JiraWebhookHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
	log *logger.Logger,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)
	// Task queries run custom queries: the same per-user rate limit as
	// /api/v1/query, on top of the query service's concurrency caps.
	queryLimiter := middleware.NewRateLimiter(&config.RateLimitConfig{
		Enabled: true, RequestsPerSec: queryRPS, Burst: queryBurst, CleanupInterval: time.Minute,
	}, log)
	runsQuery := middleware.RequireAll(permission.RemediationWrite, permission.FindingsRead)

	router.Group("/api/v1/remediation/tasks", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.RemediationRead))
		r.POST("/", h.Create, middleware.Require(permission.RemediationWrite))
		// One change for many tasks, each under the same rules as PATCH.
		r.POST("/bulk", h.BulkUpdate, middleware.Require(permission.RemediationWrite))
		// Tasks from a query: the query runs as the caller (their scope).
		r.POST("/query/preview", h.PreviewQueryTask, runsQuery, queryLimiter.UserMiddleware())
		r.POST("/query", h.CreateQueryTask, runsQuery, queryLimiter.UserMiddleware())
		// Who can own a task, and what each cannot see (counts only): the
		// same per-user rate limit as the queries, each call evaluates scopes.
		r.GET("/owner-candidates", h.NewTaskOwnerCandidates, middleware.RequireAll(permission.RemediationWrite, permission.FindingsRead), queryLimiter.UserMiddleware())
		r.GET("/{task_id}/owner-candidates", h.OwnerCandidates, middleware.Require(permission.RemediationWrite), queryLimiter.UserMiddleware())
		r.GET("/{task_id}/query", h.GetTaskQuery, middleware.Require(permission.RemediationRead))
		r.POST("/{task_id}/query/preview", h.PreviewQueryRerun, runsQuery, queryLimiter.UserMiddleware())
		r.POST("/{task_id}/query/run", h.RerunQuery, runsQuery, queryLimiter.UserMiddleware())
		r.POST("/{task_id}/query/auto", h.SetQueryAutoState, middleware.Require(permission.RemediationWrite))
		r.GET("/{task_id}", h.Get, middleware.Require(permission.RemediationRead))
		r.PATCH("/{task_id}", h.Update, middleware.Require(permission.RemediationWrite))
		r.GET("/{task_id}/members", h.ListMembers, middleware.RequireAll(permission.RemediationRead, permission.FindingsRead))
		r.POST("/{task_id}/members", h.AddMembers, middleware.Require(permission.RemediationWrite))
		r.GET("/{task_id}/timeline", h.Timeline, middleware.Require(permission.RemediationRead))
		r.POST("/{task_id}/splits", h.Split, middleware.Require(permission.RemediationWrite))
		r.POST("/{task_id}/merges", h.Merge, middleware.Require(permission.RemediationWrite))
		// Marking the task fixed is a fix claim on each of its findings:
		// findings:fix_apply. Without remediation:write the service accepts
		// only the task's assignee or a member of its team.
		r.POST("/{task_id}/resolve", h.Resolve, middleware.RequireAll(permission.RemediationRead, permission.FindingsFixApply))
		// One exception over the task's open findings (RFC-111 §7): the task
		// write plus findings:write or findings:request, as for one finding
		// (it requests a finding disposition).
		r.POST("/{task_id}/exception/preview", h.PreviewException, middleware.Require(permission.RemediationWrite),
			middleware.RequireAny(permission.FindingsWrite, permission.FindingsRequest))
		r.POST("/{task_id}/exception", h.RequestException, middleware.Require(permission.RemediationWrite),
			middleware.RequireAny(permission.FindingsWrite, permission.FindingsRequest))
		// The task's tracker issue (one per task): list, create. Creating it
		// is a change of the task (every member in the caller's scope).
		if jiraHandler != nil {
			r.GET("/{task_id}/ticket-links", jiraHandler.ListTaskTicketLinks, middleware.Require(permission.RemediationRead))
			r.POST("/{task_id}/ticket-links", jiraHandler.CreateTaskIssue, middleware.Require(permission.RemediationWrite))
		}
	}, tenantMiddlewares...)

	// Moves of findings between tasks (or out of any task).
	router.Group("/api/v1/remediation/moves", func(r Router) {
		r.POST("/", h.Move, middleware.Require(permission.RemediationWrite))
		r.POST("/preview", h.PreviewMove, middleware.Require(permission.RemediationWrite))
	}, tenantMiddlewares...)
}

// registerRemediationSuggestionRoutes registers remediation suggestion
// routes (docs/rfcs/RFC-098-remediation-tasks.md §5). Suggestions only
// propose; the service hides findings outside the caller's data scope and
// refuses a decision on a suggestion with such findings.
func registerRemediationSuggestionRoutes(
	router Router,
	h *handler.RemediationSuggestionHandler,
	authMiddleware Middleware,
	userSyncMiddleware Middleware,
	moduleGate Middleware,
) {
	tenantMiddlewares := append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)

	router.Group("/api/v1/remediation/suggestions", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.RemediationRead))
		r.GET("/stats", h.Summary, middleware.Require(permission.RemediationRead))
		r.POST("/run", h.Refresh, middleware.Require(permission.RemediationWrite))
		r.GET("/{id}", h.Get, middleware.Require(permission.RemediationRead))
		r.PATCH("/{id}", h.Snooze, middleware.Require(permission.RemediationWrite))
		r.GET("/{id}/members", h.Members, middleware.RequireAll(permission.RemediationRead, permission.FindingsRead))
		r.POST("/{id}/reject", h.Dismiss, middleware.Require(permission.RemediationWrite))
		r.POST("/{id}/reopen", h.Reopen, middleware.Require(permission.RemediationWrite))
		// Read is enough to reach it: without write the service lets an asset
		// owner accept only their own join or task route, as it is.
		r.POST("/{id}/approve", h.Approve, middleware.Require(permission.RemediationRead))
		r.POST("/approve", h.BulkApprove, middleware.Require(permission.RemediationWrite))
	}, tenantMiddlewares...)

	// Actions: what fixes a set of findings; their auto-join rule.
	router.Group("/api/v1/remediation/actions", func(r Router) {
		r.GET("/{id}", h.GetAction, middleware.Require(permission.RemediationRead))
		r.PATCH("/{id}", h.UpdateAction, middleware.Require(permission.RemediationWrite))
	}, tenantMiddlewares...)
}
