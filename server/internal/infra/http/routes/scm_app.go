package routes

// SCM app installations for CI checks and pull request comments
// (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md).
//
//   - /api/v1/ci/scm-apps...: the console session, the scans module and the
//     scans:ci:* permissions (binding an installation is an administrator's
//     act: scans:ci:write).
//   - POST /api/v1/hooks/github-app: public; the GitHub App's webhook
//     secret (HMAC-SHA256 over the raw body) is the credential, checked
//     before anything is read. Per-IP limit before the check.

import (
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func registerSCMAppRoutes(router Router, h *handler.SCMAppHandler, authMiddleware, userSyncMiddleware, moduleGate Middleware, log *logger.Logger) {
	if h == nil {
		return
	}
	webhookRL := middleware.NewTelemetryRateLimiter(5, 50, time.Hour, log).
		MiddlewareKeyed(middleware.ClientIPKey, "Webhook rate limit exceeded")
	router.POST("/api/v1/hooks/github-app", h.GitHubWebhook, webhookRL)

	router.Group("/api/v1/ci/scm-apps", func(r Router) {
		r.GET("/", h.List, middleware.Require(permission.CIRead))
		r.POST("/github/install-url", h.GitHubInstallURL, middleware.Require(permission.CIWrite))
		// Binding decides which organization posts the gate check for every
		// repository of the GitHub account: a fresh second factor, as for GitLab.
		r.POST("/github/installations", h.CompleteGitHubInstall, middleware.Require(permission.CIWrite), requireStepUpSensitive())
		r.DELETE("/installations/{id}", h.Remove, middleware.Require(permission.CIWrite))
		// A stored GitLab token: an administrator's act, with a fresh second factor.
		r.POST("/gitlab-connections", h.ConnectGitLab, middleware.Require(permission.CIWrite), requireStepUpSensitive())
		r.DELETE("/gitlab-connections/{id}", h.RemoveGitLab, middleware.Require(permission.CIWrite))
	}, append(buildTokenTenantMiddlewares(authMiddleware, userSyncMiddleware), moduleGate)...)
}
