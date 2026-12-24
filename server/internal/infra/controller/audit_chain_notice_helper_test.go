package controller

import (
	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func newTellingController(v chainVerifier, tenants *tenantListerMock, admins *adminChainMock, inbox *adminInbox, repo *consolesettingtest.Repo) *AuditChainVerifyController {
	c := NewAuditChainVerifyController(nil, tenants, &AuditChainVerifyControllerConfig{
		Notifier: inbox, Settings: repo, AdminChain: admins, Logger: logger.NewNop()})
	c.audit = v
	return c
}
