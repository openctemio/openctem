package controller

import (
	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func newTellingController(v chainVerifier, tenants *tenantListerMock, _ *adminChainMock, _ *adminInbox, _ *consolesettingtest.Repo) *AuditChainVerifyController {
	c := NewAuditChainVerifyController(nil, tenants, &AuditChainVerifyControllerConfig{Logger: logger.NewNop()})
	c.audit = v
	return c
}
