package server

// External attack-surface sync wiring (docs/architecture/external-asm-sync.md).

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/edgesync"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// edgeScopeSource reads a tenant's own scope for its edge links' scope
// documents.
type edgeScopeSource struct {
	targets  *postgres.ScopeTargetRepository
	excl     *postgres.ScopeExclusionRepository
	verified *postgres.VerifiedDomainNameRepository
}

func (e edgeScopeSource) ActiveTargets(ctx context.Context, tenantID shared.ID) ([]*scopedom.Target, error) {
	return e.targets.ListActive(ctx, tenantID)
}

func (e edgeScopeSource) ActiveExclusions(ctx context.Context, tenantID shared.ID) ([]*scopedom.Exclusion, error) {
	return e.excl.ListActive(ctx, tenantID)
}

func (e edgeScopeSource) VerifiedDomainNames(ctx context.Context, tenantID shared.ID) ([]string, error) {
	return e.verified.VerifiedDomainNames(ctx, tenantID)
}

// newEdgeSyncService builds the edge sync service. pepper keys the stored
// hash of pairing codes (the sensor key pepper).
func newEdgeSyncService(s *Services, repos *Repositories, pepper string, log *logger.Logger) *edgesync.Service {
	svc := edgesync.NewService(edgesync.Deps{
		Links: repos.EdgeLink, Sensors: repos.Sensor, Grants: repos.SensorGrant, Commands: repos.Command,
		Ingester: s.Ingest, Stale: repos.Finding,
		Scope: edgeScopeSource{targets: repos.ScopeTarget, excl: repos.ScopeExcl, verified: repos.VerifiedNames},
		Enc:   s.Encryptor, Audit: s.Audit, CodePepper: pepper, Log: log,
	})
	if s.Outbox != nil {
		svc.SetNotifier(s.Outbox)
	}
	return svc
}

// newEdgeLinkHandler serves the console routes (nil without the service).
func newEdgeLinkHandler(svc *Services, log *logger.Logger) *handler.EdgeLinkHandler {
	if svc == nil || svc.EdgeSync == nil {
		return nil
	}
	return handler.NewEdgeLinkHandler(svc.EdgeSync, log)
}

// newEdgeSyncUploadHandler serves the relay sensor's uploads (nil without
// the service).
func newEdgeSyncUploadHandler(svc *Services, log *logger.Logger) *handler.EdgeSyncUploadHandler {
	if svc == nil || svc.EdgeSync == nil {
		return nil
	}
	return handler.NewEdgeSyncUploadHandler(svc.EdgeSync, log)
}
