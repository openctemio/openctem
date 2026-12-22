package ingest

// The configured scope a scanner connector reports
// (docs/architecture/tenable-sc-connector.md, "Configured scope"): kept part
// by part under its sync command. Nothing is applied here: the connector's
// service applies the whole scope once the sync settled and every part is
// there, so a report that arrives late, twice or never cannot leave half a
// scope behind.

import (
	"context"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourcescope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// sourceScopeKey is the report extension member that carries a part.
const sourceScopeKey = "source_scope"

// SourceScopeStage keeps the parts of a pull
// (*postgres.ConnectorScopeRepository).
type SourceScopeStage interface {
	StagePart(ctx context.Context, tenantID, commandID shared.ID, p sourcescope.Part) error
}

// SetSourceScopeStage wires the configured scope of connectors. Without it a
// reported scope is not kept.
func (s *Service) SetSourceScopeStage(st SourceScopeStage) { s.scopeStage = st }

// stageSourceScope keeps the scope part of a report. Only a report bound to
// a connector sync of its own tool counts: any other sensor or upload that
// names a scope is ignored. A part that cannot be read or kept is missing
// when the scope is assembled, so the last scope stays.
func (s *Service) stageSourceScope(ctx context.Context, tenantID shared.ID, report *ctis.Report, scope *alterScope) {
	if s.scopeStage == nil || report == nil || report.Tool == nil {
		return
	}
	v, ok := report.Extensions.Get(ctis.OpenCTEMNamespace, sourceScopeKey)
	if !ok || v == nil {
		return
	}
	if !IsVAEvidenceTool(report.Tool.Name) || !vaBound(scope, report.Tool.Name) || scope.commandType != command.CommandTypeConnectorSync {
		s.logger.Warn("configured scope ignored: the report is not a connector sync's", "tenant_id", tenantID.String())
		return
	}
	p, err := sourcescope.ParsePart(v)
	if err == nil {
		err = s.scopeStage.StagePart(ctx, tenantID, *scope.commandID, p)
	}
	if err != nil {
		s.logger.Warn("configured scope part not kept", "tenant_id", tenantID.String(),
			"command_id", scope.commandID.String(), "error", logger.SanitizeError(err))
	}
}
