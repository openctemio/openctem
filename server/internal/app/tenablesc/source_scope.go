package tenablesc

// The configured scope: what Tenable.sc is set to scan, read by a sync and
// kept per integration (docs/architecture/tenable-sc-connector.md,
// "Configured scope").

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourcescope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Optional parts of the job contract. A connector names the ones it supports
// in its sync result; an older one refuses a job that asks for them, so they
// are asked for only then.
const (
	FeatureHostChecks = "host_checks"
	FeatureScope      = "scope"
)

var knownFeatures = []string{FeatureHostChecks, FeatureScope}

// SourceScopeStore keeps the configured scope
// (*postgres.ConnectorScopeRepository). Every method is tenant-scoped.
type SourceScopeStore interface {
	StagedParts(ctx context.Context, tenantID, commandID shared.ID) ([]sourcescope.Part, error)
	DiscardParts(ctx context.Context, tenantID, commandID shared.ID) error
	Apply(ctx context.Context, tenantID, integrationID shared.ID, sc sourcescope.Scope, at time.Time) (sourcescope.Change, error)
	List(ctx context.Context, tenantID, integrationID shared.ID, f sourcescope.Filter) ([]sourcescope.Stored, int, error)
	Get(ctx context.Context, tenantID, integrationID, id shared.ID) (sourcescope.Stored, error)
}

// SetSourceScopeStore makes syncs read the configured scope from connectors
// that support it. Nil: it is not asked for.
func (s *Service) SetSourceScopeStore(st SourceScopeStore) { s.sourceScope = st }

// Problems of the last scope read (stable codes; the web shows plain words).
const (
	ScopeProblemOff        = "off"        // the connector's owner turned it off
	ScopeProblemIncomplete = "incomplete" // part of it did not arrive
	ScopeProblemUnreadable = "unreadable" // it could not be read
	ScopeProblemFailed     = "failed"     // it could not be stored
)

// ScopeState is the configured scope's state on the integration.
type ScopeState struct {
	// PulledAt is when the scope shown was read (a failed read keeps it).
	PulledAt *time.Time `json:"pulled_at,omitempty"`
	Objects  int        `json:"objects,omitempty"`
	// Gaps are the kinds the API key could not read completely.
	Gaps []sourcescope.Gap `json:"gaps,omitempty"`
	// OtherScans: scan definitions into repositories this connector may not
	// read. ExtraRepositories: repositories the API key reads beyond the
	// listed ones, a key that sees more than it should.
	OtherScans        int `json:"other_scans,omitempty"`
	ExtraRepositories int `json:"extra_repositories,omitempty"`
	// Problem is why the last read did not replace the scope ("": it did).
	Problem string `json:"problem,omitempty"`
}

func (st SyncState) has(feature string) bool { return slices.Contains(st.Features, feature) }

// syncInclude is what the next sync asks for.
func (s *Service) syncInclude(st SyncState) []string {
	inc := []string{"hosts", "vulns", "mitigated", "plugins"}
	if st.has(FeatureHostChecks) {
		inc = append(inc, FeatureHostChecks)
	}
	if s.sourceScope != nil && st.has(FeatureScope) {
		inc = append(inc, FeatureScope)
	}
	return inc
}

// refusesFeatures reports whether a job failed because the connector does
// not know an optional part (it was replaced by an older release): the next
// job asks for none, and the connector names them again once it does.
func refusesFeatures(failure string) bool {
	return strings.Contains(failure, "refused the job") &&
		(strings.Contains(failure, "unknown include") || strings.Contains(failure, "unknown field"))
}

// parseFeatures keeps the features this platform knows.
func parseFeatures(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, f := range knownFeatures {
		if slices.ContainsFunc(list, func(x any) bool { return x == f }) {
			out = append(out, f)
		}
	}
	return out
}

// scopeReport is what the sync result says about the scope read.
type scopeReport struct {
	off                           bool
	otherScans, extraRepositories int
}

func parseScopeReport(v any) *scopeReport {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	off, _ := m["off"].(bool)
	return &scopeReport{off: off, otherScans: clampCount(m["other_scans"]), extraRepositories: clampCount(m["extra_repositories"])}
}

// applySourceScope makes the scope a settled sync reported the
// integration's, when all of it arrived. Anything less keeps the last one
// and says why. Best effort: it never fails the sync.
func (s *Service) applySourceScope(ctx context.Context, intg *integration.Integration, state *SyncState, cmd *command.Command, rep *scopeReport, at time.Time) {
	if s.sourceScope == nil || cmd == nil || rep == nil {
		return
	}
	next := ScopeState{}
	if state.Scope != nil {
		next = *state.Scope
	}
	next.OtherScans, next.ExtraRepositories = rep.otherScans, rep.extraRepositories
	next.Problem = ""
	defer func() { state.Scope = &next }()
	if rep.off {
		next.Problem = ScopeProblemOff
		return
	}
	tenantID := intg.TenantID()
	warn := func(problem string, err error) {
		next.Problem = problem
		s.logger.Warn("tenable.sc sync: configured scope not applied", "tenant_id", tenantID.String(),
			"integration_id", intg.ID().String(), "reason", problem, "error", logger.SanitizeError(err))
	}
	parts, err := s.sourceScope.StagedParts(ctx, tenantID, cmd.ID)
	if err != nil {
		warn(ScopeProblemFailed, err)
		return
	}
	sc, err := sourcescope.Assemble(parts)
	switch {
	case errors.Is(err, sourcescope.ErrIncomplete):
		warn(ScopeProblemIncomplete, err)
		return
	case err != nil:
		warn(ScopeProblemUnreadable, err)
		return
	}
	ch, err := s.sourceScope.Apply(ctx, tenantID, intg.ID(), sc, at)
	if err != nil {
		warn(ScopeProblemFailed, err)
		return
	}
	next.PulledAt, next.Objects, next.Gaps = &at, len(sc.Objects), sc.Gaps
	if err := s.sourceScope.DiscardParts(ctx, tenantID, cmd.ID); err != nil {
		s.logger.Warn("tenable.sc sync: scope parts not removed", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
	if !ch.Any() {
		return
	}
	s.logAudit(ctx, &auditapp.AuditContext{TenantID: tenantID.String()},
		auditapp.NewSuccessEvent(audit.ActionIntegrationScopePulled, audit.ResourceTypeIntegration, intg.ID().String()).
			WithResourceName(intg.Name()).
			WithMessage("Configured scope read from Tenable.sc").
			WithMetadata("command_id", cmd.ID.String()).
			WithMetadata("added", ch.Added).WithMetadata("updated", ch.Updated).
			WithMetadata("returned", ch.Returned).WithMetadata("gone", ch.Gone).
			WithMetadata("unread_kinds", len(sc.Gaps)))
}

// SourceScope lists the configured scope of a tenant's connector. Another
// tenant's integration, or one that is no connector, is not found.
func (s *Service) SourceScope(ctx context.Context, tenantID, integrationID shared.ID, f sourcescope.Filter) ([]sourcescope.Stored, int, *ScopeState, error) {
	intg, err := s.connectorOf(ctx, tenantID, integrationID)
	if err != nil {
		return nil, 0, nil, err
	}
	if s.sourceScope == nil {
		return []sourcescope.Stored{}, 0, nil, nil
	}
	items, total, err := s.sourceScope.List(ctx, tenantID, integrationID, f)
	return items, total, readState(intg).Scope, err
}

// SourceScopeObject returns one object with every entry.
func (s *Service) SourceScopeObject(ctx context.Context, tenantID, integrationID, id shared.ID) (sourcescope.Stored, error) {
	if _, err := s.connectorOf(ctx, tenantID, integrationID); err != nil {
		return sourcescope.Stored{}, err
	}
	if s.sourceScope == nil {
		return sourcescope.Stored{}, shared.ErrNotFound
	}
	return s.sourceScope.Get(ctx, tenantID, integrationID, id)
}

func (s *Service) connectorOf(ctx context.Context, tenantID, integrationID shared.ID) (*integration.Integration, error) {
	intg, err := s.integrations.GetByTenantAndID(ctx, tenantID, integrationID)
	if err != nil {
		return nil, err
	}
	if !IsConnector(intg) {
		return nil, shared.ErrNotFound
	}
	return intg, nil
}
