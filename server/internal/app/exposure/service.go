// Package exposure implements the application service for the exposure bounded context — orchestrates pkg/domain/exposure entities and cross-cutting concerns (audit, notifications, RBAC).
package exposure

import (
	"context"
	"database/sql"
	"fmt"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/outbox"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/credential"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// ExposureService handles exposure event business operations.
type ExposureService struct {
	repo                exposuredom.Repository
	historyRepo         exposuredom.StateHistoryRepository
	notificationService *outbox.Service
	db                  *sql.DB
	// enricher attaches CTEM signals (effective criticality, reachability,
	// EPSS/KEV) to exposures on the read path. Optional — nil means exposures
	// are returned without enrichment (prior behavior).
	enricher *ExposureEnricher
	// secrets seals a leaked secret ("secret_value" in details) before it is
	// stored. nil until SetSecretProtector; sealDetails then uses a no-key
	// protector, which still keeps the plaintext out of read responses.
	secrets *credential.SecretProtector
	// storage says whether an organization keeps leaked secret values
	// (nil: kept, the behavior of an unwired service).
	storage credential.StoragePolicy
	// dataScope narrows reads and by-id writes to the caller's Layer 2 data
	// scope (nil = unrestricted).
	dataScope *datascope.Enforcer
	// dispositions is the four-eyes rule for accepting or dismissing a high
	// or critical exposure. nil = one step (unwired tests only).
	dispositions *DispositionGate
	// severities stores the analyst severity override; audit records it.
	severities SeverityStore
	audit      *auditapp.AuditService
	// items reads the Exposure Items view (nil: not wired).
	items exposuredom.ItemReader
	// scans says whether anything was scanned yet (nil: not reported).
	scans  AnyScanReader
	logger *logger.Logger
}

// AnyScanReader reports whether any scan or report reached the tenant
// (*postgres.AssetLastScanRepository).
type AnyScanReader interface {
	AnyScan(ctx context.Context, tenantID shared.ID) (bool, error)
}

// SetAnyScan wires the reader.
func (s *ExposureService) SetAnyScan(r AnyScanReader) { s.scans = r }

// SetDataScope wires the Layer 2 data-scope enforcer.
func (s *ExposureService) SetDataScope(e *datascope.Enforcer) { s.dataScope = e }

// SetDispositionGate wires the four-eyes rule for dispositions.
func (s *ExposureService) SetDispositionGate(g *DispositionGate) { s.dispositions = g }

// SetDispositionTOTP wires the authenticator check of an owner's own
// approval of a disposition (fail closed without it).
func (s *ExposureService) SetDispositionTOTP(v TOTPVerifier) {
	if s.dispositions != nil {
		s.dispositions.SetTOTP(v)
	}
}

// SelfApprovalAvailable reports whether the user could approve their own
// disposition request in the tenant (false when the gate is not wired).
func (s *ExposureService) SelfApprovalAvailable(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	if s.dispositions == nil {
		return false, nil
	}
	return s.dispositions.SelfApprovalAvailable(ctx, tenantID, userID, ExposureApproverPermissions)
}

// ExposureApproverPermissions are the permissions the exposure accept and
// false-positive routes require; a second approver holds both.
var ExposureApproverPermissions = []string{"findings:approve", "exposures:triage"}

// ErrExposureAssetNotFound is the one answer for an asset id a caller asks to
// write onto an exposure that is unknown, soft-deleted, of another tenant, or
// outside the caller's data scope, so the response is no existence oracle.
var ErrExposureAssetNotFound = fmt.Errorf("%w: asset not found", shared.ErrNotFound)

// ErrExposureAssetRequired is returned when a member whose data scope is
// restricted writes an exposure with no asset. An asset-less exposure is in
// nobody's asset scope (owner decision D11: full-data roles only), so a
// restricted member may neither create one nor, through the fingerprint
// upsert, overwrite an existing one's severity, title or details (research
// 21b H1, RFC-050 W1).
var ErrExposureAssetRequired = fmt.Errorf("%w: asset_id is required", shared.ErrValidation)

// requireAssetForRestricted refuses an asset-less exposure write from a
// restricted caller. Unrestricted callers (administrators, full-data roles,
// sensors and internal jobs) may still write asset-less exposures. A scope
// lookup error refuses (fail closed).
func (s *ExposureService) requireAssetForRestricted(ctx context.Context, tenantID shared.ID) error {
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return ErrExposureAssetRequired
	}
	if scope.Restricted() {
		return ErrExposureAssetRequired
	}
	return nil
}

// assertAssetRef checks an asset id a caller asks to write onto an exposure:
// a live asset of the tenant (checked for unrestricted and internal callers
// too) that the caller may see. exposure_events.asset_id references
// assets(id) without the tenant, so without this a member could point an
// exposure at another tenant's asset (research doc 21b, C3). An unwired
// enforcer refuses (fail closed).
func (s *ExposureService) assertAssetRef(ctx context.Context, tenantID, assetID shared.ID) error {
	if err := s.dataScope.AssertAssetRef(ctx, tenantID, assetID); err != nil {
		return ErrExposureAssetNotFound
	}
	return nil
}

// assertExposureScope returns ErrNotFound unless the request's caller may
// see the exposure's asset. An exposure with no asset is in nobody's asset
// scope, so it is hidden from restricted members, and visible to every
// other caller (as in the list).
func (s *ExposureService) assertExposureScope(ctx context.Context, tenantID shared.ID, event *exposuredom.ExposureEvent) error {
	return s.dataScope.AssertOptionalAsset(ctx, tenantID, event.AssetID())
}

// SetSecretProtector installs the protector built from the platform
// encryption key, so secrets that arrive through the generic exposure
// endpoints are encrypted at rest like imported leaked credentials.
func (s *ExposureService) SetSecretProtector(p *credential.SecretProtector) { s.secrets = p }

// SetStoragePolicy installs the per-organization decision whether leaked
// secret values are kept.
func (s *ExposureService) SetStoragePolicy(p credential.StoragePolicy) { s.storage = p }

// sealDetails returns details with any leaked secret sealed for the
// organization (kept only when its policy says so). The caller's map is not
// modified.
func (s *ExposureService) sealDetails(ctx context.Context, tenantID shared.ID, details map[string]any) (map[string]any, error) {
	if !credential.HasSecret(details) {
		return details, nil
	}
	p := s.secrets
	if p == nil {
		p = credential.NewSecretProtector(nil, nil)
	}
	out := make(map[string]any, len(details))
	for k, v := range details {
		out[k] = v
	}
	store := s.storage == nil || s.storage.StoresSecretValues(ctx, tenantID)
	if err := p.Seal(tenantID, out, store); err != nil {
		return nil, err
	}
	return out, nil
}

// SetEnricher wires read-time exposure enrichment. Safe to call after
// construction; nil disables enrichment.
func (s *ExposureService) SetEnricher(e *ExposureEnricher) { s.enricher = e }

// EnrichEvents computes CTEM enrichment (effective criticality, reachability,
// EPSS/KEV) for a batch of exposure events, keyed by event id. Nil-safe: when no
// enricher is wired it returns an empty map, so callers can always range over
// the result. Tenant-scoped: asset/threat lookups run under tenantID.
func (s *ExposureService) EnrichEvents(ctx context.Context, tenantID string, events []*exposuredom.ExposureEvent) map[shared.ID]Enrichment {
	if s.enricher == nil || len(events) == 0 {
		return map[shared.ID]Enrichment{}
	}
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return map[shared.ID]Enrichment{}
	}
	return s.enricher.EnrichBatch(ctx, parsedTenantID, events)
}

// NewExposureService creates a new ExposureService.
func NewExposureService(
	repo exposuredom.Repository,
	historyRepo exposuredom.StateHistoryRepository,
	log *logger.Logger,
) *ExposureService {
	return &ExposureService{
		repo:        repo,
		historyRepo: historyRepo,
		logger:      log.With("service", "exposure"),
	}
}

// SetOutboxService sets the notification service for transactional outbox pattern.
func (s *ExposureService) SetOutboxService(db *sql.DB, svc *outbox.Service) {
	s.db = db
	s.notificationService = svc
}

// CreateExposureInput represents the input for creating an exposure event.
type CreateExposureInput struct {
	TenantID string `validate:"required,uuid"`

	AssetID     string         `validate:"omitempty,uuid"`
	EventType   string         `validate:"required"`
	Severity    string         `validate:"required"`
	Title       string         `validate:"required,min=1,max=500"`
	Description string         `validate:"max=2000"`
	Source      string         `validate:"required,max=100"`
	Details     map[string]any `validate:"omitempty"`
}

// CreateExposure creates a new exposure event.
func (s *ExposureService) CreateExposure(ctx context.Context, input CreateExposureInput) (*exposuredom.ExposureEvent, error) {
	s.logger.Info("creating exposure event", "title", input.Title, "type", input.EventType)

	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	eventType, err := exposuredom.ParseEventType(input.EventType)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", shared.ErrValidation, err)
	}

	if err := assertLeakedWrite(ctx, eventType); err != nil {
		return nil, err
	}

	severity, err := exposuredom.ParseSeverity(input.Severity)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", shared.ErrValidation, err)
	}

	details, err := s.sealDetails(ctx, tenantID, input.Details)
	if err != nil {
		return nil, err
	}
	event, err := exposuredom.NewExposureEvent(tenantID, eventType, severity, input.Title, input.Source, details)
	if err != nil {
		return nil, err
	}

	if input.Description != "" {
		event.UpdateDescription(input.Description)
	}

	if input.AssetID != "" {
		id, err := shared.IDFromString(input.AssetID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid asset ID", shared.ErrValidation)
		}
		if err := s.assertAssetRef(ctx, tenantID, id); err != nil {
			return nil, err
		}
		event.SetAssetID(&id)
	} else if err := s.requireAssetForRestricted(ctx, tenantID); err != nil {
		return nil, err
	}

	// Use transactional outbox pattern if outbox.Service is configured
	if s.notificationService != nil && s.db != nil {
		if err := s.createExposureWithNotification(ctx, event); err != nil {
			return nil, err
		}
	} else {
		// Fallback to non-transactional create
		if err := s.repo.Create(ctx, event); err != nil {
			return nil, fmt.Errorf("failed to create exposure event: %w", err)
		}
	}

	s.logger.Info("exposure event created", "id", event.ID().String(), "fingerprint", event.Fingerprint())
	return event, nil
}

// createExposureWithNotification creates an exposure and enqueues notification in the same transaction.
func (s *ExposureService) createExposureWithNotification(ctx context.Context, event *exposuredom.ExposureEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Create exposure in transaction
	if err := s.repo.CreateInTx(ctx, tx, event); err != nil {
		return fmt.Errorf("failed to create exposure event: %w", err)
	}

	// Enqueue notification in the same transaction
	err = s.notificationService.EnqueueInTx(ctx, tx, exposureNotice(event))
	if err != nil {
		return fmt.Errorf("enqueue notification: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	return nil
}

// exposureNotice is the message about a new exposure. A leaked account is told
// without its name: a channel is read by people who may not see leaked
// accounts, and the link opens it for those who may.
func exposureNotice(event *exposuredom.ExposureEvent) outbox.EnqueueParams {
	id, _ := uuid.Parse(event.ID().String())
	body := event.Description()
	if event.IsLeakedCredential() {
		body = ""
	}
	return outbox.EnqueueParams{
		TenantID:      event.TenantID(),
		EventType:     "new_exposure",
		AggregateType: "exposure",
		AggregateID:   &id,
		Title:         fmt.Sprintf("New %s Exposure: %s", event.Severity().String(), event.PublicTitle()),
		Body:          body,
		Severity:      event.Severity().String(),
		URL:           weblink.Exposure(event.ID().String()),
	}
}

// IngestExposure creates or updates an exposure event based on fingerprint (deduplication).
func (s *ExposureService) IngestExposure(ctx context.Context, input CreateExposureInput) (*exposuredom.ExposureEvent, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	eventType, err := exposuredom.ParseEventType(input.EventType)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", shared.ErrValidation, err)
	}

	if err := assertLeakedWrite(ctx, eventType); err != nil {
		return nil, err
	}

	severity, err := exposuredom.ParseSeverity(input.Severity)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", shared.ErrValidation, err)
	}

	details, err := s.sealDetails(ctx, tenantID, input.Details)
	if err != nil {
		return nil, err
	}
	event, err := exposuredom.NewExposureEvent(tenantID, eventType, severity, input.Title, input.Source, details)
	if err != nil {
		return nil, err
	}

	if input.Description != "" {
		event.UpdateDescription(input.Description)
	}

	if input.AssetID != "" {
		id, err := shared.IDFromString(input.AssetID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid asset ID", shared.ErrValidation)
		}
		if err := s.assertAssetRef(ctx, tenantID, id); err != nil {
			return nil, err
		}
		event.SetAssetID(&id)
	} else if err := s.requireAssetForRestricted(ctx, tenantID); err != nil {
		return nil, err
	}

	// Use upsert for deduplication
	if err := s.repo.Upsert(ctx, event); err != nil {
		return nil, fmt.Errorf("failed to ingest exposure event: %w", err)
	}

	return event, nil
}

// IngestItemError describes a single input item that was dropped during bulk
// ingest because it failed enum/asset validation. Index is the item's position
// in the request slice; Reason is a short human-readable cause.
type IngestItemError struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

// BulkIngestResult carries the successfully-ingested events plus the per-item
// validation failures that were partial-success dropped. This lets callers
// report what was rejected instead of silently returning a lower count.
type BulkIngestResult struct {
	Events   []*exposuredom.ExposureEvent
	Failures []IngestItemError
}

// BulkIngestExposures ingests multiple exposure events, returning only the
// successfully-created events. Retained for callers/tests that don't need the
// per-item failure report; delegates to BulkIngestExposuresReport.
// OPTIMIZED: Uses batch upsert instead of individual upserts to reduce N+1 queries.
func (s *ExposureService) BulkIngestExposures(ctx context.Context, inputs []CreateExposureInput) ([]*exposuredom.ExposureEvent, error) {
	res, err := s.BulkIngestExposuresReport(ctx, inputs)
	if err != nil {
		return nil, err
	}
	return res.Events, nil
}

// BulkIngestExposuresReport ingests multiple exposure events with partial
// success: items that fail enum/asset validation are dropped (not fatal), and
// reported back in Result.Failures so the caller can surface them.
func (s *ExposureService) BulkIngestExposuresReport(ctx context.Context, inputs []CreateExposureInput) (BulkIngestResult, error) {
	if len(inputs) == 0 {
		return BulkIngestResult{Events: []*exposuredom.ExposureEvent{}}, nil
	}

	events := make([]*exposuredom.ExposureEvent, 0, len(inputs))
	var failures []IngestItemError

	// Every asset id in the batch is resolved up front, per tenant, with one
	// batched check (AssertAssetRef semantics): an item whose asset is
	// unknown, deleted, another tenant's or out of the caller's scope is
	// dropped with the same generic reason.
	admitAsset, err := s.assetRefFilter(ctx, inputs)
	if err != nil {
		return BulkIngestResult{}, err
	}
	// Asset-less items need an unrestricted caller (D11, H1), resolved once
	// per tenant.
	assetlessAllowed := map[shared.ID]bool{}
	allowAssetless := func(tid shared.ID) bool {
		ok, seen := assetlessAllowed[tid]
		if !seen {
			ok = s.requireAssetForRestricted(ctx, tid) == nil
			assetlessAllowed[tid] = ok
		}
		return ok
	}

	// First pass: validate and create event objects
	for i, input := range inputs {
		tenantID, err := shared.IDFromString(input.TenantID)
		if err != nil {
			failures = append(failures, IngestItemError{Index: i, Reason: "invalid tenant ID"})
			continue
		}

		eventType, err := exposuredom.ParseEventType(input.EventType)
		if err != nil {
			failures = append(failures, IngestItemError{Index: i, Reason: "invalid event type"})
			continue
		}
		if assertLeakedWrite(ctx, eventType) != nil {
			failures = append(failures, IngestItemError{Index: i, Reason: noLeakedWrite})
			continue
		}

		severity, err := exposuredom.ParseSeverity(input.Severity)
		if err != nil {
			failures = append(failures, IngestItemError{Index: i, Reason: "invalid severity"})
			continue
		}

		details, err := s.sealDetails(ctx, tenantID, input.Details)
		if err != nil {
			failures = append(failures, IngestItemError{Index: i, Reason: "secret could not be stored"})
			continue
		}
		event, err := exposuredom.NewExposureEvent(tenantID, eventType, severity, input.Title, input.Source, details)
		if err != nil {
			failures = append(failures, IngestItemError{Index: i, Reason: err.Error()})
			continue
		}

		if input.Description != "" {
			event.UpdateDescription(input.Description)
		}

		if input.AssetID != "" {
			id, err := shared.IDFromString(input.AssetID)
			if err != nil {
				failures = append(failures, IngestItemError{Index: i, Reason: "invalid asset ID"})
				continue
			}
			if !admitAsset(tenantID, id) {
				failures = append(failures, IngestItemError{Index: i, Reason: "asset not found"})
				continue
			}
			event.SetAssetID(&id)
		} else if !allowAssetless(tenantID) {
			failures = append(failures, IngestItemError{Index: i, Reason: "asset_id is required"})
			continue
		}

		events = append(events, event)
	}

	if len(failures) > 0 {
		s.logger.Warn("some exposure events failed validation",
			"total", len(inputs),
			"valid", len(events),
			"invalid", len(failures))
	}

	// Second pass: batch upsert all valid events
	if len(events) > 0 {
		if err := s.repo.BulkUpsert(ctx, events); err != nil {
			return BulkIngestResult{}, fmt.Errorf("failed to bulk ingest exposure events: %w", err)
		}
	}

	return BulkIngestResult{Events: events, Failures: failures}, nil
}

// assetRefFilter resolves the asset ids of a bulk ingest, grouped by tenant,
// into one admit predicate. Ids that do not parse are left for the per-item
// validation to report. A lookup error fails the whole batch (fail closed).
func (s *ExposureService) assetRefFilter(ctx context.Context, inputs []CreateExposureInput) (func(tenantID, assetID shared.ID) bool, error) {
	byTenant := map[shared.ID][]shared.ID{}
	for _, in := range inputs {
		if in.AssetID == "" {
			continue
		}
		tid, err := shared.IDFromString(in.TenantID)
		if err != nil {
			continue
		}
		aid, err := shared.IDFromString(in.AssetID)
		if err != nil {
			continue
		}
		byTenant[tid] = append(byTenant[tid], aid)
	}
	admit := make(map[shared.ID]func(shared.ID) bool, len(byTenant))
	for tid, ids := range byTenant {
		pred, err := s.dataScope.FilterAssetRefs(ctx, tid, ids)
		if err != nil {
			return nil, fmt.Errorf("check exposure assets: %w", err)
		}
		admit[tid] = pred
	}
	return func(tenantID, assetID shared.ID) bool {
		pred, ok := admit[tenantID]
		return ok && pred(assetID)
	}, nil
}

// GetExposureSecure retrieves an exposure event by tenant and ID (tenant-scoped access control).
func (s *ExposureService) GetExposureSecure(ctx context.Context, tenantID, eventID string) (*exposuredom.ExposureEvent, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, shared.ErrNotFound
	}
	parsedID, err := shared.IDFromString(eventID)
	if err != nil {
		return nil, shared.ErrNotFound
	}
	event, err := s.repo.GetByTenantAndID(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}
	if err := s.assertExposureRead(ctx, parsedTenantID, event); err != nil {
		return nil, err
	}
	return event, nil
}

// ListExposuresInput represents the input for listing exposure events.
type ListExposuresInput struct {
	TenantID string

	AssetID    string
	EventTypes []string
	Severities []string
	States     []string
	Sources    []string
	// Categories keeps exposures of these display categories (their event
	// types; ANDed with EventTypes).
	Categories      []string
	Search          string
	FirstSeenAfter  int64
	FirstSeenBefore int64
	LastSeenAfter   int64
	LastSeenBefore  int64
	Page            int
	PerPage         int
	SortBy          string
	SortOrder       string
}

// ListExposures lists exposure events with filtering and pagination.
func (s *ExposureService) ListExposures(ctx context.Context, input ListExposuresInput) (pagination.Result[*exposuredom.ExposureEvent], error) {
	filter := exposuredom.NewFilter()

	// Tenant is REQUIRED. buildWhereClause only adds the tenant predicate when a
	// tenant is set, so a blank tenant here would drop the filter and return
	// every tenant's exposures (fail-open). Reject it (fail closed).
	if input.TenantID == "" {
		return pagination.Result[*exposuredom.ExposureEvent]{}, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	filter = filter.WithTenantID(input.TenantID)

	// Layer 2: a restricted member lists only exposures on in-scope assets.
	if tid, err := shared.IDFromString(input.TenantID); err == nil {
		scope, err := s.dataScope.Resolve(ctx, tid)
		if err != nil {
			return pagination.Result[*exposuredom.ExposureEvent]{}, fmt.Errorf("resolve data scope: %w", err)
		}
		filter.DataScope = scope
	}

	if input.AssetID != "" {
		filter = filter.WithAssetID(input.AssetID)
	}
	// Reject unparseable filter values instead of dropping them. Dropping every
	// value in a dimension left that dimension unapplied, so a typo'd filter
	// (e.g. ?severity=criticl) silently returned ALL exposures instead of an
	// error — a fail-open "show everything".
	if len(input.EventTypes) > 0 {
		types := make([]exposuredom.EventType, 0, len(input.EventTypes))
		for _, t := range input.EventTypes {
			et, err := exposuredom.ParseEventType(t)
			if err != nil {
				return pagination.Result[*exposuredom.ExposureEvent]{}, fmt.Errorf("%w: invalid event_type %q", shared.ErrValidation, t)
			}
			types = append(types, et)
		}
		filter = filter.WithEventTypes(types...)
	}
	if len(input.Categories) > 0 {
		types, err := categoryEventTypes(input.Categories, filter.EventTypes)
		if err != nil {
			return pagination.Result[*exposuredom.ExposureEvent]{}, err
		}
		filter = filter.WithEventTypes(types...)
	}
	if len(input.Severities) > 0 {
		sevs := make([]exposuredom.Severity, 0, len(input.Severities))
		for _, sev := range input.Severities {
			s, err := exposuredom.ParseSeverity(sev)
			if err != nil {
				return pagination.Result[*exposuredom.ExposureEvent]{}, fmt.Errorf("%w: invalid severity %q", shared.ErrValidation, sev)
			}
			sevs = append(sevs, s)
		}
		filter = filter.WithSeverities(sevs...)
	}
	if len(input.States) > 0 {
		states := make([]exposuredom.State, 0, len(input.States))
		for _, st := range input.States {
			state, err := exposuredom.ParseState(st)
			if err != nil {
				return pagination.Result[*exposuredom.ExposureEvent]{}, fmt.Errorf("%w: invalid state %q", shared.ErrValidation, st)
			}
			states = append(states, state)
		}
		filter = filter.WithStates(states...)
	}
	if len(input.Sources) > 0 {
		filter = filter.WithSources(input.Sources...)
	}
	if input.Search != "" {
		filter = filter.WithSearch(input.Search)
	}
	if input.FirstSeenAfter > 0 {
		filter = filter.WithFirstSeenAfter(input.FirstSeenAfter)
	}
	if input.FirstSeenBefore > 0 {
		filter = filter.WithFirstSeenBefore(input.FirstSeenBefore)
	}
	if input.LastSeenAfter > 0 {
		filter = filter.WithLastSeenAfter(input.LastSeenAfter)
	}
	if input.LastSeenBefore > 0 {
		filter = filter.WithLastSeenBefore(input.LastSeenBefore)
	}

	opts := exposuredom.NewListOptions()
	if input.SortBy != "" {
		sortStr := input.SortBy
		if input.SortOrder == "desc" {
			sortStr = "-" + sortStr
		}
		sortOpt := pagination.NewSortOption(exposuredom.AllowedSortFields()).Parse(sortStr)
		opts = opts.WithSort(sortOpt)
	}

	page := pagination.New(input.Page, input.PerPage)

	return s.repo.List(ctx, withoutLeaked(ctx, filter), opts, page)
}

// ChangeStateInput represents the input for changing exposure state.
type ChangeStateInput struct {
	ExposureID string `validate:"required,uuid"`
	NewState   string `validate:"required"`
	UserID     string `validate:"required,uuid"`
	Reason     string `validate:"max=500"`
}

// ResolveExposure marks an exposure event as resolved. tenantID is
// required — the lookup is scoped to (tenantID, exposureID) so a caller
// from tenant A cannot flip an exposure owned by tenant B.
func (s *ExposureService) ResolveExposure(ctx context.Context, tenantID, exposureID, userID, notes string) (*exposuredom.ExposureEvent, error) {
	return s.changeState(ctx, tenantID, exposureID, userID, exposuredom.StateResolved, notes)
}

// AcceptExposure marks an exposure event as accepted risk (through the
// four-eyes rule for high and critical exposures; see RequestDisposition).
func (s *ExposureService) AcceptExposure(ctx context.Context, tenantID, exposureID, userID, notes string) (*exposuredom.ExposureEvent, error) {
	out, err := s.RequestDisposition(ctx, DispositionCall{TenantID: tenantID, ExposureID: exposureID, UserID: userID,
		State: exposuredom.StateAccepted, Reason: notes})
	if err != nil {
		return nil, err
	}
	return out.Event, nil
}

// MarkFalsePositive marks an exposure event as a false positive (through the
// four-eyes rule for high and critical exposures).
func (s *ExposureService) MarkFalsePositive(ctx context.Context, tenantID, exposureID, userID, notes string) (*exposuredom.ExposureEvent, error) {
	out, err := s.RequestDisposition(ctx, DispositionCall{TenantID: tenantID, ExposureID: exposureID, UserID: userID,
		State: exposuredom.StateFalsePositive, Reason: notes})
	if err != nil {
		return nil, err
	}
	return out.Event, nil
}

// DispositionCall is one approver's accept or false-positive call.
type DispositionCall struct {
	TenantID   string
	ExposureID string
	UserID     string
	State      exposuredom.State
	Reason     string
	Audit      auditapp.AuditContext
	// Self is the owner's explicit approval of their own request.
	Self SelfApproval
}

// DispositionOutcome is the exposure after the call and, for a high or
// critical exposure, the request it created (pending) or approved.
type DispositionOutcome struct {
	Event        *exposuredom.ExposureEvent
	Request      *exposuredom.DispositionRequest
	Pending      bool
	SelfApproved bool
}

// RequestDisposition accepts the risk of, or marks a false positive, an
// exposure. A high or critical exposure needs two approvers: the first call
// stores a pending request and leaves the exposure as it is; a different
// approver's call for the same disposition applies it.
func (s *ExposureService) RequestDisposition(ctx context.Context, in DispositionCall) (*DispositionOutcome, error) {
	if !exposuredom.IsGatedState(in.State) {
		return nil, fmt.Errorf("%w: invalid state transition", shared.ErrValidation)
	}
	return s.changeStateGated(ctx, in)
}

// RejectDisposition rejects (or, for the requester, cancels) the pending
// disposition request of an exposure in the caller's tenant and data scope.
func (s *ExposureService) RejectDisposition(ctx context.Context, in DispositionCall) (*DispositionOutcome, error) {
	tenantID, event, actor, err := s.loadForDisposition(ctx, in)
	if err != nil {
		return nil, err
	}
	if s.dispositions == nil {
		return nil, exposuredom.ErrNoPendingDisposition
	}
	req, err := s.dispositions.Reject(ctx, DispositionInput{TenantID: tenantID, Event: event, ActorID: actor,
		Reason: in.Reason, Audit: in.Audit})
	if err != nil {
		return nil, err
	}
	return &DispositionOutcome{Event: event, Request: req}, nil
}

// PendingDispositions returns the pending requests of the given exposures
// (all in tenantID). Empty when the gate is not wired.
func (s *ExposureService) PendingDispositions(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*exposuredom.DispositionRequest, error) {
	if s.dispositions == nil || len(ids) == 0 {
		return map[shared.ID]*exposuredom.DispositionRequest{}, nil
	}
	return s.dispositions.Pending(ctx, tenantID, ids)
}

// loadForDisposition loads an exposure in the caller's tenant and scope.
func (s *ExposureService) loadForDisposition(ctx context.Context, in DispositionCall) (shared.ID, *exposuredom.ExposureEvent, shared.ID, error) {
	tenantID, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return shared.ID{}, nil, shared.ID{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	eventID, err := shared.IDFromString(in.ExposureID)
	if err != nil {
		return shared.ID{}, nil, shared.ID{}, shared.ErrNotFound
	}
	actor, err := shared.IDFromString(in.UserID)
	if err != nil {
		return shared.ID{}, nil, shared.ID{}, fmt.Errorf("%w: invalid user ID", shared.ErrValidation)
	}
	event, err := s.repo.GetByTenantAndID(ctx, tenantID, eventID)
	if err != nil {
		return shared.ID{}, nil, shared.ID{}, err
	}
	if err := s.assertExposureWrite(ctx, tenantID, event); err != nil {
		return shared.ID{}, nil, shared.ID{}, err
	}
	return tenantID, event, actor, nil
}

func (s *ExposureService) changeStateGated(ctx context.Context, in DispositionCall) (*DispositionOutcome, error) {
	tenantID, event, actor, err := s.loadForDisposition(ctx, in)
	if err != nil {
		return nil, err
	}
	decision := DispositionDecision{Apply: true, Notes: in.Reason}
	if s.dispositions != nil {
		decision, err = s.dispositions.Decide(ctx, DispositionInput{TenantID: tenantID, Event: event, ActorID: actor,
			State: in.State, Reason: in.Reason, ApproverPermissions: ExposureApproverPermissions, Audit: in.Audit,
			SelfApprove: in.Self.Requested, TOTPCode: in.Self.Code})
		if err != nil {
			return nil, err
		}
	}
	out := &DispositionOutcome{Event: event, Request: decision.Request, SelfApproved: decision.SelfApproved}
	if !decision.Apply {
		out.Pending = true
		return out, nil
	}
	applied, err := s.applyState(ctx, event, actor, in.State, decision.Notes)
	if err != nil {
		if s.dispositions != nil {
			s.dispositions.Undo(ctx, decision)
		}
		return nil, err
	}
	out.Event = applied
	return out, nil
}

// ReactivateExposure marks an exposure event as active again. tenantID
// is required — prevents IDOR where user in tenant A reactivates a
// resolved exposure in tenant B (restarts their SLA clock, floods
// their SOC with re-alerts).
func (s *ExposureService) ReactivateExposure(ctx context.Context, tenantID, exposureID, userID string) (*exposuredom.ExposureEvent, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exposureID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	event, err := s.repo.GetByTenantAndID(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}
	if err := s.assertExposureWrite(ctx, parsedTenantID, event); err != nil {
		return nil, err
	}

	previousState := event.State()

	if err := event.Reactivate(); err != nil {
		return nil, err
	}

	if err := s.repo.Update(ctx, event); err != nil {
		return nil, fmt.Errorf("failed to update exposure event: %w", err)
	}

	// Record state change history with user info
	var changedBy *shared.ID
	if userID != "" {
		parsedUserID, err := shared.IDFromString(userID)
		if err == nil {
			changedBy = &parsedUserID
		}
	}
	history, err := exposuredom.NewStateHistory(event.ID(), previousState, exposuredom.StateActive, changedBy, "Reactivated")
	if err == nil {
		if herr := s.historyRepo.Create(ctx, history); herr != nil {
			s.logger.Warn("record state history failed", "error", logger.SanitizeError(herr))
		}
	}

	s.logger.Info("exposure reactivated",
		"id", event.ID().String(),
		"from", previousState.String())

	return event, nil
}

func (s *ExposureService) changeState(ctx context.Context, tenantID, exposureID, userID string, newState exposuredom.State, notes string) (*exposuredom.ExposureEvent, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedEventID, err := shared.IDFromString(exposureID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	parsedUserID, err := shared.IDFromString(userID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user ID", shared.ErrValidation)
	}

	event, err := s.repo.GetByTenantAndID(ctx, parsedTenantID, parsedEventID)
	if err != nil {
		return nil, err
	}
	if err := s.assertExposureWrite(ctx, parsedTenantID, event); err != nil {
		return nil, err
	}

	return s.applyState(ctx, event, parsedUserID, newState, notes)
}

// applyState sets the state on a loaded, tenant- and scope-checked exposure
// and records the history.
func (s *ExposureService) applyState(ctx context.Context, event *exposuredom.ExposureEvent, parsedUserID shared.ID, newState exposuredom.State, notes string) (*exposuredom.ExposureEvent, error) {
	previousState := event.State()

	switch newState {
	case exposuredom.StateInProgress:
		if err := event.StartProgress(); err != nil {
			return nil, err
		}
	case exposuredom.StateResolved:
		if err := event.Resolve(parsedUserID, notes); err != nil {
			return nil, err
		}
	case exposuredom.StateAccepted:
		if err := event.Accept(parsedUserID, notes); err != nil {
			return nil, err
		}
	case exposuredom.StateFalsePositive:
		if err := event.MarkFalsePositive(parsedUserID, notes); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: invalid state transition", shared.ErrValidation)
	}

	if err := s.repo.Update(ctx, event); err != nil {
		return nil, fmt.Errorf("failed to update exposure event: %w", err)
	}

	// Record state change history
	history, err := exposuredom.NewStateHistory(event.ID(), previousState, newState, &parsedUserID, notes)
	if err == nil {
		if herr := s.historyRepo.Create(ctx, history); herr != nil {
			s.logger.Warn("record state history failed", "error", logger.SanitizeError(herr))
		}
	}

	s.logger.Info("exposure state changed",
		"id", event.ID().String(),
		"from", previousState.String(),
		"to", newState.String())

	return event, nil
}

// GetStateHistory retrieves the state change history for an exposure event.
// Scoped to the caller's tenant: it first verifies the exposure belongs to the
// tenant (GetExposureSecure returns NotFound cross-tenant) — otherwise any
// authenticated user with findings:read could read any tenant's exposure
// history (state changes, reasons, changed_by) by guessing the UUID.
func (s *ExposureService) GetStateHistory(ctx context.Context, tenantID, exposureID string) ([]*exposuredom.StateHistory, error) {
	if _, err := s.GetExposureSecure(ctx, tenantID, exposureID); err != nil {
		return nil, err
	}

	parsedID, err := shared.IDFromString(exposureID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	return s.historyRepo.ListByExposureEvent(ctx, parsedID)
}

// GetExposureStats returns the stats card numbers for the exposures the caller
// may list: the tenant's, narrowed to the caller's data scope. A restricted
// member never learns how many exposures exist outside their scope.
func (s *ExposureService) GetExposureStats(ctx context.Context, tenantID string) (map[string]any, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	filter := exposuredom.NewFilter().WithTenantID(parsedTenantID.String())
	scope, err := s.dataScope.Resolve(ctx, parsedTenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	filter.DataScope = scope

	st, err := s.repo.Stats(ctx, withoutLeaked(ctx, filter))
	if err != nil {
		return nil, fmt.Errorf("failed to get exposure stats: %w", err)
	}
	var total int64
	for _, v := range st.ByState {
		total += v
	}
	stats := map[string]any{
		"by_state":      st.ByState,
		"by_severity":   st.BySeverity,
		"by_event_type": st.ByEventType,
		"total":         total,
		// active_count counts every open exposure (active or in progress).
		"active_count":      st.ByState[exposuredom.StateActive.String()] + st.ByState[exposuredom.StateInProgress.String()],
		"in_progress_count": st.ByState[exposuredom.StateInProgress.String()],
		"resolved_count":    st.ByState[exposuredom.StateResolved.String()],
	}
	// "No exposures" is good news only once something was scanned. An
	// unreadable answer is left out: the console then claims neither.
	if s.scans != nil {
		if any, err := s.scans.AnyScan(ctx, parsedTenantID); err != nil {
			s.logger.Warn("whether anything was scanned not read", "error", err)
		} else {
			stats["scanned"] = any
		}
	}
	// MTTR only when at least one resolved event has a timestamp to average.
	if st.HasMTTR {
		stats["mttr_hours"] = st.MTTRHours
	}
	return stats, nil
}

// DeleteExposure deletes an exposure event.
func (s *ExposureService) DeleteExposure(ctx context.Context, exposureID, tenantID string) error {
	parsedID, err := shared.IDFromString(exposureID)
	if err != nil {
		return shared.ErrNotFound
	}

	// Tenant is REQUIRED: an empty tenant must never skip the ownership check
	// (that would be an IDOR), so fail closed on a missing/invalid tenant.
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	event, err := s.repo.GetByTenantAndID(ctx, parsedTenantID, parsedID)
	if err != nil {
		return err
	}
	if err := s.assertExposureWrite(ctx, parsedTenantID, event); err != nil {
		return err
	}

	return s.repo.Delete(ctx, parsedTenantID, parsedID)
}
