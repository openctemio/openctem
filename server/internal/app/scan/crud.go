package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// =============================================================================
// Create Operations
// =============================================================================

// CreateScanInput represents the input for creating a scan.
// At least one of AssetGroupID/AssetGroupIDs, Targets, AssetIDs and AssetSelection must be provided.
type CreateScanInput struct {
	TenantID      string   `json:"tenant_id" validate:"required,uuid"`
	Name          string   `json:"name" validate:"required,min=1,max=200"`
	Description   string   `json:"description" validate:"max=1000"`
	AssetGroupID  string   `json:"asset_group_id" validate:"omitempty,uuid"`       // Primary asset group (legacy)
	AssetGroupIDs []string `json:"asset_group_ids" validate:"omitempty,dive,uuid"` // Multiple asset groups (NEW)
	Targets       []string `json:"targets" validate:"omitempty,max=1000"`          // Direct targets
	// AssetIDs are inventory assets to scan; each is scanned by its name,
	// resolved on the server (tenant and creator scope checked).
	AssetIDs []string `json:"asset_ids" validate:"omitempty,max=1000,dive,uuid"`
	// AssetSelection is a rule that chooses assets at every run, resolved as
	// the scan's owner ({"v":1,"filter":{...}}; empty or null: none).
	AssetSelection json.RawMessage `json:"asset_selection"`
	// TargetOptions tunes how each run resolves the dynamic selectors among
	// Targets (RFC-068); nil = defaults.
	TargetOptions *scan.TargetOptions `json:"target_options"`
	// Intensity is the probe ceiling (RFC-071): passive, active or
	// intrusive; "" = the tier the tool or workflow probes at.
	Intensity string `json:"intensity" validate:"omitempty,oneof=passive active intrusive"`
	// Depth is how much of the workflow each run executes: passive (only
	// steps that send nothing to the targets), standard or deep; "" =
	// standard. Workflow scans only.
	Depth string `json:"depth" validate:"omitempty,oneof=passive standard deep"`
	// StepParams override capability standard params per workflow step
	// (scan.StepParams); nil = none.
	StepParams     scan.StepParams `json:"step_params"`
	ScanType       string          `json:"scan_type" validate:"required,oneof=workflow single"`
	ScanWorkflowID string          `json:"scan_workflow_id" validate:"omitempty,uuid"`
	ScannerName    string          `json:"scanner_name" validate:"max=100"`
	ScannerConfig  map[string]any  `json:"scanner_config"`
	TargetsPerJob  int             `json:"targets_per_job"`
	ScheduleType   string          `json:"schedule_type" validate:"omitempty,oneof=manual daily weekly monthly crontab rrule once"`
	ScheduleCron   string          `json:"schedule_cron" validate:"max=100"`
	// ScheduleRRule is the RFC 5545 rule of an rrule schedule.
	ScheduleRRule string     `json:"schedule_rrule" validate:"max=500"`
	ScheduleDay   *int       `json:"schedule_day"`
	ScheduleTime  *time.Time `json:"schedule_time"`
	// RunAt is the one run of a once schedule.
	RunAt            *time.Time `json:"run_at"`
	Timezone         string     `json:"timezone" validate:"max=50"`
	Tags             []string   `json:"tags" validate:"max=20,dive,max=50"`
	TenantRunner     bool       `json:"run_on_tenant_runner"`
	SensorPreference string     `json:"sensor_preference" validate:"omitempty,oneof=auto tenant platform"` // Sensor selection mode: auto (default), tenant, platform
	ProfileID        string     `json:"profile_id" validate:"omitempty,uuid"`                              // Optional scan profile (tool configs, quality gates)
	// RuleSources is which detection rules the scan runs: both, platform or
	// tenant; "" inherits the profile's (both without a profile).
	RuleSources    string `json:"rule_sources" validate:"omitempty,oneof=both platform tenant"`
	ScanZoneID     string `json:"scan_zone_id" validate:"omitempty,uuid"`                // Optional: pin targets to one scan zone ("" = Automatic)
	TimeoutSeconds int    `json:"timeout_seconds" validate:"omitempty,min=30,max=86400"` // Max duration (0 = none: the platform 24 h cap applies; min 30, max 86400)
	// Retry config: max_retries=0 disables retry; backoff is initial delay (exponential per attempt)
	MaxRetries          int    `json:"max_retries" validate:"omitempty,min=0,max=10"`
	RetryBackoffSeconds int    `json:"retry_backoff_seconds" validate:"omitempty,min=10,max=86400"`
	CreatedBy           string `json:"created_by" validate:"omitempty,uuid"`
	// StartWhenScopeApproved saves a scan whose direct targets are refused
	// only because pending scope entries cover them; it starts once those
	// entries are approved (scope_wait.go). Ignored when nothing waits.
	StartWhenScopeApproved bool `json:"start_when_scope_approved"`
	// SkipRefusedTargets saves the scan with only the direct targets the
	// scope check allows now and records the others, with their refusal
	// codes, on the scan and its runs (skip_refused.go).
	SkipRefusedTargets bool `json:"skip_refused_targets"`
	// ConfirmLargeRange confirms direct targets that name a range wider than
	// a /16; without it such a scan is refused (LARGE_RANGE_UNCONFIRMED).
	ConfirmLargeRange bool `json:"confirm_large_range"`
}

// CreateScanResult represents the result of creating a scan.
// It includes the scan entity and optional compatibility warnings.
type CreateScanResult struct {
	Scan                 *scan.Scan                 `json:"scan"`
	CompatibilityWarning *AssetCompatibilityPreview `json:"compatibility_warning,omitempty"`
}

// CreateScan creates a new scan.
func (s *Service) CreateScan(ctx context.Context, input CreateScanInput) (*scan.Scan, error) {
	s.logger.Info("creating scan", "name", input.Name, "tenant_id", input.TenantID)

	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	// The rule is checked as the scan's owner: every run resolves it as them.
	selection, _, err := ParseAssetSelection(input.AssetSelection)
	if err != nil {
		return nil, err
	}
	var selectionMatched int
	if selection != nil {
		if selectionMatched, err = s.admitSelection(ctx, tenantID, userIDPtr(input.CreatedBy), selection); err != nil {
			return nil, err
		}
	}

	// Assets by id become direct targets named by the server; from here
	// they are checked exactly like typed targets.
	assetTargets, err := s.resolveAssetTargets(ctx, tenantID, userIDPtr(input.CreatedBy), input.AssetIDs)
	if err != nil {
		return nil, err
	}
	if input.Targets, err = mergeDirectTargets(input.Targets, assetTargets); err != nil {
		return nil, err
	}
	// "Scan the allowed targets, skip the rest": only what the gate allows
	// now goes on; the rest is recorded. The checks below still run.
	var skipped []scan.SkippedTarget
	if input.SkipRefusedTargets {
		if input.Targets, skipped, err = s.partitionRefused(ctx, tenantID, input); err != nil {
			return nil, err
		}
	}

	// Security validations
	if err := s.validateScanSecurityInputs(ctx, tenantID, input); err != nil {
		return nil, err
	}

	// Validate: must have an asset group, a target or a rule
	hasAssetGroup := input.AssetGroupID != "" || len(input.AssetGroupIDs) > 0
	hasTargets := len(input.Targets) > 0
	if !hasAssetGroup && !hasTargets && selection == nil {
		return nil, fmt.Errorf("%w: asset_group_id/asset_group_ids, targets, asset_ids or asset_selection must be provided", shared.ErrValidation)
	}

	// Validate and sanitize targets if provided (SECURITY: SSRF protection)
	// A range up to the organization's widest range (RFC-151); applyCIDRMode
	// then requires live hosts first for one wider than a /16.
	rangeBits, err := s.tenantRangeHostBitsOf(ctx, input.TenantID)
	if err != nil {
		return nil, err
	}
	validatedTargets, err := s.validateScanTargets(ctx, input, rangeBits)
	if err != nil {
		return nil, err
	}
	// A range wider than a /16 only when the caller confirmed its size.
	if err := requireLargeRangeConfirmed(validatedTargets, input.ConfirmLargeRange); err != nil {
		return nil, err
	}

	// Saved to start when its scope is approved: the targets refused only
	// because a pending entry covers them (nil = not eligible).
	place := s.placementFor(ctx, tenantID, scan.SensorPreference(input.SensorPreference), input.TenantRunner, hasAssetGroup || selection != nil, scannerTools(input.ScannerName)...)
	var awaiting map[string]bool
	if input.StartWhenScopeApproved {
		awaiting = s.awaitingScopeTargets(attribution.WithPlacement(ctx, place), tenantID, validatedTargets)
	}
	waitForScope := awaiting != nil
	// The creator may scan only targets in their act scope (D9).
	if err := s.refuseOutOfActScopeAwaiting(ctx, tenantID, userIDPtr(input.CreatedBy), validatedTargets, awaiting); err != nil {
		return nil, err
	}
	// Nothing the tenant has not authorized for active scanning (RFC-036),
	// unless the caller saves it to start when the pending entries that
	// cover the refused targets are approved.
	if !waitForScope {
		if err := s.refuseUnownedTargets(attribution.WithPlacement(ctx, place), tenantID, "scan_create", validatedTargets, IsTakeoverOnlyProbe(input.ScannerName, input.ScannerConfig)); err != nil {
			return nil, err
		}
	}
	if err := s.refuseTierExceeded(ctx, tenantID, input.ScannerName, validatedTargets); err != nil {
		return nil, err
	}

	// Parse and validate asset groups
	assetGroupID, assetGroupIDs, err := s.validateScanAssetGroups(ctx, tenantID, input)
	if err != nil {
		return nil, err
	}

	// Parse scan type
	scanType := scan.ScanType(input.ScanType)
	if scanType != scan.ScanTypeWorkflow && scanType != scan.ScanTypeSingle {
		return nil, fmt.Errorf("%w: invalid scan_type", shared.ErrValidation)
	}

	// Create scan entity
	sc, err := s.createScanEntity(tenantID, input.Name, scanType, assetGroupID, assetGroupIDs, validatedTargets, hasAssetGroup)
	if err != nil {
		return nil, err
	}
	sc.Description = input.Description
	sc.SetSkippedTargets(skipped)
	if selection != nil {
		sc.SetAssetSelection(selection)
		sc.AssetSelectionMatched = &selectionMatched
	}
	if input.TargetOptions != nil {
		if err := sc.SetTargetOptions(*input.TargetOptions); err != nil {
			return nil, err
		}
	}

	// Configure scan type (workflow or single scanner)
	if err := s.configureScanType(ctx, sc, tenantID, scanType, input); err != nil {
		return nil, err
	}
	// Address ranges: live hosts first unless the scan says otherwise.
	if err := s.applyCIDRMode(ctx, sc, input.TargetOptions != nil && input.TargetOptions.CIDRMode != ""); err != nil {
		return nil, err
	}
	// A wildcard selector must be *.<domain> the platform lets anyone cover.
	if err := s.refuseWildcardTargets(ctx, sc); err != nil {
		return nil, err
	}
	// The probe ceiling: nothing in the scan may probe above it.
	if err := s.applyIntensity(ctx, sc, input.Intensity); err != nil {
		return nil, err
	}
	// Passive only: an organization without active scanning saves no scan
	// above passive (the dispatch re-check enforces it again).
	if err := s.requireActiveScanning(ctx, sc); err != nil {
		return nil, err
	}
	// The depth: at least one first step of the workflow must run at it.
	if err := sc.SetDepth(input.Depth); err != nil {
		return nil, err
	}
	if err := s.checkDepthRunsSomething(ctx, sc); err != nil {
		return nil, err
	}
	if err := s.applyStepParams(ctx, sc, input.StepParams); err != nil {
		return nil, err
	}

	// Configure schedule
	if err := configureScanSchedule(sc, input); err != nil {
		return nil, err
	}

	// Set tags and routing
	if len(input.Tags) > 0 {
		sc.SetTags(input.Tags)
	}
	sc.SetRunOnTenantRunner(input.TenantRunner)

	// Check sensor availability (non-blocking warning)
	s.checkScanSensorAvailability(ctx, tenantID, scanType, input)

	// Set sensor preference
	if input.SensorPreference != "" {
		sc.SetSensorPreference(scan.SensorPreference(input.SensorPreference))
	}

	// Scan zone picker: "" = Automatic routing.
	zoneID, err := s.resolveSelectedZone(ctx, tenantID, input.ScanZoneID)
	if err != nil {
		return nil, err
	}
	sc.SetScanZone(zoneID)

	// Max duration: 0 leaves the scan without one (research/122).
	sc.SetTimeoutSeconds(input.TimeoutSeconds)

	// Set retry config (defaults: max_retries=0 disables retry)
	if input.MaxRetries > 0 || input.RetryBackoffSeconds > 0 {
		sc.SetRetryConfig(input.MaxRetries, input.RetryBackoffSeconds)
	}

	// Link scan profile if provided (SQL-level tenant enforcement via GetAccessibleByID)
	if input.ProfileID != "" {
		profileID, err := shared.IDFromString(input.ProfileID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid profile_id", shared.ErrValidation)
		}
		if s.profileRepo != nil {
			// GetAccessibleByID returns ErrNotFound for cross-tenant attempts (no info leak)
			if _, err := s.profileRepo.GetAccessibleByID(ctx, tenantID, profileID); err != nil {
				return nil, fmt.Errorf("scan profile not found: %w", err)
			}
		}
		sc.SetProfileID(&profileID)
	}

	// Rule sources: tenant-only needs the scan's own templates.
	if err := sc.SetRuleSources(input.RuleSources); err != nil {
		return nil, err
	}
	if err := checkScanRuleSources(sc); err != nil {
		return nil, err
	}

	// Set created by. A scheduled scan's runs act as its owner, so one
	// without an owner (an API key that belongs to no user) is refused
	// rather than saved to be refused at every due run.
	if input.CreatedBy != "" {
		createdByID, err := shared.IDFromString(input.CreatedBy)
		if err == nil && !createdByID.IsZero() {
			sc.SetCreatedBy(createdByID)
		}
	}
	if sc.CreatedBy == nil && sc.ScheduleType != scan.ScheduleManual {
		return nil, ErrScheduledScanNeedsOwner
	}

	// Save to repository
	if err := s.scanRepo.Create(ctx, sc); err != nil {
		return nil, err
	}
	if waitForScope {
		now := time.Now().UTC()
		if err := s.scopeWaits.Create(ctx, ScopeWait{
			ScanID: sc.ID, TenantID: tenantID, RequestedBy: sc.CreatedBy, CreatedAt: now, ExpiresAt: now.Add(ScopeWaitTTL),
		}); err != nil {
			// Never keep a scan whose out-of-scope targets nothing waits on.
			if derr := s.scanRepo.Delete(ctx, tenantID, sc.ID); derr != nil {
				s.logger.Error("scope wait: rollback failed", "scan_id", sc.ID.String(), "error", logger.SanitizeError(derr))
			}
			return nil, fmt.Errorf("save scope wait: %w", err)
		}
	}

	if selection != nil {
		s.tagRulesChanged(tenantID)
	}

	// Audit log: scan config created
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID, ActorID: input.CreatedBy},
		auditSelectionChange(NewSuccessEvent(audit.ActionScanConfigCreated, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMessage(fmt.Sprintf("Scan config '%s' created", sc.Name)).
			WithMetadata("scan_type", string(sc.ScanType)).
			WithMetadata("schedule_type", string(sc.ScheduleType)), "", selectionText(selection)))

	s.logger.Info("scan created", "id", sc.ID.String(), "name", sc.Name)
	return sc, nil
}

// changedScannerConfig returns the config an edit would store (masked
// values restored to the stored secrets), or nil when it equals the stored
// config or the edit sends none.
func changedScannerConfig(incoming, stored map[string]any) map[string]any {
	if incoming == nil {
		return nil
	}
	cfg := scan.RestoreRedactedConfigSecrets(incoming, stored)
	a, errA := json.Marshal(cfg)
	b, errB := json.Marshal(stored)
	if errA == nil && errB == nil && bytes.Equal(a, b) {
		return nil
	}
	return cfg
}

// validateScanSecurityInputs validates tags, scanner config, and cron expression.
func (s *Service) validateScanSecurityInputs(ctx context.Context, tenantID shared.ID, input CreateScanInput) error {
	if s.securityValidator == nil {
		return nil
	}

	if len(input.Tags) > 0 {
		result := s.securityValidator.ValidateIdentifiers(input.Tags, 50, "tags")
		if !result.Valid {
			s.logger.Warn("tags validation failed", "tenant_id", input.TenantID, "errors", result.Errors)
			return fmt.Errorf("%w: %s", shared.ErrValidation, result.Errors[0].Message)
		}
	}

	if input.ScannerConfig != nil {
		result := s.securityValidator.ValidateScannerConfig(ctx, tenantID, input.ScannerConfig)
		if !result.Valid {
			s.logger.Warn("scanner config validation failed",
				"tenant_id", input.TenantID,
				"errors", result.Errors)
			return fmt.Errorf("%w: %s", shared.ErrValidation, result.Errors[0].Message)
		}
	}

	if input.ScheduleCron != "" {
		if err := s.securityValidator.ValidateCronExpression(input.ScheduleCron); err != nil {
			s.logger.Warn("cron expression validation failed",
				"tenant_id", input.TenantID,
				"cron", input.ScheduleCron,
				"error", err)
			return fmt.Errorf("%w: %s", shared.ErrValidation, err.Error())
		}
	}

	return nil
}

// validateScanTargets validates and sanitizes scan targets with SSRF protection.
//
// Private addresses are refused, except where the tenant has a scan zone
// covering them (RFC-023 D6): those are scanned only by that zone's sensors.
//
// maxHostBits bounds a range target (validator.WithMaxCIDRHostBits): the
// default /16 for paths that hand ranges to a sensor as typed, the
// organization's widest range for a scan whose run cuts them (RFC-151).
func (s *Service) validateScanTargets(ctx context.Context, input CreateScanInput, maxHostBits int) ([]string, error) {
	if len(input.Targets) == 0 {
		return nil, nil
	}

	targetValidator := validator.NewTargetValidator(
		validator.WithAllowInternalIPs(false),
		validator.WithAllowLocalhost(false),
		validator.WithMaxTargets(1000),
		validator.WithMaxCIDRHostBits(maxHostBits),
	)
	result := targetValidator.ValidateTargets(input.Targets)

	var admitted []string
	if result.HasErrors && len(result.BlockedIPs) > 0 {
		var err error
		if admitted, err = s.admitZonedPrivateTargets(ctx, input.TenantID, result, maxHostBits); err != nil {
			return nil, err
		}
	}

	if result.HasErrors {
		if len(result.BlockedIPs) > 0 {
			s.logger.Warn("SECURITY: blocked internal/localhost targets",
				"tenant_id", input.TenantID,
				"blocked_ips", result.BlockedIPs)
		}
		if len(result.Invalid) > 0 {
			firstError := result.Invalid[0]
			return nil, fmt.Errorf("%w: invalid target '%s': %s",
				shared.ErrValidation, firstError.Original, firstError.Error)
		}
		return nil, fmt.Errorf("%w: invalid targets provided", shared.ErrValidation)
	}

	validated := append(result.GetValidTargetStrings(), admitted...)
	if len(validated) == 0 {
		return nil, fmt.Errorf("%w: no valid targets provided", shared.ErrValidation)
	}

	s.logger.Info("targets validated",
		"tenant_id", input.TenantID,
		"total", result.TotalCount,
		"valid", result.ValidCount)

	return validated, nil
}

// validateScanAssetGroup validates a single asset group ID belongs to the tenant.
func (s *Service) validateScanAssetGroup(ctx context.Context, tenantID shared.ID, tenantIDStr, idStr string) (shared.ID, error) {
	id, err := shared.IDFromString(idStr)
	if err != nil {
		return shared.ID{}, fmt.Errorf("%w: invalid asset_group_id", shared.ErrValidation)
	}

	ag, err := s.assetGroupRepo.GetByID(ctx, id)
	if err != nil {
		return shared.ID{}, fmt.Errorf("asset group not found: %w", err)
	}
	if ag.TenantID() != tenantID {
		s.logger.Warn("SECURITY: cross-tenant asset group access attempt",
			"tenant_id", tenantIDStr,
			"asset_group_tenant_id", ag.TenantID().String())
		return shared.ID{}, fmt.Errorf("%w: asset group not found", shared.ErrNotFound)
	}

	return id, nil
}

// validateScanAssetGroups validates all asset group IDs.
func (s *Service) validateScanAssetGroups(ctx context.Context, tenantID shared.ID, input CreateScanInput) (shared.ID, []shared.ID, error) {
	hasAssetGroup := input.AssetGroupID != "" || len(input.AssetGroupIDs) > 0
	if !hasAssetGroup {
		return shared.ID{}, nil, nil
	}

	var assetGroupID shared.ID
	if input.AssetGroupID != "" {
		id, err := s.validateScanAssetGroup(ctx, tenantID, input.TenantID, input.AssetGroupID)
		if err != nil {
			return shared.ID{}, nil, err
		}
		assetGroupID = id
	}

	var assetGroupIDs []shared.ID
	if len(input.AssetGroupIDs) > 0 {
		assetGroupIDs = make([]shared.ID, 0, len(input.AssetGroupIDs))
		for _, idStr := range input.AssetGroupIDs {
			id, err := s.validateScanAssetGroup(ctx, tenantID, input.TenantID, idStr)
			if err != nil {
				return shared.ID{}, nil, err
			}
			assetGroupIDs = append(assetGroupIDs, id)
		}
		if assetGroupID.IsZero() && len(assetGroupIDs) > 0 {
			assetGroupID = assetGroupIDs[0]
		}
	}

	return assetGroupID, assetGroupIDs, nil
}

// createScanEntity creates the scan domain entity based on targets vs asset groups.
func (s *Service) createScanEntity(
	tenantID shared.ID, name string, scanType scan.ScanType,
	assetGroupID shared.ID, assetGroupIDs []shared.ID,
	validatedTargets []string, hasAssetGroup bool,
) (*scan.Scan, error) {
	var sc *scan.Scan
	var err error

	if len(validatedTargets) > 0 && !hasAssetGroup {
		sc, err = scan.NewScanWithTargets(tenantID, name, validatedTargets, scanType)
	} else {
		sc, err = scan.NewScan(tenantID, name, assetGroupID, scanType)
		if err == nil && len(validatedTargets) > 0 {
			sc.SetTargets(validatedTargets)
		}
	}
	if err != nil {
		return nil, err
	}

	if len(assetGroupIDs) > 0 {
		sc.SetAssetGroupIDs(assetGroupIDs)
	}

	return sc, nil
}

// configureScanType sets up workflow scan workflow or single scanner configuration.
func (s *Service) configureScanType(ctx context.Context, sc *scan.Scan, tenantID shared.ID, scanType scan.ScanType, input CreateScanInput) error {
	if scanType == scan.ScanTypeWorkflow {
		return s.configureWorkflowScan(ctx, sc, tenantID, input.ScanWorkflowID)
	}
	return s.configureSingleScan(ctx, sc, input.ScannerName, input.ScannerConfig, input.TargetsPerJob)
}

// configureWorkflowScan validates and sets up a workflow scan with a scan workflow.
func (s *Service) configureWorkflowScan(ctx context.Context, sc *scan.Scan, tenantID shared.ID, pipelineIDStr string) error {
	if pipelineIDStr == "" {
		return fmt.Errorf("%w: scan_workflow_id is required for workflow type", shared.ErrValidation)
	}
	scanWorkflowID, err := shared.IDFromString(pipelineIDStr)
	if err != nil {
		return fmt.Errorf("%w: invalid scan_workflow_id", shared.ErrValidation)
	}

	// A starter (system) workflow is usable by every tenant, read-only.
	pipelineTemplate, err := s.usableWorkflow(ctx, tenantID, scanWorkflowID)
	if err != nil {
		return err
	}

	steps, err := s.stepRepo.GetByScanWorkflowID(ctx, pipelineTemplate.ID)
	if err != nil {
		return fmt.Errorf("failed to get scan workflow steps: %w", err)
	}
	// A missing, disabled or sensor-less tool never refuses the scan: its
	// step is skipped with the reason when the scan runs (step_support.go).
	// A tool that cannot be a workflow step (a collector or a connector) is
	// a wrong definition and is refused.
	for _, step := range steps {
		if step.Tool != "" {
			stepTool, err := s.toolRepo.GetByName(ctx, tenantID, step.Tool)
			if errors.Is(err, shared.ErrNotFound) || (err == nil && stepTool == nil) {
				continue
			}
			if err != nil {
				return fmt.Errorf("look up the tool of workflow step '%s': %w", step.StepKey, err)
			}
			if stepTool.IsCollector() {
				return fmt.Errorf("%w: workflow step '%s' uses '%s', an asset collector: collectors run on their collector sensor's own schedule and cannot be scanned with",
					shared.ErrValidation, step.StepKey, step.Tool)
			}
			if stepTool.IsConnector() {
				return fmt.Errorf("%w: workflow step '%s' uses '%s', a connector: a connector runs as the scanner of a single scan, not as a workflow step",
					shared.ErrValidation, step.StepKey, step.Tool)
			}
		}
	}

	return sc.SetWorkflow(scanWorkflowID)
}

// configureSingleScan validates and sets up a single scanner scan.
func (s *Service) configureSingleScan(ctx context.Context, sc *scan.Scan, scannerName string, scannerConfig map[string]any, targetsPerJob int) error {
	if scannerName == "" {
		return fmt.Errorf("%w: scanner_name is required for single type", shared.ErrValidation)
	}

	scannerTool, err := s.toolRepo.GetByName(ctx, sc.TenantID, scannerName)
	if err != nil || scannerTool == nil {
		return fmt.Errorf("%w: scanner '%s' not found in tool registry", shared.ErrValidation, scannerName)
	}
	// A disabled scanner does not refuse the scan: a run is refused with
	// TOOL_DISABLED (a blocked run) until the tool is enabled again.
	if scannerTool.IsCollector() {
		return fmt.Errorf("%w: '%s' is an asset collector, not a scanner: collectors run on their collector sensor's own schedule and cannot be scanned with", shared.ErrValidation, scannerName)
	}
	if scannerTool.IsConnector() {
		// A connector scan (RFC-047): its config names the connector
		// integration and the Tenable.sc policy and repository.
		if err := s.validateConnectorScanner(ctx, sc.TenantID, scannerConfig); err != nil {
			return err
		}
	}

	// A credential never goes in a scan's settings (task secrets carry
	// them): refused, naming the keys only.
	if err := scan.RefuseConfigSecrets(scannerConfig); err != nil {
		return err
	}
	if err := s.refuseDisabledOptIns(ctx, sc.TenantID, scannerConfig); err != nil {
		return err
	}
	if err := s.checkToolConfig(ctx, sc.TenantID, scannerName, scannerConfig); err != nil {
		return err
	}

	tpj := max(targetsPerJob, 1)
	return sc.SetSingleScanner(scannerName, scannerConfig, tpj)
}

// sameOnceRun reports whether sc already holds exactly this one-off run.
func sameOnceRun(sc *scan.Scan, runAt *time.Time, timezone string) bool {
	return sc.ScheduleType == scan.ScheduleOnce && sc.ScheduleRunAt != nil && runAt != nil &&
		sc.ScheduleRunAt.Equal(runAt.UTC().Truncate(time.Second)) && sc.ScheduleTimezone == timezone
}

// configureScanSchedule validates and sets the scan schedule.
func configureScanSchedule(sc *scan.Scan, input CreateScanInput) error {
	scheduleType := scan.ScheduleType(input.ScheduleType)
	if scheduleType == "" {
		scheduleType = scan.ScheduleManual
	}
	timezone := input.Timezone
	if timezone == "" {
		timezone = "UTC"
	}

	if err := validateTimezone(timezone); err != nil {
		return fmt.Errorf("%w: %s", shared.ErrValidation, err.Error())
	}

	if scheduleType == scan.ScheduleCrontab && input.ScheduleCron != "" {
		if err := validateCronParseable(input.ScheduleCron); err != nil {
			return fmt.Errorf("%w: invalid cron expression: %s", shared.ErrValidation, err.Error())
		}
	}

	if scheduleType == scan.ScheduleRRule {
		return sc.SetRRuleSchedule(input.ScheduleRRule, timezone)
	}
	if scheduleType == scan.ScheduleOnce {
		return sc.SetOnceSchedule(input.RunAt, timezone, time.Now())
	}
	return sc.SetSchedule(scheduleType, input.ScheduleCron, input.ScheduleDay, input.ScheduleTime, timezone)
}

// checkScanSensorAvailability logs a warning if no sensors are available for the scan.
func (s *Service) checkScanSensorAvailability(ctx context.Context, tenantID shared.ID, scanType scan.ScanType, input CreateScanInput) {
	toolToCheck := input.ScannerName
	if scanType == scan.ScanTypeWorkflow {
		toolToCheck = ""
	}
	sensorAvail := s.sensorSelector.CheckSensorAvailability(ctx, tenantID, toolToCheck, input.TenantRunner)
	if !sensorAvail.Available {
		s.logger.Warn("no sensor available for scan",
			"tenant_id", tenantID.String(),
			"tool", logger.SanitizeValue(toolToCheck),
			"message", sensorAvail.Message,
		)
	}
}

// PreviewScanCompatibility checks asset-scanner compatibility for a scan configuration.
// This is called before scan creation to show warnings about incompatible assets.
// Returns nil if no warning needed (100% compatible or no asset groups).
func (s *Service) PreviewScanCompatibility(
	ctx context.Context,
	tenantID shared.ID,
	scannerName string,
	assetGroupIDs []shared.ID,
) (*AssetCompatibilityPreview, error) {
	// Skip if no target mapping repo configured
	if s.targetMappingRepo == nil {
		return nil, nil
	}

	// Skip if no asset groups
	if len(assetGroupIDs) == 0 {
		return nil, nil
	}

	// Get tool's supported targets
	scannerTool, err := s.toolRepo.GetByName(ctx, tenantID, scannerName)
	if err != nil || scannerTool == nil {
		return nil, nil //nolint:nilerr // Tool not found is expected; skip compatibility check.
	}

	// Skip if tool has no supported_targets defined (scans all)
	if len(scannerTool.SupportedTargets) == 0 {
		return nil, nil
	}

	// Create filter service and get preview
	filterService := NewAssetFilterService(s.targetMappingRepo, s.assetGroupRepo)
	preview, err := filterService.PreviewCompatibility(ctx, scannerTool.SupportedTargets, assetGroupIDs)
	if err != nil {
		s.logger.Warn("failed to preview compatibility",
			"scanner", scannerName,
			"error", err)
		return nil, nil // Don't fail, just skip warning
	}

	// Only return warning if not fully compatible
	if preview.IsFullyCompatible {
		return nil, nil
	}

	return preview, nil
}

// =============================================================================
// Read Operations
// =============================================================================

// GetScan retrieves a scan by ID.
func (s *Service) GetScan(ctx context.Context, tenantID, scanID string) (*scan.Scan, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	sid, err := shared.IDFromString(scanID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid scan id", shared.ErrValidation)
	}

	return s.scanRepo.GetByTenantAndID(ctx, tid, sid)
}

// ListScansInput represents the input for listing scans.
type ListScansInput struct {
	TenantID       string   `json:"tenant_id" validate:"required,uuid"`
	AssetGroupID   string   `json:"asset_group_id" validate:"omitempty,uuid"`
	ScanWorkflowID string   `json:"scan_workflow_id" validate:"omitempty,uuid"`
	ScanType       string   `json:"scan_type" validate:"omitempty,oneof=workflow single"`
	ScheduleType   string   `json:"schedule_type" validate:"omitempty,oneof=manual daily weekly monthly crontab rrule once"`
	Status         string   `json:"status" validate:"omitempty,oneof=active paused disabled"`
	Tags           []string `json:"tags"`
	Search         string   `json:"search" validate:"max=255"`
	// IncludeAdHoc also lists unsaved quick scans (Scan.AdHoc); by default the
	// list holds saved configurations only.
	IncludeAdHoc bool `json:"include_ad_hoc"`
	// Origin narrows the list to people's scans ("user") or to the scans the
	// platform manages ("system"); empty applies no origin filter.
	Origin string `json:"origin" validate:"omitempty,oneof=user system"`
	// Sort is one sort key, `field` or `-field` (scan.ListSortFields); an
	// unknown field is a validation error.
	Sort    string `json:"sort"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
}

// ListScans lists scans with filters.
func (s *Service) ListScans(ctx context.Context, input ListScansInput) (pagination.Result[*scan.Scan], error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return pagination.Result[*scan.Scan]{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	sort, err := scan.ParseListSort(input.Sort)
	if err != nil {
		return pagination.Result[*scan.Scan]{}, err
	}

	origin := scan.Origin(input.Origin)
	if !origin.Valid() {
		return pagination.Result[*scan.Scan]{}, fmt.Errorf("%w: origin must be user or system", shared.ErrValidation)
	}
	filter := scan.Filter{
		TenantID:     &tenantID,
		Tags:         input.Tags,
		Search:       input.Search,
		ExcludeAdHoc: !input.IncludeAdHoc,
		Origin:       origin,
		Sort:         sort,
	}

	if input.AssetGroupID != "" {
		agID, err := shared.IDFromString(input.AssetGroupID)
		if err == nil {
			filter.AssetGroupID = &agID
		}
	}

	if input.ScanWorkflowID != "" {
		pID, err := shared.IDFromString(input.ScanWorkflowID)
		if err == nil {
			filter.ScanWorkflowID = &pID
		}
	}

	if input.ScanType != "" {
		st := scan.ScanType(input.ScanType)
		filter.ScanType = &st
	}

	if input.ScheduleType != "" {
		sct := scan.ScheduleType(input.ScheduleType)
		filter.ScheduleType = &sct
	}

	if input.Status != "" {
		status := scan.Status(input.Status)
		filter.Status = &status
	}

	page := pagination.New(input.Page, input.PerPage)
	return s.scanRepo.List(ctx, filter, page)
}

// GovernanceScans lists up to limit of the tenant's saved scans, newest
// first, and how many it has: what the scan approval rule tester
// evaluates.
func (s *Service) GovernanceScans(ctx context.Context, tenantID shared.ID, limit int) ([]*scan.Scan, int, error) {
	sort, err := scan.ParseListSort("-created_at")
	if err != nil {
		return nil, 0, err
	}
	res, err := s.scanRepo.List(ctx, scan.Filter{TenantID: &tenantID, ExcludeAdHoc: true, Sort: sort}, pagination.New(1, limit))
	if err != nil {
		return nil, 0, err
	}
	return res.Data, int(res.Total), nil
}

// GetStats returns aggregated statistics for scans.
func (s *Service) GetStats(ctx context.Context, tenantID string) (*scan.Stats, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	return s.scanRepo.GetStats(ctx, tid)
}

// =============================================================================
// Update Operations
// =============================================================================

// UpdateScanInput represents the input for updating a scan.
type UpdateScanInput struct {
	TenantID       string         `json:"tenant_id" validate:"required,uuid"`
	ScanID         string         `json:"scan_id" validate:"required,uuid"`
	Name           string         `json:"name" validate:"omitempty,min=1,max=200"`
	Description    string         `json:"description" validate:"max=1000"`
	ScanWorkflowID string         `json:"scan_workflow_id" validate:"omitempty,uuid"`
	ScannerName    string         `json:"scanner_name" validate:"max=100"`
	ScannerConfig  map[string]any `json:"scanner_config"`
	TargetsPerJob  *int           `json:"targets_per_job"`
	// TargetOptions: nil = unchanged (RFC-068).
	TargetOptions *scan.TargetOptions `json:"target_options"`
	// Intensity: "" = unchanged (RFC-071).
	Intensity string `json:"intensity" validate:"omitempty,oneof=passive active intrusive"`
	// Depth: "" = unchanged.
	Depth string `json:"depth" validate:"omitempty,oneof=passive standard deep"`
	// StepParams: nil = unchanged, {} clears.
	StepParams   scan.StepParams `json:"step_params"`
	ScheduleType string          `json:"schedule_type" validate:"omitempty,oneof=manual daily weekly monthly crontab rrule once"`
	ScheduleCron string          `json:"schedule_cron" validate:"max=100"`
	// ScheduleRRule is the RFC 5545 rule of an rrule schedule.
	ScheduleRRule string     `json:"schedule_rrule" validate:"max=500"`
	ScheduleDay   *int       `json:"schedule_day"`
	ScheduleTime  *time.Time `json:"schedule_time"`
	// RunAt is the one run of a once schedule.
	RunAt            *time.Time `json:"run_at"`
	Timezone         string     `json:"timezone" validate:"max=50"`
	Tags             []string   `json:"tags" validate:"max=20,dive,max=50"`
	TenantRunner     *bool      `json:"run_on_tenant_runner"`
	SensorPreference string     `json:"sensor_preference" validate:"omitempty,oneof=auto tenant platform"`
	// ProfileID: pointer with sentinel:
	//   nil           = leave unchanged
	//   pointer to "" = unlink profile
	//   pointer to id = link to profile
	ProfileID *string `json:"profile_id" validate:"omitempty"`
	// RuleSources: nil = leave unchanged, pointer to "" = inherit the
	// profile's, otherwise both, platform or tenant.
	RuleSources *string `json:"rule_sources" validate:"omitempty"`
	// ScanZoneID: nil = leave unchanged, pointer to "" = Automatic routing,
	// pointer to id = pin the scan's targets to that zone.
	ScanZoneID *string `json:"scan_zone_id" validate:"omitempty"`
	// TimeoutSeconds: nil = leave unchanged, 0 = clear the max duration,
	// otherwise min=30 max=86400 (the domain clamps 1-29 up to 30).
	TimeoutSeconds *int `json:"timeout_seconds" validate:"omitempty,min=0,max=86400"`
	// Retry config: nil = leave unchanged
	MaxRetries          *int `json:"max_retries" validate:"omitempty,min=0,max=10"`
	RetryBackoffSeconds *int `json:"retry_backoff_seconds" validate:"omitempty,min=10,max=86400"`
	// Targets: nil = unchanged; otherwise the scan's direct targets become
	// these plus the assets of AssetIDs (edit_targets.go).
	Targets *[]string `json:"targets"`
	// AssetIDs are inventory assets to scan, named by the server (with
	// Targets: given = the direct targets are replaced).
	AssetIDs []string `json:"asset_ids"`
	// AssetSelection: empty = unchanged, null = removed, otherwise the rule
	// that chooses assets at every run.
	AssetSelection json.RawMessage `json:"asset_selection"`
	// AssetGroupIDs: nil = unchanged; otherwise the scan's asset groups.
	AssetGroupIDs *[]string `json:"asset_group_ids"`
	// ActorID is the editing user: the new targets are checked against
	// their act scope and assets are named for them.
	ActorID string `json:"-"`
	// ConfirmLargeRange confirms new direct targets that name a range wider
	// than a /16 (LARGE_RANGE_UNCONFIRMED without it).
	ConfirmLargeRange bool `json:"confirm_large_range"`
}

// UpdateScan updates a scan.
func (s *Service) UpdateScan(ctx context.Context, input UpdateScanInput) (*scan.Scan, error) {
	s.logger.Info("updating scan", "scan_id", input.ScanID)

	sc, err := s.GetScan(ctx, input.TenantID, input.ScanID)
	if err != nil {
		return nil, err
	}
	if err := refuseManaged(sc); err != nil {
		return nil, err
	}
	selection, selectionGiven, err := ParseAssetSelection(input.AssetSelection)
	if err != nil {
		return nil, err
	}
	if err := s.requireSelectionEditor(ctx, sc, input.ActorID, selection != nil); err != nil {
		return nil, err
	}
	selectionBefore := selectionText(sc.AssetSelection)
	// Editing a scan is acting on its targets: the editor must be allowed
	// to scan every direct target (D9), and the groups of somebody else's scan.
	if err := s.refuseOutOfActScope(ctx, sc.TenantID, nil, sc.Targets); err != nil {
		return nil, err
	}
	if err := s.refuseForeignScanOutOfScope(ctx, sc, nil, sc.GetAllAssetGroupIDs()); err != nil {
		return nil, err
	}
	// An edit passes the input checks a new scan passes (tags, scanner
	// config keys and values, cron): without this a scan saved harmless
	// could be edited into a config that create refuses. A value saved back
	// masked is checked as the stored value it keeps; a config sent back
	// unchanged is not checked again, so an older scan stays editable.
	if err := s.validateScanSecurityInputs(ctx, sc.TenantID, CreateScanInput{
		TenantID:      input.TenantID,
		Tags:          input.Tags,
		ScannerConfig: changedScannerConfig(input.ScannerConfig, sc.ScannerConfig),
		ScheduleCron:  input.ScheduleCron,
	}); err != nil {
		return nil, err
	}

	// Update basic fields
	if input.Name != "" || input.Description != "" {
		name := sc.Name
		if input.Name != "" {
			name = input.Name
		}
		description := sc.Description
		if input.Description != "" {
			description = input.Description
		}
		if err := sc.Update(name, description); err != nil {
			return nil, err
		}
	}

	// Update workflow/scanner if provided
	if sc.ScanType == scan.ScanTypeWorkflow && input.ScanWorkflowID != "" {
		scanWorkflowID, err := shared.IDFromString(input.ScanWorkflowID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid scan_workflow_id", shared.ErrValidation)
		}
		tenantID, _ := shared.IDFromString(input.TenantID)
		// A scan already on a workflow keeps it even when that one was retired
		// since; only a different workflow must be usable.
		if sc.ScanWorkflowID == nil || *sc.ScanWorkflowID != scanWorkflowID {
			if _, err := s.usableWorkflow(ctx, tenantID, scanWorkflowID); err != nil {
				return nil, err
			}
		}
		if err := sc.SetWorkflow(scanWorkflowID); err != nil {
			return nil, err
		}
	} else if sc.ScanType == scan.ScanTypeSingle && input.ScannerName != "" {
		targetsPerJob := sc.TargetsPerJob
		if input.TargetsPerJob != nil {
			targetsPerJob = *input.TargetsPerJob
		}
		// A config saved back as it was shown masked keeps the stored
		// secrets instead of storing the mask (scan.RedactConfigSecrets).
		cfg := scan.RestoreRedactedConfigSecrets(input.ScannerConfig, sc.ScannerConfig)
		// A credential never goes in a scan's settings, nor stays there
		// through an edit that saves the masked form back.
		if err := scan.RefuseConfigSecrets(cfg); err != nil {
			return nil, err
		}
		if err := s.refuseDisabledOptIns(ctx, sc.TenantID, cfg); err != nil {
			return nil, err
		}
		if err := s.checkToolConfig(ctx, sc.TenantID, input.ScannerName, cfg); err != nil {
			return nil, err
		}
		if _, connector := s.isConnectorScanner(ctx, sc.TenantID, input.ScannerName); connector {
			if err := s.validateConnectorScanner(ctx, sc.TenantID, cfg); err != nil {
				return nil, err
			}
		}
		if err := sc.SetSingleScanner(input.ScannerName, cfg, targetsPerJob); err != nil {
			return nil, err
		}
	}
	// New targets or asset groups pass the gates a new scan's pass, as the
	// editor, against the scan's (possibly new) scanner.
	if selectionGiven {
		if err := s.applySelectionEdit(ctx, sc, selection); err != nil {
			return nil, err
		}
	}
	if input.targetsChanged() {
		if err := s.applyTargetEdit(ctx, sc, input); err != nil {
			return nil, err
		}
	}
	// The scan's wildcard selectors must still be valid.
	if err := s.refuseWildcardTargets(ctx, sc); err != nil {
		return nil, err
	}
	// A new intensity, workflow or scanner: everything must still fit
	// under the ceiling.
	if input.Intensity != "" || input.ScanWorkflowID != "" || input.ScannerName != "" {
		requested := input.Intensity
		if requested == "" {
			requested = string(sc.EffectiveIntensity())
		}
		if err := s.applyIntensity(ctx, sc, requested); err != nil {
			return nil, err
		}
		if err := s.requireActiveScanning(ctx, sc); err != nil {
			return nil, err
		}
	}
	// A new depth or workflow: a first step must still run at the depth.
	if input.Depth != "" || input.ScanWorkflowID != "" {
		if input.Depth != "" {
			if err := sc.SetDepth(input.Depth); err != nil {
				return nil, err
			}
		}
		if err := s.checkDepthRunsSomething(ctx, sc); err != nil {
			return nil, err
		}
	}
	// Step params are checked against the (possibly new) workflow, also
	// when only the workflow changed: a stale entry would never apply.
	if input.StepParams != nil {
		if err := s.applyStepParams(ctx, sc, input.StepParams); err != nil {
			return nil, err
		}
	} else if input.ScanWorkflowID != "" && len(sc.StepParams) > 0 {
		if err := s.applyStepParams(ctx, sc, sc.StepParams); err != nil {
			return nil, err
		}
	}
	if input.TargetOptions != nil {
		// An edit keeps the scan's CIDR mode unless it names one (decision
		// A1): a scan saved before live hosts first existed keeps sweeping
		// when it is edited, and switches only when a person chooses it.
		opts := *input.TargetOptions
		if opts.CIDRMode == "" {
			opts.CIDRMode = sc.TargetOptions.CIDRMode
		}
		if err := sc.SetTargetOptions(opts); err != nil {
			return nil, err
		}
	}
	// The CIDR mode is settled again whenever what decides it changed (the
	// targets, the target options, the workflow or the scanner) or the scan
	// finds live hosts first: a range wider than a /16 must keep running
	// live hosts first through a scan that finds hosts.
	if input.targetsChanged() || input.TargetOptions != nil || input.ScanWorkflowID != "" ||
		input.ScannerName != "" || sc.TargetOptions.CIDRMode == scan.CIDRModeLiveness {
		if err := s.applyCIDRMode(ctx, sc, true); err != nil {
			return nil, err
		}
	}

	// Update schedule if provided. SetSchedule refuses what the scheduler
	// cannot honor (unparseable cron, unknown timezone); the security check
	// on the cron string is the one CreateScan runs, which updates skipped.
	if input.ScheduleType != "" {
		if input.ScheduleCron != "" && s.securityValidator != nil {
			if err := s.securityValidator.ValidateCronExpression(input.ScheduleCron); err != nil {
				return nil, fmt.Errorf("%w: %s", shared.ErrValidation, err.Error())
			}
		}
		scheduleType := scan.ScheduleType(input.ScheduleType)
		timezone := input.Timezone
		if timezone == "" {
			timezone = sc.ScheduleTimezone
		}
		var err error
		switch {
		case scheduleType == scan.ScheduleRRule:
			err = sc.SetRRuleSchedule(input.ScheduleRRule, timezone)
		case scheduleType == scan.ScheduleOnce && sameOnceRun(sc, input.RunAt, timezone):
			// The stored one-off run, sent back unchanged with other edits:
			// kept as is, even once it has run (its time is then past).
		case scheduleType == scan.ScheduleOnce:
			err = sc.SetOnceSchedule(input.RunAt, timezone, time.Now())
		default:
			err = sc.SetSchedule(scheduleType, input.ScheduleCron, input.ScheduleDay, input.ScheduleTime, timezone)
		}
		if err != nil {
			return nil, err
		}
	}

	// Update tags if provided
	if input.Tags != nil {
		sc.SetTags(input.Tags)
	}

	// Update tenant runner flag if provided
	if input.TenantRunner != nil {
		sc.SetRunOnTenantRunner(*input.TenantRunner)
	}

	// Update sensor preference if provided
	if input.SensorPreference != "" {
		sc.SetSensorPreference(scan.SensorPreference(input.SensorPreference))
	}

	// Update the scan zone picker if provided (sentinel: empty = Automatic)
	if input.ScanZoneID != nil {
		zoneID, err := s.resolveSelectedZone(ctx, sc.TenantID, *input.ScanZoneID)
		if err != nil {
			return nil, err
		}
		sc.SetScanZone(zoneID)
	}

	// Update timeout if provided (validation enforces min=30, max=86400)
	if input.TimeoutSeconds != nil {
		sc.SetTimeoutSeconds(*input.TimeoutSeconds)
	}

	// Update retry config if either field is provided
	if input.MaxRetries != nil || input.RetryBackoffSeconds != nil {
		maxRetries := sc.MaxRetries
		if input.MaxRetries != nil {
			maxRetries = *input.MaxRetries
		}
		backoff := sc.RetryBackoffSeconds
		if input.RetryBackoffSeconds != nil {
			backoff = *input.RetryBackoffSeconds
		}
		sc.SetRetryConfig(maxRetries, backoff)
	}

	// Update profile link if provided (sentinel: empty string = unlink)
	if input.ProfileID != nil {
		if *input.ProfileID == "" {
			sc.SetProfileID(nil)
		} else {
			profileID, err := shared.IDFromString(*input.ProfileID)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid profile_id", shared.ErrValidation)
			}
			tenantID, _ := shared.IDFromString(input.TenantID)
			if s.profileRepo != nil {
				// GetAccessibleByID enforces tenant scope at SQL layer (defense-in-depth)
				if _, err := s.profileRepo.GetAccessibleByID(ctx, tenantID, profileID); err != nil {
					return nil, fmt.Errorf("scan profile not found: %w", err)
				}
			}
			sc.SetProfileID(&profileID)
		}
	}

	// Rule sources: nil leaves them; tenant-only needs the scan's own
	// templates, whichever of the two changed.
	if input.RuleSources != nil {
		if err := sc.SetRuleSources(*input.RuleSources); err != nil {
			return nil, err
		}
	}
	if err := checkScanRuleSources(sc); err != nil {
		return nil, err
	}

	// Save to repository
	if err := refuseUnreadableSettings(sc); err != nil {
		return nil, err
	}
	if err := s.scanRepo.Update(ctx, sc); err != nil {
		return nil, err
	}

	if selectionGiven {
		s.tagRulesChanged(sc.TenantID)
	}

	// Audit log: scan config updated
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID},
		auditSelectionChange(NewSuccessEvent(audit.ActionScanConfigUpdated, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMessage(updatedMessage(sc, input.StepParams != nil)), selectionBefore, selectionText(sc.AssetSelection)))

	s.logger.Info("scan updated", "id", sc.ID.String())
	return sc, nil
}

// =============================================================================
// Delete Operations
// =============================================================================

// DeleteScan deletes a scan.
func (s *Service) DeleteScan(ctx context.Context, tenantID, scanID string) error {
	s.logger.Info("deleting scan", "scan_id", scanID)

	sc, err := s.GetScan(ctx, tenantID, scanID)
	if err != nil {
		return err
	}
	if err := refuseManaged(sc); err != nil {
		return err
	}

	scanName := sc.Name

	if err := s.scanRepo.Delete(ctx, sc.TenantID, sc.ID); err != nil {
		return err
	}
	if sc.AssetSelection != nil {
		s.tagRulesChanged(sc.TenantID)
	}

	// Audit log: scan config deleted
	s.logAudit(ctx, AuditContext{TenantID: tenantID},
		NewSuccessEvent(audit.ActionScanConfigDeleted, audit.ResourceTypeScanConfig, scanID).
			WithResourceName(scanName).
			WithMessage(fmt.Sprintf("Scan config '%s' deleted", scanName)))

	s.logger.Info("scan deleted", "id", sc.ID.String())
	return nil
}

// =============================================================================
// Status Operations
// =============================================================================

// ActivateScan activates a scan.
func (s *Service) ActivateScan(ctx context.Context, tenantID, scanID string) (*scan.Scan, error) {
	sc, err := s.GetScan(ctx, tenantID, scanID)
	if err != nil {
		return nil, err
	}
	if err := refuseManaged(sc); err != nil {
		return nil, err
	}

	// Its scheduled runs start again, as its owner.
	if err := s.refuseForeignScanOutOfScope(ctx, sc, sc.Targets, sc.GetAllAssetGroupIDs()); err != nil {
		return nil, err
	}

	// A scheduled scan without an owner would be refused and paused again
	// at its next due run: an administrator takes ownership first.
	if sc.ScheduleType != scan.ScheduleManual {
		switch s.OwnerState(ctx, sc) {
		case OwnerStateMissing:
			return nil, ErrScanHasNoOwner
		case OwnerStateInactive:
			return nil, ErrScanOwnerInactive
		}
	}

	if err := refuseUnreadableSettings(sc); err != nil {
		return nil, err
	}

	previousStatus := string(sc.Status)
	if err := sc.Activate(); err != nil {
		return nil, err
	}

	if err := s.scanRepo.Update(ctx, sc); err != nil {
		return nil, err
	}

	s.logger.Info("scan activated", "id", sc.ID.String())
	s.logAudit(ctx, AuditContext{TenantID: tenantID},
		NewSuccessEvent(audit.ActionScanConfigActivated, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMetadata("previous_status", previousStatus))
	return sc, nil
}

// PauseScan pauses a scan.
func (s *Service) PauseScan(ctx context.Context, tenantID, scanID string) (*scan.Scan, error) {
	sc, err := s.GetScan(ctx, tenantID, scanID)
	if err != nil {
		return nil, err
	}
	if err := refuseManaged(sc); err != nil {
		return nil, err
	}

	previousStatus := string(sc.Status)
	if err := sc.Pause(); err != nil {
		return nil, err
	}

	if err := s.scanRepo.Update(ctx, sc); err != nil {
		return nil, err
	}

	s.logger.Info("scan paused", "id", sc.ID.String())
	s.logAudit(ctx, AuditContext{TenantID: tenantID},
		NewSuccessEvent(audit.ActionScanConfigPaused, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMetadata("previous_status", previousStatus))
	return sc, nil
}

// DisableScan disables a scan.
func (s *Service) DisableScan(ctx context.Context, tenantID, scanID string) (*scan.Scan, error) {
	sc, err := s.GetScan(ctx, tenantID, scanID)
	if err != nil {
		return nil, err
	}
	if err := refuseManaged(sc); err != nil {
		return nil, err
	}

	previousStatus := string(sc.Status)
	if err := sc.Disable(); err != nil {
		return nil, err
	}

	if err := s.scanRepo.Update(ctx, sc); err != nil {
		return nil, err
	}

	s.logger.Info("scan disabled", "id", sc.ID.String())
	s.logAudit(ctx, AuditContext{TenantID: tenantID},
		NewSuccessEvent(audit.ActionScanConfigDisabled, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMetadata("previous_status", previousStatus))
	return sc, nil
}

// =============================================================================
// Clone Operations
// =============================================================================

// CloneScan clones a scan with a new name. The person cloning becomes the
// clone's owner (created_by): its scheduled runs act with their scope, never
// as the system (research 21b H2, RFC-050 W2). Their act scope is checked on
// the clone's direct targets like on a create.
func (s *Service) CloneScan(ctx context.Context, tenantID, scanID, newName, actorID string, admit ...func(*scan.Scan) error) (*scan.Scan, error) {
	s.logger.Info("cloning scan", "scan_id", logger.SanitizeValue(scanID), "new_name", logger.SanitizeValue(newName))

	actor, err := shared.IDFromString(actorID)
	if err != nil || actor.IsZero() {
		return nil, ErrScanActorRequired
	}

	sc, err := s.GetScan(ctx, tenantID, scanID)
	if err != nil {
		return nil, err
	}
	for _, check := range admit {
		if err := check(sc); err != nil {
			return nil, err
		}
	}
	if err := s.refuseOutOfActScope(ctx, sc.TenantID, &actor, sc.Targets); err != nil {
		return nil, err
	}
	// A stored credential is never copied into a new scan.
	if err := scan.RefuseConfigSecrets(sc.ScannerConfig); err != nil {
		return nil, err
	}

	// A clone is a new scan of the same targets: the same ownership check
	// as a create (RFC-036).
	if err := s.refuseUnownedTargets(s.withScanPlacement(ctx, sc), sc.TenantID, "scan_clone", sc.Targets, IsTakeoverOnlyProbe(sc.ScannerName, sc.ScannerConfig)); err != nil {
		return nil, err
	}

	// The same probe gate as a create: the scope tier ceiling of the
	// targets, for the scan's scanner.
	if err := s.refuseTierExceeded(ctx, sc.TenantID, sc.ScannerName, sc.Targets); err != nil {
		return nil, err
	}

	// The copy's rule is resolved as the person cloning, never as the owner of
	// the original. One that cannot be read is not copied as "no rule".
	if sc.SettingUnreadable("asset_selection") {
		return nil, errSelectionUnreadable
	}
	var selectionMatched *int
	if sc.AssetSelection != nil {
		n, err := s.admitSelection(ctx, sc.TenantID, &actor, sc.AssetSelection)
		if err != nil {
			return nil, err
		}
		selectionMatched = &n
	}

	clone := sc.Clone(newName)
	clone.SetCreatedBy(actor)
	clone.AssetSelectionMatched = selectionMatched
	if sc.IsManaged() {
		// The copy is a scan its owner runs: it never carries the platform's
		// own marker tags.
		clone.SetTags(withoutPlatformTags(clone.Tags))
	}

	if err := s.scanRepo.Create(ctx, clone); err != nil {
		return nil, err
	}

	if clone.AssetSelection != nil {
		s.tagRulesChanged(clone.TenantID)
	}

	s.logAudit(ctx, AuditContext{TenantID: tenantID, ActorID: actorID},
		auditSelectionChange(NewSuccessEvent(audit.ActionScanConfigCreated, audit.ResourceTypeScanConfig, clone.ID.String()).
			WithResourceName(clone.Name).
			WithMessage(fmt.Sprintf("Scan config '%s' cloned from '%s'", clone.Name, sc.Name)).
			WithMetadata("cloned_from", sc.ID.String()), "", selectionText(clone.AssetSelection)))

	s.logger.Info("scan cloned", "original_id", sc.ID.String(), "clone_id", clone.ID.String())
	return clone, nil
}

// =============================================================================
// Bulk Operations
// =============================================================================

// BulkActionResult represents the result of a bulk action.
type BulkActionResult struct {
	Successful []string `json:"successful"` // IDs that were successfully updated
	Failed     []struct {
		ID    string `json:"id"`
		Error string `json:"error"`
	} `json:"failed"` // IDs that failed with error messages
}

// BulkActivate activates multiple scans.
func (s *Service) BulkActivate(ctx context.Context, tenantID string, scanIDs []string) (*BulkActionResult, error) {
	s.logger.Info("bulk activating scans", "count", len(scanIDs), "tenant_id", tenantID)
	return s.bulkStatusChange(ctx, tenantID, scanIDs, "activate")
}

// BulkPause pauses multiple scans.
func (s *Service) BulkPause(ctx context.Context, tenantID string, scanIDs []string) (*BulkActionResult, error) {
	s.logger.Info("bulk pausing scans", "count", len(scanIDs), "tenant_id", tenantID)
	return s.bulkStatusChange(ctx, tenantID, scanIDs, "pause")
}

// BulkDisable disables multiple scans.
func (s *Service) BulkDisable(ctx context.Context, tenantID string, scanIDs []string) (*BulkActionResult, error) {
	s.logger.Info("bulk disabling scans", "count", len(scanIDs), "tenant_id", tenantID)
	return s.bulkStatusChange(ctx, tenantID, scanIDs, "disable")
}

// BulkDelete deletes multiple scans.
func (s *Service) BulkDelete(ctx context.Context, tenantID string, scanIDs []string) (*BulkActionResult, error) {
	s.logger.Info("bulk deleting scans", "count", len(scanIDs), "tenant_id", tenantID)

	result := &BulkActionResult{
		Successful: make([]string, 0),
		Failed: make([]struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		}, 0),
	}

	for _, scanID := range scanIDs {
		err := s.DeleteScan(ctx, tenantID, scanID)
		if err != nil {
			result.Failed = append(result.Failed, struct {
				ID    string `json:"id"`
				Error string `json:"error"`
			}{ID: scanID, Error: err.Error()})
		} else {
			result.Successful = append(result.Successful, scanID)
		}
	}

	s.logger.Info("bulk delete completed",
		"successful", len(result.Successful),
		"failed", len(result.Failed))

	return result, nil
}

// bulkStatusChange handles bulk status changes (activate/pause/disable).
func (s *Service) bulkStatusChange(ctx context.Context, tenantID string, scanIDs []string, action string) (*BulkActionResult, error) {
	result := &BulkActionResult{
		Successful: make([]string, 0),
		Failed: make([]struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		}, 0),
	}

	for _, scanID := range scanIDs {
		var err error
		switch action {
		case "activate":
			_, err = s.ActivateScan(ctx, tenantID, scanID)
		case "pause":
			_, err = s.PauseScan(ctx, tenantID, scanID)
		case "disable":
			_, err = s.DisableScan(ctx, tenantID, scanID)
		}

		if err != nil {
			result.Failed = append(result.Failed, struct {
				ID    string `json:"id"`
				Error string `json:"error"`
			}{ID: scanID, Error: err.Error()})
		} else {
			result.Successful = append(result.Successful, scanID)
		}
	}

	s.logger.Info("bulk status change completed",
		"action", action,
		"successful", len(result.Successful),
		"failed", len(result.Failed))

	return result, nil
}

// =============================================================================
// Cascade Deactivation
// =============================================================================

// DeactivateScansByScanWorkflow pauses all active scans that use the specified scan workflow.
// This implements the ScanDeactivator interface for cascade deactivation.
// Scans are paused (not disabled) so they can be easily resumed when the scan workflow is reactivated.
// Returns the count of paused scans.
func (s *Service) DeactivateScansByScanWorkflow(ctx context.Context, scanWorkflowID shared.ID) (int, error) {
	// Find all scans using this scan workflow
	scans, err := s.scanRepo.ListByScanWorkflowID(ctx, scanWorkflowID)
	if err != nil {
		return 0, fmt.Errorf("failed to list scans by scan workflow: %w", err)
	}

	pausedCount := 0
	for _, sc := range scans {
		// Skip if already paused or disabled
		if sc.Status != scan.StatusActive {
			continue
		}

		// Pause the scan (not disable - so it can be resumed)
		if err := sc.Pause(); err != nil {
			s.logger.Warn("failed to pause scan for scan workflow",
				"scan_id", sc.ID.String(),
				"scan_workflow_id", scanWorkflowID.String(),
				"error", err)
			continue
		}

		if err := s.scanRepo.Update(ctx, sc); err != nil {
			s.logger.Warn("failed to save paused scan for scan workflow",
				"scan_id", sc.ID.String(),
				"scan_workflow_id", scanWorkflowID.String(),
				"error", err)
			continue
		}

		s.logger.Info("scan paused due to scan workflow deactivation",
			"scan_id", sc.ID.String(),
			"scan_name", sc.Name,
			"scan_workflow_id", scanWorkflowID.String())
		pausedCount++
	}

	return pausedCount, nil
}

// withoutPlatformTags drops the tags that mark managed scans.
func withoutPlatformTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		if t != CoverageTag && t != EnrichmentTag {
			out = append(out, t)
		}
	}
	return out
}

// updatedMessage is the audit text of a scan update; a change of the step
// params says so and lists the entries (keys only: the values are in the
// scan).
func updatedMessage(sc *scan.Scan, stepParamsChanged bool) string {
	msg := fmt.Sprintf("Scan config '%s' updated", sc.Name)
	if !stepParamsChanged {
		return msg
	}
	keys := make([]string, 0, len(sc.StepParams))
	for k := range sc.StepParams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return msg + "; step params cleared"
	}
	return msg + "; step params set for " + strings.Join(keys, ", ")
}

// refuseUnreadableSettings refuses to activate, or save an edit of, a scan
// whose stored settings could not be read until each one is supplied again:
// otherwise the scan would run, or be saved, with defaults in their place
// (its own step params, the targets it leaves out). Pausing and disabling
// stay allowed.
func refuseUnreadableSettings(sc *scan.Scan) error {
	if sc.SettingsUnreadable == "" {
		return nil
	}
	return fmt.Errorf("%w: this scan's saved settings (%s) could not be read; set them again before saving or activating it",
		shared.ErrValidation, sc.SettingsUnreadable)
}
