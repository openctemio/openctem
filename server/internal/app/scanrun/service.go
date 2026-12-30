// Package scan workflow provides scan workflow management services.
package scanrun

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scanprofile"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Concurrent run limits to prevent resource exhaustion.
const (
	// MaxConcurrentRunsPerScanWorkflow is the maximum concurrent runs per scan workflow.
	MaxConcurrentRunsPerScanWorkflow = 5

	// MaxConcurrentRunsPerTenant is the maximum concurrent runs per tenant.
	MaxConcurrentRunsPerTenant = 50

	// Activation change constants for audit logging.
	activationChangeActivated   = "activated"
	activationChangeDeactivated = "deactivated"
)

// ========== Interfaces ==========

// TransactionDB defines the interface for database transaction support.
type TransactionDB interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// ScanDeactivator interface for cascade deactivation when scan workflows are disabled.
type ScanDeactivator interface {
	DeactivateScansByScanWorkflow(ctx context.Context, scanWorkflowID shared.ID) (int, error)
}

// ScanRunRecorder refreshes the run summary of the scan that spawned a run
// (last run, counters) from its runs once the run has finished, so the scan
// never reads "never run" after a run that just completed. Optional: a
// workflow run with no ScanID (or no recorder wired) skips it. Satisfied by
// *postgres.ScanRepository.RefreshRunSummary.
type ScanRunRecorder interface {
	RefreshRunSummary(ctx context.Context, tenantID, scanID shared.ID) error
}

// SecurityValidator interface for security validation.
type SecurityValidator interface {
	ValidateIdentifier(value string, maxLen int, fieldName string) *ValidationResult
	ValidateIdentifiers(values []string, maxLen int, fieldName string) *ValidationResult
	ValidateStepConfig(ctx context.Context, tenantID shared.ID, tool string, capabilities []string, config map[string]any) *ValidationResult
	ValidateCommandPayload(ctx context.Context, tenantID shared.ID, payload map[string]any) *ValidationResult
}

// ValidationResult represents the result of a validation.
type ValidationResult struct {
	Valid  bool
	Errors []ValidationError
}

// ValidationError represents a validation error.
type ValidationError struct {
	Field   string
	Message string
	Code    string
}

// AuditService interface for audit logging.
type AuditService interface {
	LogEvent(ctx context.Context, actx AuditContext, event AuditEvent) error
}

// AuditContext contains context for audit logging.
type AuditContext struct {
	TenantID string
	ActorID  string
}

// AuditEvent represents an audit event.
type AuditEvent struct {
	Action       audit.Action
	ResourceType audit.ResourceType
	ResourceID   string
	ResourceName string
	Message      string
	Success      bool
	Error        error
	Metadata     map[string]any
}

// NewSuccessEvent creates a success audit event.
func NewSuccessEvent(action audit.Action, resourceType audit.ResourceType, resourceID string) AuditEvent {
	return AuditEvent{
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Success:      true,
		Metadata:     make(map[string]any),
	}
}

// NewFailureEvent creates a failure audit event.
func NewFailureEvent(action audit.Action, resourceType audit.ResourceType, resourceID string, err error) AuditEvent {
	return AuditEvent{
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Success:      false,
		Error:        err,
		Metadata:     make(map[string]any),
	}
}

// WithResourceName sets the resource name.
func (e AuditEvent) WithResourceName(name string) AuditEvent {
	e.ResourceName = name
	return e
}

// WithMessage sets the message.
func (e AuditEvent) WithMessage(msg string) AuditEvent {
	e.Message = msg
	return e
}

// WithMetadata adds metadata.
func (e AuditEvent) WithMetadata(key string, value any) AuditEvent {
	if e.Metadata == nil {
		e.Metadata = make(map[string]any)
	}
	e.Metadata[key] = value
	return e
}

// SensorSelector interface for sensor selection.
type SensorSelector interface {
	SelectSensor(ctx context.Context, req SelectSensorRequest) (*SelectSensorResult, error)
	CanUsePlatformSensors(ctx context.Context, tenantID shared.ID) (bool, string)
}

// SelectSensorRequest represents a request to select a sensor.
type SelectSensorRequest struct {
	TenantID     shared.ID
	Capabilities []string
	Tool         string
	Mode         SelectMode
	AllowQueue   bool
}

// SelectMode represents the sensor selection mode.
type SelectMode int

const (
	// SelectTenantFirst tries tenant sensors first, then platform.
	SelectTenantFirst SelectMode = iota
)

// SelectSensorResult represents the result of sensor selection.
type SelectSensorResult struct {
	Sensor     *sensor.Sensor
	IsPlatform bool
}

// Service handles scan workflow-related business operations.
// SharedUseObserver receives the anomaly signals of shared sensor use
// (*scanpolicy.Service). It never refuses and never blocks.
type SharedUseObserver interface {
	ObserveSharedTargets(ctx context.Context, tenantID shared.ID, targets []string)
}

// SetSharedUseObserver wires the observer.
func (s *Service) SetSharedUseObserver(o SharedUseObserver) { s.sharedUse = o }

// StepGate says why a workflow step must not run for a tenant ("" = it
// may): an organization switch the step needs is off (scan.Service).
type StepGate interface {
	StepSkipReason(ctx context.Context, tenantID shared.ID, step *scanworkflow.Step) string
	// StepSensorSkip is the skip of a step whose job no sensor of the
	// organization (in zoneID when set) could ever take.
	StepSensorSkip(ctx context.Context, tenantID shared.ID, zoneID *shared.ID, tool string, step *scanworkflow.Step) (scanapp.StepSkip, bool)
}

// SetStepGate sets the gate. Without one a step is never skipped by it.
func (s *Service) SetStepGate(g StepGate) { s.stepGate = g }

// stepGateReason is the gate's reason to skip the step ("" = run it).
func (s *Service) stepGateReason(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step) string {
	if s.stepGate == nil {
		return ""
	}
	return s.stepGate.StepSkipReason(ctx, run.TenantID, step)
}

type Service struct {
	// sharedUse receives the targets of every step job queued for shared
	// sensors (anomaly signals, docs/rfcs/RFC-100-shared-sensors.md §9);
	// nil: none.
	sharedUse SharedUseObserver
	// stepGate skips a step an organization switch holds off (nil = none).
	stepGate StepGate
	// toolConfig checks a pinned step's tool options against the sensors'
	// tool settings (WithToolConfigChecker).
	toolConfig ToolConfigChecker
	// runnableTools: which tools an online sensor may run now (CheckSteps warnings).
	runnableTools RunnableTools
	// draftRepo stores the builder drafts (draft.go).
	draftRepo         scanworkflow.DraftRepository
	templateRepo      scanworkflow.Repository
	stepRepo          scanworkflow.StepRepository
	runRepo           scanrun.RunRepository
	stepRunRepo       scanrun.StepRunRepository
	sensorRepo        sensor.Repository
	commandRepo       command.Repository
	toolRepo          tool.Repository // For deriving capabilities from tools
	securityValidator SecurityValidator
	sensorSelector    SensorSelector    // Optional: for platform sensor support
	pathGate          PathDiscoveryGate // nil: path discovery steps are skipped (path_discovery.go)
	auditService      AuditService
	scanDeactivator   ScanDeactivator           // Optional: for cascade scan deactivation
	scanRunRecorder   ScanRunRecorder           // Optional: records run outcome back onto the scan
	runCompleted      RunCompletedCallback      // Optional: fires scan_completed automation
	db                TransactionDB             // Optional: for transaction support
	targetGate        TargetGate                // checks run-context targets; nil refuses runs that carry targets
	assetRefChecker   AssetRefChecker           // tenant + scope check of a run's asset_id; nil refuses runs that carry one
	hops              scanrun.HopRepository     // stage chaining (hop_router.go); nil keeps every step on the run's seeds
	endpoints         EndpointSelector          // incremental web scanning (web_endpoints.go)
	nameAddresses     NameAddressReader         // resolution relations for host-affine chunks (host_chunks.go); nil: keys only
	runNotifier       RunNotifier               // live run updates (run_notify.go); nil: none
	versions          scanworkflow.VersionStore // runs pinned to the workflow version they started with; nil reads the live workflow
	lineage           scanworkflow.LineageStore // lineage of tenant copies of system templates (template_update.go); nil offers no updates
	streaming         bool                      // stage streaming (stream.go); off: every chained step waits for its predecessors
	logger            *logger.Logger

	// Quality Gate dependencies (optional)
	scanProfileRepo scanprofile.Repository
	findingRepo     vulnerability.FindingRepository
}

// Option is a functional option for Service.
type Option func(*Service)

// WithVersionStore pins each run to the scan workflow version it starts
// with (research/62 P0-10).
func WithVersionStore(store scanworkflow.VersionStore) Option {
	return func(s *Service) { s.versions = store }
}

// runWorkflow is the workflow a run executes: its pinned version of the
// workflow, so an edit made while it runs changes the next run only.
func (s *Service) runWorkflow(ctx context.Context, run *scanrun.Run) (*scanworkflow.Workflow, error) {
	live, err := s.templateRepo.GetWithSteps(ctx, run.ScanWorkflowID)
	if err != nil {
		return nil, err
	}
	return scanrun.PinnedWorkflow(ctx, s.versions, run, live)
}

// ToolConfigChecker checks a step's tool options against the tenant's own
// sensors for that tool, as they will resolve them
// (sensor.SensorService.CheckScanToolConfig): an error wrapping
// shared.ErrValidation refuses the config.
type ToolConfigChecker interface {
	CheckScanToolConfig(ctx context.Context, tenantID shared.ID, tool string, config map[string]any) error
}

// WithToolConfigChecker makes adding or editing a step pinned to a tool
// check its options against the sensors' tool settings.
func WithToolConfigChecker(c ToolConfigChecker) Option {
	return func(s *Service) { s.toolConfig = c }
}

// checkStepToolConfig checks a step pinned to a tool (a step that picks its
// tool at run time has no one schema to check against).
func (s *Service) checkStepToolConfig(ctx context.Context, tenantID shared.ID, input AddStepInput) error {
	if s.toolConfig == nil || input.Tool == "" || len(input.Config) == 0 {
		return nil
	}
	if err := s.toolConfig.CheckScanToolConfig(ctx, tenantID, input.Tool, input.Config); err != nil {
		return fmt.Errorf("%s: %w", stepMessage(input, "tool options"), err)
	}
	return nil
}

// WithAuditService sets the audit service for Service.
func WithAuditService(auditService AuditService) Option {
	return func(s *Service) {
		s.auditService = auditService
	}
}

// WithDB sets the database for transaction support.
func WithDB(db TransactionDB) Option {
	return func(s *Service) {
		s.db = db
	}
}

// WithSensorSelector sets the sensor selector for platform sensor support.
func WithSensorSelector(selector SensorSelector) Option {
	return func(s *Service) {
		s.sensorSelector = selector
	}
}

// WithToolRepo sets the tool repository for deriving capabilities from tools.
func WithToolRepo(toolRepo tool.Repository) Option {
	return func(s *Service) {
		s.toolRepo = toolRepo
	}
}

// WithQualityGate sets the dependencies for quality gate evaluation.
func WithQualityGate(profileRepo scanprofile.Repository, findingRepo vulnerability.FindingRepository) Option {
	return func(s *Service) {
		s.scanProfileRepo = profileRepo
		s.findingRepo = findingRepo
	}
}

// WithScanDeactivator sets the scan deactivator for cascade deactivation.
func WithScanDeactivator(deactivator ScanDeactivator) Option {
	return func(s *Service) {
		s.scanDeactivator = deactivator
	}
}

// TargetGate applies a scan trigger's target checks (private-range policy,
// scope exclusions, scan zones) to the targets a scan run is started
// with. Implemented by *scan.Service.
type TargetGate interface {
	ResolveDispatchTargets(ctx context.Context, in scanapp.DispatchTargetsInput) (*scanapp.DispatchTargets, error)
}

// StepTargetFilter gates a run's typed targets for one step's tool: a step is handed only the targets its tool can scan.
// A target gate that implements it (*scan.Service does) is used at every
// step dispatch.
type StepTargetFilter interface {
	FilterStepTargets(ctx context.Context, tenantID shared.ID, toolName string, runContext map[string]any) (*scanapp.StepTargets, error)
}

// JobExclusionSource answers the scope exclusions that touch a job's range
// targets (RFC-088). A target gate that implements it (*scan.Service does)
// has them added to every step command.
type JobExclusionSource interface {
	JobExclusions(ctx context.Context, tenantID shared.ID, targets []string) ([]string, error)
}

// WithTargetGate wires the target gate. Without it a run started with
// targets is refused (fail closed).
func WithTargetGate(g TargetGate) Option {
	return func(s *Service) {
		s.targetGate = g
	}
}

// ErrRunAssetNotFound is the one answer for a run asset_id that is unknown,
// soft-deleted, of another tenant, or outside the caller's data scope.
var ErrRunAssetNotFound = fmt.Errorf("%w: asset not found", shared.ErrNotFound)

// AssetRefChecker decides whether a caller may start a run on an asset:
// shared.ErrNotFound unless the asset is a live asset of the tenant and in
// the caller's data scope. datascope.Enforcer.AssertAssetRef implements it.
type AssetRefChecker interface {
	AssertAssetRef(ctx context.Context, tenantID, assetID shared.ID) error
}

// WithAssetRefChecker wires the check a run's asset_id goes through. Without
// it a run started with an asset_id is refused (fail closed).
func WithAssetRefChecker(c AssetRefChecker) Option {
	return func(s *Service) {
		s.assetRefChecker = c
	}
}

// WithScanRunRecorder sets the recorder that writes a scan run's terminal
// outcome back onto its scan.
func WithScanRunRecorder(recorder ScanRunRecorder) Option {
	return func(s *Service) {
		s.scanRunRecorder = recorder
	}
}

// RunCompletedCallback is notified when a pipeline run settles: completed,
// partial or failed (run.Status says which). Implementations must not block
// (the workflow dispatcher runs async).
type RunCompletedCallback func(ctx context.Context, run *scanrun.Run)

// SetRunCompletedCallback wires the consumer of settled runs (the
// `scan_completed` workflow trigger, which filters on the outcome). A setter
// rather than an Option because the workflow dispatcher is built after the
// pipeline service.
func (s *Service) SetRunCompletedCallback(cb RunCompletedCallback) {
	s.runCompleted = cb
}

// NewService creates a new Service.
func NewService(
	templateRepo scanworkflow.Repository,
	stepRepo scanworkflow.StepRepository,
	runRepo scanrun.RunRepository,
	stepRunRepo scanrun.StepRunRepository,
	sensorRepo sensor.Repository,
	commandRepo command.Repository,
	securityValidator SecurityValidator,
	log *logger.Logger,
	opts ...Option,
) *Service {
	s := &Service{
		templateRepo:      templateRepo,
		stepRepo:          stepRepo,
		runRepo:           runRepo,
		stepRunRepo:       stepRunRepo,
		sensorRepo:        sensorRepo,
		commandRepo:       commandRepo,
		securityValidator: securityValidator,
		logger:            log.With("service", "scan_workflow"),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

type auditActorKey struct{}

// WithAuditActor returns ctx carrying the id of the user making the request.
// The service's audit entries name that user when the call itself passes no
// actor: template update and delete, step add, update and delete, and run
// cancel take none, so their entries had an empty actor.
func WithAuditActor(ctx context.Context, actorID string) context.Context {
	if actorID == "" {
		return ctx
	}
	return context.WithValue(ctx, auditActorKey{}, actorID)
}

func auditActorFromContext(ctx context.Context) string {
	v, _ := ctx.Value(auditActorKey{}).(string)
	return v
}

// logAudit logs an audit event if audit service is configured. An explicit
// actor in actx wins; otherwise the request's actor from ctx is used.
func (s *Service) logAudit(ctx context.Context, actx AuditContext, event AuditEvent) {
	if s.auditService == nil {
		return
	}
	if actx.ActorID == "" {
		actx.ActorID = auditActorFromContext(ctx)
	}
	if err := s.auditService.LogEvent(ctx, actx, event); err != nil {
		s.logger.Error("failed to log audit event", "error", err, "action", event.Action)
	}
}
