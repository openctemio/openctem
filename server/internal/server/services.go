package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/controllowering"
	"github.com/openctemio/openctem/server/internal/app/ownersso"

	aiagentworkapp "github.com/openctemio/openctem/server/internal/app/aiagentwork"
	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/edgesync"
	"github.com/openctemio/openctem/server/internal/app/feedlimits"
	"github.com/openctemio/openctem/server/internal/app/feedrelay"
	"github.com/openctemio/openctem/server/internal/app/feedwatch"

	"github.com/openctemio/openctem/server/internal/app/ingestqueue"
	queryapp "github.com/openctemio/openctem/server/internal/app/query"
	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"
	"github.com/openctemio/openctem/server/internal/app/threatresponse"

	refusedsigninapp "github.com/openctemio/openctem/server/internal/app/refusedsignin"
	signupeventapp "github.com/openctemio/openctem/server/internal/app/signupevent"

	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/ingestpayload"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/pentesttext"

	"github.com/prometheus/client_golang/prometheus"

	signerclient "github.com/openctemio/openctem/server/internal/infra/signer"

	"github.com/openctemio/openctem/server/internal/app/orgdeletion"
	pagemonapp "github.com/openctemio/openctem/server/internal/app/pagemon"
	"github.com/openctemio/openctem/server/internal/app/scanrun"
	"github.com/openctemio/openctem/server/internal/app/suspension"
	webevidenceapp "github.com/openctemio/openctem/server/internal/app/webevidence"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/aiaccess"
	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aiconnection"
	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	"github.com/openctemio/openctem/server/internal/app/aimaskmap"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/app/asset"
	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/app/capability"
	"github.com/openctemio/openctem/server/internal/app/compliance"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/leakedsecretpolicy"
	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/internal/app/orgrelay"
	"github.com/openctemio/openctem/server/internal/app/outboundproxy"
	"github.com/openctemio/openctem/server/internal/app/privatedestinations"
	"github.com/openctemio/openctem/server/internal/app/secondapprovalpolicy"
	"github.com/openctemio/openctem/server/internal/app/sensorgrant"
	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/app/ticketbridge"
	"github.com/openctemio/openctem/server/internal/app/vulnfeedsources"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"

	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	sourceretireapp "github.com/openctemio/openctem/server/internal/app/sourceretire"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/telemetry"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/app/assignment"
	"github.com/openctemio/openctem/server/internal/app/command"
	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	dashwidgets "github.com/openctemio/openctem/server/internal/app/dashboard/widgets"
	"github.com/openctemio/openctem/server/internal/app/defectdojo"
	livenessapp "github.com/openctemio/openctem/server/internal/app/liveness"
	"github.com/openctemio/openctem/server/internal/app/participation"
	postureapp "github.com/openctemio/openctem/server/internal/app/posture"
	"github.com/openctemio/openctem/server/internal/app/remediation"
	savedviewapp "github.com/openctemio/openctem/server/internal/app/savedview"
	scangovapp "github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/threat"
	"github.com/openctemio/openctem/server/internal/app/tool"

	"github.com/openctemio/openctem/server/internal/app"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	accessrequestapp "github.com/openctemio/openctem/server/internal/app/accessrequest"
	accountdeletionapp "github.com/openctemio/openctem/server/internal/app/accountdeletion"
	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/internal/app/assetdiscovery"
	assetfreshnessapp "github.com/openctemio/openctem/server/internal/app/assetfreshness"
	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/app/auth/domainverify"
	bountyprogramapp "github.com/openctemio/openctem/server/internal/app/bountyprogram"
	certmonitorapp "github.com/openctemio/openctem/server/internal/app/certmonitor"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	catalogapp "github.com/openctemio/openctem/server/internal/app/contentcatalog"
	contentpackapp "github.com/openctemio/openctem/server/internal/app/contentpack"
	"github.com/openctemio/openctem/server/internal/app/contentpin"
	contentruleapp "github.com/openctemio/openctem/server/internal/app/contentrule"
	contentsourceapp "github.com/openctemio/openctem/server/internal/app/contentsource"
	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	"github.com/openctemio/openctem/server/internal/app/deploymentregion"
	"github.com/openctemio/openctem/server/internal/app/domainexpiry"
	easmdnsapp "github.com/openctemio/openctem/server/internal/app/easmdns"
	entitlementapp "github.com/openctemio/openctem/server/internal/app/entitlement"
	evidenceapp "github.com/openctemio/openctem/server/internal/app/evidence"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/internal/app/exposurebridge"
	findinglifecycleapp "github.com/openctemio/openctem/server/internal/app/findinglifecycle"
	appimportmapping "github.com/openctemio/openctem/server/internal/app/importmapping"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/jira"
	licapp "github.com/openctemio/openctem/server/internal/app/licensepolicy"
	lifecycleapp "github.com/openctemio/openctem/server/internal/app/lifecycle"
	lookupjobapp "github.com/openctemio/openctem/server/internal/app/lookupjob"
	onboardingapp "github.com/openctemio/openctem/server/internal/app/onboarding"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	orgtrustapp "github.com/openctemio/openctem/server/internal/app/orgtrust"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/app/platformai"
	"github.com/openctemio/openctem/server/internal/app/platformalert"
	"github.com/openctemio/openctem/server/internal/app/platformcaptcha"
	"github.com/openctemio/openctem/server/internal/app/platformchange"
	"github.com/openctemio/openctem/server/internal/app/platformemail"
	"github.com/openctemio/openctem/server/internal/app/platformmfa"
	"github.com/openctemio/openctem/server/internal/app/platformsociallogin"
	programfeedapp "github.com/openctemio/openctem/server/internal/app/programfeed"
	"github.com/openctemio/openctem/server/internal/app/programtarget"
	proxypoolapp "github.com/openctemio/openctem/server/internal/app/proxypool"
	"github.com/openctemio/openctem/server/internal/app/reclassify"
	retestapp "github.com/openctemio/openctem/server/internal/app/retest"
	retestcheckapp "github.com/openctemio/openctem/server/internal/app/retestcheck"
	"github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scanidentity"
	scanwindowapp "github.com/openctemio/openctem/server/internal/app/scanwindow"
	scanzoneapp "github.com/openctemio/openctem/server/internal/app/scanzone"
	"github.com/openctemio/openctem/server/internal/app/scim"
	"github.com/openctemio/openctem/server/internal/app/scopenames"
	"github.com/openctemio/openctem/server/internal/app/scopereach"
	signupapp "github.com/openctemio/openctem/server/internal/app/signup"
	"github.com/openctemio/openctem/server/internal/app/sla"
	"github.com/openctemio/openctem/server/internal/app/storagequota"
	"github.com/openctemio/openctem/server/internal/app/taggov"
	tasksecretapp "github.com/openctemio/openctem/server/internal/app/tasksecret"
	"github.com/openctemio/openctem/server/internal/app/template"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/app/threatmodel"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
	appticketmap "github.com/openctemio/openctem/server/internal/app/ticketmap"
	toolsourceapp "github.com/openctemio/openctem/server/internal/app/toolsource"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/internal/app/versioncheck"
	vexapp "github.com/openctemio/openctem/server/internal/app/vex"
	"github.com/openctemio/openctem/server/internal/app/vulnmatch"
	wordlistapp "github.com/openctemio/openctem/server/internal/app/wordlist"
	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/internal/app/workrights"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/extensionhost"
	"github.com/openctemio/openctem/server/internal/infra/bountysource"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	infrajira "github.com/openctemio/openctem/server/internal/infra/jira"
	"github.com/openctemio/openctem/server/internal/infra/jobs"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/malware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/internal/infra/storage"
	"github.com/openctemio/openctem/server/internal/infra/websocket"
	"github.com/openctemio/openctem/server/internal/versions"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/dnsprobe"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	freshdom "github.com/openctemio/openctem/server/pkg/domain/assetfreshness"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/attachment"
	bountyprogramdom "github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	contentpackdom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	participationdom "github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/savedview"
	"github.com/openctemio/openctem/server/pkg/domain/scannertemplate"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/secretstore"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/releasefeed"
	"github.com/openctemio/openctem/server/pkg/version"
)

// findingMutatorAdapter adapts the postgres FindingRepository (GetByID) to the
// validation.FindingMutator interface (Get) used by the evidence-ingest path.
type findingMutatorAdapter struct {
	repo *postgres.FindingRepository
}

func (a findingMutatorAdapter) Get(ctx context.Context, tenantID, findingID shared.ID) (*vulnerability.Finding, error) {
	return a.repo.GetByID(ctx, tenantID, findingID)
}

func (a findingMutatorAdapter) Update(ctx context.Context, f *vulnerability.Finding) error {
	return a.repo.Update(ctx, f)
}

// RecordVerdict implements validation.VerdictRecorder: the durable side-write of
// the confirm-or-downgrade verdict (validation_outcome / downgraded_at) that
// feeds the downgrade % metric.
func (a findingMutatorAdapter) RecordVerdict(ctx context.Context, tenantID, findingID shared.ID, verdict validation.Verdict, downgradedAt *time.Time) error {
	return a.repo.StampValidationVerdict(ctx, tenantID, findingID, string(verdict), downgradedAt)
}

// validationSensorAvailability answers "is a validation-capable sensor online for
// this tenant?" by reusing the exact capability query scan dispatch uses
// (SensorRepository.FindAvailableWithCapacity). It gates validation.RunService so
// a validate command is only ever queued when a real sensor can consume it —
// otherwise the command would sit in the queue forever and a live simulation run
// would be stranded in "running". The gate is self-arming: it opens the moment a
// tenant registers a sensor advertising the "validate" capability.
type validationSensorAvailability struct {
	sensors *postgres.SensorRepository
}

func (v validationSensorAvailability) HasValidationSensor(ctx context.Context, tenantID shared.ID) (bool, error) {
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID, []string{validation.SensorCapabilityValidate}, "")
	if err != nil {
		return false, err
	}
	return len(sensors) > 0, nil
}

// HasNucleiValidationSensor gates the deeper KindNuclei re-verify rung (RFC-011.2
// Phase 2b) on a live per-tenant check for a sensor advertising the
// `validate:nuclei` capability. Self-arming exactly like the base gate: routing
// upgrades from safe-check to a real single-template re-run the moment a tenant
// deploys a nuclei-capable validation sensor, and degrades back with no code
// change if it goes offline.
func (v validationSensorAvailability) HasNucleiValidationSensor(ctx context.Context, tenantID shared.ID) (bool, error) {
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID, []string{validation.SensorCapabilityValidateNuclei}, "")
	if err != nil {
		return false, err
	}
	return len(sensors) > 0, nil
}

// HasRetestSensor reports whether a sensor of the tenant is online, with
// capacity, whose tool has a retest handler (capability "retest:<tool>"), the
// capability a retest command for that tool requires.
func (v validationSensorAvailability) HasRetestSensor(ctx context.Context, tenantID shared.ID, tool string) (bool, error) {
	if !validation.ValidRetestTool(tool) {
		return false, nil
	}
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID, []string{validation.RetestCapability(tool)}, "")
	if err != nil {
		return false, err
	}
	return len(sensors) > 0, nil
}

// HasRetestTemplatesSensor reports whether a sensor of the tenant is online,
// with capacity, whose retest handler for tool runs delivered templates
// (both "retest:<tool>" and "retest-templates:<tool>"), what a retest with
// a custom check requires.
func (v validationSensorAvailability) HasRetestTemplatesSensor(ctx context.Context, tenantID shared.ID, tool string) (bool, error) {
	if !validation.ValidRetestTool(tool) {
		return false, nil
	}
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID,
		[]string{validation.RetestCapability(tool), validation.RetestTemplatesCapability(tool)}, "")
	if err != nil {
		return false, err
	}
	return len(sensors) > 0, nil
}

// RetestSensors lists the tenant's online sensors, with capacity, that have
// every capability, with the template release each reports: a template
// retest is addressed to one that has the finding's template.
func (v validationSensorAvailability) RetestSensors(ctx context.Context, tenantID shared.ID, capabilities []string) ([]retestapp.SensorCandidate, error) {
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID, capabilities, "")
	if err != nil {
		return nil, err
	}
	return retestapp.CandidatesOf(sensors), nil
}

// HasToolSensor reports whether an online sensor of the tenant, with
// capacity, runs the tool (the fingerprint tool of a version re-check).
func (v validationSensorAvailability) HasToolSensor(ctx context.Context, tenantID shared.ID, tool string) (bool, error) {
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID, nil, tool)
	if err != nil {
		return false, err
	}
	return len(sensors) > 0, nil
}

// retestFingerprinter starts the fingerprint scan of a version re-check as an
// ad-hoc quick scan of one target with one tool, so every scan target gate
// (validation, act scope, tier, ownership) applies.
type retestFingerprinter struct {
	scans *scan.Service
}

func (f retestFingerprinter) StartFingerprint(ctx context.Context, tenantID shared.ID, tool, target string, requestedBy *shared.ID) (shared.ID, error) {
	in := scan.QuickScanInput{TenantID: tenantID.String(), Targets: []string{target}, ScannerName: tool, Tags: []string{"retest"}}
	if requestedBy != nil {
		in.CreatedBy = requestedBy.String()
	}
	res, err := f.scans.QuickScan(ctx, in)
	if err != nil {
		return shared.ID{}, err
	}
	return shared.IDFromString(res.ScanRunID)
}

// RetestTools lists the tools whose findings an online sensor of the tenant,
// with capacity, can re-check now (validation.RetestToolsOf over their
// capabilities).
func (v validationSensorAvailability) RetestTools(ctx context.Context, tenantID shared.ID) ([]string, error) {
	sensors, err := v.sensors.FindAvailableWithCapacity(ctx, tenantID, nil, "")
	if err != nil {
		return nil, err
	}
	var caps []string
	for _, s := range sensors {
		caps = append(caps, s.EffectiveCapabilities()...)
	}
	return validation.RetestToolsOf(caps), nil
}

// assetOwnerMatcher resolves an asset's owner_ref email to a user id for
// auto-ownership, but ONLY when that user is a member of the tenant — never
// assigning ownership to a user outside the tenant (isolation). A no-match is
// returned as (nil, nil), not an error, so auto-match stays best-effort.
// Wires the previously-dead AssetService.SetUserMatcher.
type assetOwnerMatcher struct {
	users   *postgres.UserRepository
	tenants *postgres.TenantRepository
}

func (m assetOwnerMatcher) FindUserIDByEmail(ctx context.Context, tenantID shared.ID, email string) (*shared.ID, error) {
	u, err := m.users.GetByEmail(ctx, email)
	if err != nil {
		return nil, nil //nolint:nilerr // unknown email → no match, not an error (best-effort auto-match)
	}
	if _, err := m.tenants.GetMembership(ctx, u.ID(), tenantID); err != nil {
		return nil, nil //nolint:nilerr // not a member of this tenant → do not assign
	}
	id := u.ID()
	return &id, nil
}

// taskIssueReader is the platform's read of remediation tasks for their
// tracker issues (no caller scope: the background sync and the inbound
// webhook act for the organization).
type taskIssueReader struct {
	repo taskMemberRepo
}

// taskMemberRepo is the part of the task repository taskIssueReader reads.
type taskMemberRepo interface {
	GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error)
	ListMembers(ctx context.Context, tenantID, taskID shared.ID, f remediationdom.MemberFilter, page pagination.Pagination) (pagination.Result[remediationdom.TaskMember], error)
}

func (r taskIssueReader) GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error) {
	return r.repo.GetTask(ctx, tenantID, taskID)
}

func (r taskIssueReader) OpenMemberIDs(ctx context.Context, tenantID, taskID shared.ID, limit int) ([]shared.ID, error) {
	res, err := r.repo.ListMembers(ctx, tenantID, taskID,
		remediationdom.MemberFilter{Role: remediationdom.MemberRolePrimary, Status: "open"}, pagination.New(1, limit))
	if err != nil {
		return nil, err
	}
	ids := make([]shared.ID, 0, len(res.Data))
	for _, m := range res.Data {
		ids = append(ids, m.FindingID)
	}
	return ids, nil
}

// maxEgressTaskMembers bounds the members the outbound gate reads for one
// task; a larger task is refused (fail closed) rather than half checked.
const maxEgressTaskMembers = 10000

// EgressMemberIDs lists every finding of the task for the outbound gate. The
// member list narrows to the recorded viewer; the gate must see all of them,
// whoever asks.
func (r taskIssueReader) EgressMemberIDs(ctx context.Context, tenantID, taskID shared.ID) ([]shared.ID, error) {
	ctx = shared.WithFindingViewer(ctx, shared.FindingViewer{Admin: true})
	const pageSize = 500
	var ids []shared.ID
	for page := 1; ; page++ {
		res, err := r.repo.ListMembers(ctx, tenantID, taskID, remediationdom.MemberFilter{}, pagination.New(page, pageSize))
		if err != nil {
			return nil, err
		}
		if res.Total > maxEgressTaskMembers {
			return nil, fmt.Errorf("%w: the task has more than %d findings to check before sending it to a tracker", shared.ErrValidation, maxEgressTaskMembers)
		}
		for _, m := range res.Data {
			ids = append(ids, m.FindingID)
		}
		if len(res.Data) < pageSize || int64(len(ids)) >= res.Total {
			return ids, nil
		}
	}
}

// httpDataScopeCaller reads the acting user and the admin decision from the
// HTTP auth context for the Layer 2 data-scope enforcer.
func httpDataScopeCaller(ctx context.Context) datascope.Caller {
	return datascope.Caller{
		UserID:  middleware.GetUserID(ctx),
		IsAdmin: middleware.ReadsAsAdmin(ctx),
		IsOwner: middleware.ReadsAsOwner(ctx),
		APIKey:  middleware.ReadsOnOwnScope(ctx),

		FollowsPerson: followsPerson(ctx),
	}
}

// followsPerson reports an MCP connection that follows its person's rights.
func followsPerson(ctx context.Context) bool {
	p := middleware.GetMCPPrincipal(ctx)
	return p != nil && p.FollowsPerson && middleware.GetAuthProvider(ctx) == middleware.AuthProviderMCPOAuth
}

// scanOwnerActivity answers for a scan's owner with the rule for every stored
// person (datascope.Enforcer.AssertMayAct).
type scanOwnerActivity struct{ repo *postgres.DataScopeRepository }

func (a scanOwnerActivity) IsActiveTenantMember(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	return a.repo.MayActNow(ctx, tenantID, userID)
}

// membershipAdminLookup decides admin status outside a request (WebSocket
// subscriptions, background jobs); see datascope.MembershipAdminLookup.
func membershipAdminLookup(tenants tenant.Repository) datascope.AdminLookup {
	return datascope.MembershipAdminLookup(tenants)
}

// pentestTenantMemberAdapter adapts the tenant repository to
// compliance.TenantMemberChecker so PentestService can reject adding a campaign
// member who does not belong to the tenant (the DB FK only checks users.id, not
// tenant membership — a cross-tenant IDOR without this guard). Fails closed:
// unparseable IDs, a missing membership, or a lookup error all report "not a member".
// pentestRiskAcceptanceAdapter records a pentest risk acceptance in the
// finding service's exception record (the finding service checks the
// campaign role again and evaluates the approval policy).
type pentestRiskAcceptanceAdapter struct{ findings *finding.VulnerabilityService }

func (a pentestRiskAcceptanceAdapter) RequestPentestRiskAcceptance(ctx context.Context, in compliance.RiskAcceptanceInput) (*vulnerability.Approval, error) {
	return a.findings.RequestApproval(ctx, finding.RequestApprovalInput{
		TenantID:            in.TenantID,
		FindingID:           in.FindingID,
		RequestedStatus:     string(vulnerability.FindingStatusAccepted),
		Justification:       in.Justification,
		RequestedBy:         in.RequestedBy,
		ExpiresAt:           in.ExpiresAt,
		ClosureReason:       in.ClosureReason,
		CanApprove:          in.CanApprove,
		ViaPentestCampaign:  true,
		PentestActorIsAdmin: in.ActorIsAdmin,
	})
}

type pentestTenantMemberAdapter struct{ tenants tenant.Repository }

func (a pentestTenantMemberAdapter) IsTenantMember(ctx context.Context, tenantID, userID string) bool {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return false
	}
	m, err := a.tenants.GetMembership(ctx, uid, tid)
	if err != nil || m == nil {
		return false
	}
	return true
}

// workflowMemberReader is the automation principal's membership lookup.
type workflowMemberReader struct {
	tenants *postgres.TenantRepository
	access  *postgres.AccessControlRepository
}

func (r workflowMemberReader) GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenant.Membership, error) {
	return r.tenants.GetMembership(ctx, userID, tenantID)
}

func (r workflowMemberReader) IsActiveTenantMember(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	return r.access.IsActiveTenantMember(ctx, tenantID, userID)
}

// workflowPermissionReader reads the automation principal's permissions
// from the database (the union of their roles), never from a cache.
type workflowPermissionReader struct{ roles *postgres.RoleRepository }

// queryTaskOwners reads the owner of an auto-mode task query outside a
// request: membership, role and permissions.
type queryTaskOwners struct {
	workflowMemberReader
	workflowPermissionReader
}

func (r workflowPermissionReader) GetUserPermissions(ctx context.Context, tenantID, userID string) ([]string, error) {
	tid, err := role.ParseID(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	uid, err := role.ParseID(userID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	return r.roles.GetUserPermissions(ctx, tid, uid)
}

// workflowPrincipalContext makes an automation step run as its principal:
// the same auth keys a request carries, so the services the step calls
// (data scope above all) treat it as that member and not as an
// unrestricted internal call.
func workflowPrincipalContext(ctx context.Context, p automation.Principal) context.Context {
	perms := p.Permissions
	if perms == nil {
		perms = []string{}
	}
	ctx = context.WithValue(ctx, middleware.TenantIDKey, p.TenantID.String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, p.UserID.String())
	ctx = context.WithValue(ctx, middleware.IsAdminKey, p.IsAdmin)
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	return ctx
}

// workflowJiraTicketAdapter adapts *jira.SyncService to the workflow ticket
// action's JiraTicketService (primitive params, so the workflow package needn't
// import app/jira — that would cycle through the app shim).
// With a create policy, the automatic create holds findings below the
// integration's policy or over its daily cap instead of filing them.
type workflowJiraTicketAdapter struct {
	svc    *jira.SyncService
	policy *jira.PolicyGate
}

func (a workflowJiraTicketAdapter) CreateTicketFromFinding(ctx context.Context, tenantID, findingID, projectKey, issueType string) (automation.TicketRef, error) {
	in := jira.CreateTicketInput{
		TenantID: tenantID, FindingID: findingID, ProjectKey: projectKey, IssueType: issueType,
		Route: ticketing.RouteAutomation,
	}
	if a.policy != nil {
		info, held, err := a.policy.AutoCreate(ctx, in)
		if err != nil {
			return automation.TicketRef{}, err
		}
		if held != nil {
			return automation.TicketRef{Held: true, HeldReason: held.Reason}, nil
		}
		return automation.TicketRef{Key: info.TicketKey, URL: info.TicketURL}, nil
	}
	info, err := a.svc.CreateTicketFromFinding(ctx, in)
	if err != nil {
		return automation.TicketRef{}, err
	}
	return automation.TicketRef{Key: info.TicketKey, URL: info.TicketURL}, nil
}

// SyncFindingStatus is the workflow update_ticket action: workflows never
// carry pentest content, so the gate is asked on the automation route first.
func (a workflowJiraTicketAdapter) SyncFindingStatus(ctx context.Context, tenantID, findingID shared.ID) error {
	if err := a.svc.CheckFindingEgress(ctx, tenantID, findingID, ticketing.RouteAutomation); err != nil {
		return err
	}
	return a.svc.SyncFindingStatus(ctx, tenantID, findingID)
}

// workflowGitHubTicketAdapter adapts *ticketing.GitHubTicketService to the
// workflow ticket action's GitHubTicketService. With a create policy, the
// GitHub integration's policy and daily cap hold findings back as on Jira.
type workflowGitHubTicketAdapter struct {
	svc    *ticketing.GitHubTicketService
	policy *jira.PolicyGate
}

func (a workflowGitHubTicketAdapter) CreateTicketFromFinding(ctx context.Context, tenantID, findingID, owner, repo string) (automation.TicketRef, error) {
	in := ticketing.GitHubTicketInput{
		TenantID: tenantID, FindingID: findingID, Owner: owner, Repo: repo,
		Route: ticketing.RouteAutomation,
	}
	if a.policy != nil {
		info, held, err := a.policy.AutoCreateGitHub(ctx, a.svc, in)
		if err != nil {
			return automation.TicketRef{}, err
		}
		if held != nil {
			return automation.TicketRef{Held: true, HeldReason: held.Reason}, nil
		}
		return automation.TicketRef{Key: info.TicketKey, URL: info.TicketURL}, nil
	}
	info, err := a.svc.CreateTicketFromFinding(ctx, in)
	if err != nil {
		return automation.TicketRef{}, err
	}
	return automation.TicketRef{Key: info.TicketKey, URL: info.TicketURL}, nil
}

// wsChannelAccess adapts the RBAC and group services to
// websocket.ChannelAccessChecker, so the hub can refuse a subscription to a
// finding, triage, scan or group channel the user is not allowed to read.
type wsChannelAccess struct {
	roles  *accesscontrol.RoleService
	groups *postgres.GroupRepository
	scope  *datascope.Enforcer
	runs   runReader // run:{id} channels (CanSeeRun); nil refuses them
	// pentest decides pentest finding channels by campaign role (team
	// only); nil leaves them to the data scope.
	pentest pentestChannelChecker
}

// pentestChannelChecker is *finding.VulnerabilityService.
type pentestChannelChecker interface {
	PentestChannelAccess(ctx context.Context, tenantID, userID, findingID shared.ID) (pentestFinding, allowed bool)
	// FindingInTenant: the finding exists in the tenant (the data scope of an
	// owner or administrator checks no row, so existence is asked here).
	FindingInTenant(ctx context.Context, tenantID, findingID shared.ID) bool
}

// CanSeeFinding applies the Layer 2 data scope to finding and triage
// channels: the finding must exist in the tenant and be in the user's scope.
func (a wsChannelAccess) CanSeeFinding(ctx context.Context, tenantID, userID, findingID string) (bool, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false, err
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return false, err
	}
	fid, err := shared.IDFromString(findingID)
	if err != nil {
		return false, err // not a finding id: refuse the subscription
	}
	// A finding of another organization, or none, is refused to everyone.
	if a.pentest != nil && !a.pentest.FindingInTenant(ctx, tid, fid) {
		return false, nil
	}
	// A pentest finding is governed by its campaign: the team subscribes,
	// a client never does (the channel carries team-only comments).
	if a.pentest != nil {
		if isPentest, allowed := a.pentest.PentestChannelAccess(ctx, tid, uid, fid); isPentest {
			return allowed, nil
		}
	}
	if a.scope == nil {
		return true, nil
	}
	return a.scope.AssertFindingForUser(ctx, tid, uid, fid) == nil, nil
}

func (a wsChannelAccess) HasPermission(ctx context.Context, tenantID, userID, perm string) (bool, error) {
	return a.roles.HasPermission(ctx, tenantID, userID, perm)
}

func (a wsChannelAccess) IsGroupMember(ctx context.Context, tenantID, groupID, userID string) (bool, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return false, err
	}
	gid, err := shared.IDFromString(groupID)
	if err != nil {
		return false, err
	}
	uid, err := shared.IDFromString(userID)
	if err != nil {
		return false, err
	}
	// The group must belong to the caller's tenant before membership counts.
	if _, err := a.groups.GetByTenantAndID(ctx, tid, gid); err != nil {
		return false, err
	}
	return a.groups.IsMember(ctx, gid, uid)
}

// wsHubBroadcaster adapts websocket.Hub to app.ActivityBroadcaster and app.TriageBroadcaster interfaces.
type wsHubBroadcaster struct {
	hub *websocket.Hub
}

func (b *wsHubBroadcaster) BroadcastActivity(channel string, data any, tenantID string) {
	b.hub.BroadcastEvent(channel, data, tenantID)
}

func (b *wsHubBroadcaster) BroadcastTriage(channel string, data any, tenantID string) {
	b.hub.BroadcastEvent(channel, data, tenantID)
}

func (b *wsHubBroadcaster) BroadcastScopeChange(channel string, data any, tenantID string) {
	b.hub.BroadcastEvent(channel, data, tenantID)
}

// Broadcast satisfies module.WSBroadcaster. Used by ModuleService to
// fan out "module.updated" events to clients subscribed to the
// tenant:{id} channel — drives the SWR cache invalidation on the
// Settings → Modules page so admins in other tabs see the new state
// immediately.
//
// The channel string already encodes the tenant (`tenant:{id}`); the
// hub's BroadcastEvent expects a separate tenantID so we extract it
// from the channel prefix.
func (b *wsHubBroadcaster) Broadcast(channel string, data any) {
	tenantID := ""
	if len(channel) > len("tenant:") && channel[:len("tenant:")] == "tenant:" {
		tenantID = channel[len("tenant:"):]
	}
	b.hub.BroadcastEvent(channel, data, tenantID)
}

// Services holds all service instances.
type Services struct {
	// LLM builds every model provider; kept to wire who hears its outcomes.
	LLM *llm.Factory

	// Auth
	Auth    *auth.AuthService
	Session *auth.SessionService

	// Core
	Audit *audit.AuditService
	// AuditArchive is where audit retention writes its archives (the server storage provider).
	AuditArchive audit.ArchiveStore
	User         *tenantapp.UserService
	Tenant       *tenantapp.TenantService
	TagGovernor  *taggov.Governor
	// UserProvisioning creates accounts on behalf of administrators.
	UserProvisioning *tenantapp.UserProvisioningService

	// DataScope enforces the Layer 2 (group) data scope on by-id reads and
	// writes and on indirect lists (asset groups, attack surface, exposures,
	// dashboards, notifications, WebSocket finding channels).
	DataScope *datascope.Enforcer
	// AIAgentWork is the work people give to the AI agents they connected; set
	// with the handlers (it needs the MCP authorization server).
	AIAgentWork *aiagentworkapp.Service

	// Assets
	Asset                  *asset.AssetService
	AssetCoverage          *coverageapp.Service
	AssetGroup             *asset.AssetGroupService
	AssetType              *asset.AssetTypeService
	AssetRelationship      *asset.AssetRelationshipService
	AssetImport            *asset.AssetImportService
	RelationshipSuggestion *asset.RelationshipSuggestionService
	Scope                  *scope.Service
	// BountyProgram imports and runs bug-bounty programs (RFC-065).
	BountyProgram *bountyprogramapp.Service
	// PathDiscovery is the one gate of path discovery (workflow steps, the
	// coverage planner, the web job guard).
	PathDiscovery coverageapp.PathDiscoveryPolicy
	// ScopeSnapshots stores the scope each scan run relied on (RFC-065 §9).
	ScopeSnapshots *postgres.ScopeSnapshotRepository
	// ScopeEffects closes and reopens findings as assets go out of scope
	// for good and come back (research/320).
	ScopeEffects *scope.Effects
	// AssetLiveness records liveness evidence from the coverage loop and
	// applies it (docs/architecture/asset-liveness.md).
	AssetLiveness *livenessapp.Service
	// ProgramAssigner keeps program group assignments current (the
	// periodic pass, RFC-065 §7).
	ProgramAssigner controller.ProgramAssignments
	// ProgramDelivery resolves where events about private program assets
	// may go and which program names to scrub (RFC-065 §15.4).
	ProgramDelivery bountyprogramdom.DeliveryResolver
	// ProgramFeed imports the public program feed (RFC-065 §16); nil unless
	// PROGRAMFEED_DIR and PROGRAMFEED_ROOT_KEY_ID are set.
	ProgramFeed *programfeedapp.Importer
	// ProgramFeedLocal imports the operator's local bundle; nil unless
	// PROGRAMFEED_LOCAL_BUNDLE_DIR is set (and it runs only while enabled).
	ProgramFeedLocal *programfeedapp.Importer
	AttackSurface    *attack.SurfaceService
	ThreatModel      *threatmodel.Service
	// ScopeLetters manages authorization letters (RFC-065 §13).
	ScopeLetters *scope.LetterService

	// Configuration (read-only system config)
	FindingSource      *finding.FindingSourceService
	FindingSourceCache *finding.FindingSourceCacheService

	// Vulnerabilities & Exposures
	Vulnerability   *finding.VulnerabilityService
	FindingActivity *activity.FindingActivityService
	FindingActions  *finding.FindingActionsService
	Exposure        *exposure.ExposureService
	ThreatIntel     *threat.IntelService
	// ThreatAlertPlanner plans and delivers emerging-threat alerts (RFC-117).
	ThreatAlertPlanner *threatalertapp.Planner
	// ThreatAlerts is the emerging-threat alert API.
	ThreatAlerts *threatalertapp.Service
	// ThreatResponse starts the remediation response to an alert.
	ThreatResponse *threatresponse.Service
	// VersionCheck is the release feed check (RFC-105); never nil with a database.
	VersionCheck *versioncheck.Service
	CertMonitor  *certmonitorapp.Service
	// ActiveGate decides what an active scan may touch (RFC-036 §6.3).
	ActiveGate *easmapp.ActiveGate
	// AssetGroupRules evaluates rule groups after asset changes (debounced).
	AssetGroupRules *asset.GroupRuleScheduler
	// ScopeJoin confirms discovered names a permanent scope target or seed
	// covers (RFC-054 §4.3).
	ScopeJoin *easmapp.ScopeJoin
	// ScopeGuardrails are the operator's scope guardrails (RFC-054 §8).
	ScopeGuardrails  scopedom.Guardrails
	EASMDNS          *easmdnsapp.Service
	CertExpiry       *certmonitorapp.ExpirySweep
	DomainExpiry     *domainexpiry.Service
	EASMSweep        *easmapp.SweepService
	CredentialImport *integration.CredentialImportService
	// How many leaked values one person may show, and how often the
	// administrators are told about it.
	CredentialReveals       *redisPersonLimiter
	CredentialRevealNotices *redisPersonLimiter

	// Components & Branches
	Component      *asset.ComponentService
	SBOMImport     *asset.SBOMImportService
	VEX            *vexapp.Service
	LicensePolicy  *licapp.Service
	ReportSchedule *module.ReportScheduleService
	Branch         *asset.BranchService

	// Dashboard
	Dashboard *module.DashboardService

	// Per-user customizable dashboards (RFC-021)
	UserDashboard *dashboardapp.Service
	// DashboardWidgets computes widget results and keeps their snapshots.
	DashboardWidgets *dashwidgets.Service
	// Posture is the attack surface posture score (precomputed facts).
	Posture   *postureapp.Service
	SavedView *savedviewapp.Service

	// Integrations & Notifications
	Integration    *integration.IntegrationService
	DefectDojoSync *defectdojo.SyncService
	Outbox         *outbox.Service
	Notification   *integration.NotificationService
	// WorkMail e-mails people about their own work (nil without a database).
	WorkMail      *workmail.Service
	workMailStore *postgres.WorkMailRepository
	// AICheckMails e-mails the person of an AI check (nil without e-mail or AI).
	AICheckMails *aicheckapp.Mails
	aiCheckMails aicheckdom.Mails
	aiCheckAs    *aiCheckAs

	// Sensors & Commands
	Sensor *sensorapp.SensorService
	// SensorPairing runs interactive pairing (RFC-052); nil when the
	// installation has no encryption key to derive the pairing key from.
	SensorPairing *sensorpairing.Service
	// SensorGrant manages per-sensor grants (RFC-052 §5).
	SensorGrant *sensorgrant.Service
	ScanZone    *scanzoneapp.Service
	// ScopeReach is the sensor of a private range in scope.
	ScopeReach *scopereach.Service
	ProxyPool  *proxypoolapp.Service
	// ToolSource holds the organization keys of third-party tool sources.
	ToolSource *toolsourceapp.Service
	// TaskSecrets lists a claimed job's secret refs and answers the sealed
	// per-task fetch.
	TaskSecrets *tasksecretapp.Service
	// ScanWindow manages scan window policies and overrides (RFC-067);
	// ScanWindowResolver finds what governs targets for the claim, the
	// trigger and the API.
	ScanWindow         *scanwindowapp.Service
	ScanWindowResolver *scanwindowapp.Resolver
	Command            *command.Service
	// SensorContent is the scanner content policy and refresh (RFC-031).
	SensorContent *sensorapp.ContentService
	// TenableSC queues and follows Tenable.sc connector syncs (RFC-047).
	TenableSC *tenablesc.Service
	// BundledConnector is the installation's own Tenable.sc connector
	// ("This platform", single organization only).
	BundledConnector *bundledconnector.Service
	// SourceRetire stops and restarts the use of an import source.
	SourceRetire *sourceretireapp.Service
	// SensorPlatformHealth is the platform-health guard (RFC-035 D3): the
	// heartbeat handlers feed it their latency, the sensor health controller
	// holds offline convictions while it reports the platform degraded.
	SensorPlatformHealth *sensorapp.PlatformHealth
	Ingest               *ingest.Service

	// Scanning & ScanRuns
	ScanProfile     *scan.ScanProfileService
	Tool            *tool.Service
	ToolCategory    *tool.CategoryService
	Capability      *capability.CapabilityService
	Scan            *scan.Service
	ScanRun         *scanrun.Service
	ScannerTemplate *app.ScannerTemplateService
	ContentSource   *contentsourceapp.Service
	SecretStore     *integration.SecretStoreService

	// TemplateKeys signs custom templates for sensors; nil when no key is
	// configured (see initTemplateKeyring).
	TemplateKeys *scannertemplate.Keyring
	// JobSigner is the client of the job signer (SIGNER_SOCKET); nil when
	// jobs are not signed.
	JobSigner *signerclient.Client

	// ContentSigner signs content packs; nil when no key is configured (see
	// initContentSigner). The console's key inventory reads its public key.
	ContentSigner *contentpackdom.Signer

	// ContentPacks is the content pack store (RFC-061).
	ContentPacks *contentpackapp.Service
	// PlatformContentPacks are the platform's packs and channels (RFC-061).
	PlatformContentPacks *contentpackapp.PlatformService
	// ContentDelivery serves packs to sensors and answers which digests an
	// organization's jobs may pin (RFC-061 §3.7).
	ContentDelivery *contentpackapp.Delivery
	// Wordlists manages organization wordlists; ContentPlanner plans the
	// content of jobs and previews an enumeration job's label list.
	Wordlists *wordlistapp.Service
	// DetectionRules evaluates web fingerprint and sensitive-information
	// rules on ingested web content (docs/architecture/rule-packs.md).
	DetectionRules *contentruleapp.Service
	// ContentRules manages organization detection rules.
	ContentRules   *contentruleapp.RulesService
	ContentPlanner *contentpin.Planner
	// ContentCatalog is the content catalog (RFC-099).
	ContentCatalog *catalogapp.Service

	// Workflows
	Workflow           *automation.WorkflowService
	WorkflowDispatcher *automation.WorkflowEventDispatcher
	// MoveFollowers says what follows the move of a finding.
	MoveFollowers *moveFollowers

	// AssetDiscoveryNotifier turns newly discovered internet-facing assets into
	// throttled tenant notifications (in-app + new_asset outbox event).
	AssetDiscoveryNotifier *assetdiscovery.Notifier
	// AssetEnricher turns enrichment requests into passive runs (RFC-075).
	AssetEnricher *assetfreshnessapp.Enricher

	// Suppressions
	Suppression *suppression.Service
	// CIRejudge queues a re-judge of blocked CI runs after a final decision
	// (docs/architecture/ci-gate-rejudge.md).
	CIRejudge *cirunapp.RejudgeQueue

	// Sensor Selection
	SensorSelector *sensorapp.SensorSelector

	// Access Control
	Group          *accesscontrol.GroupService
	Role           *accesscontrol.RoleService
	ServiceAccount *accesscontrol.ServiceAccountService
	AssignmentRule *assignment.RuleService
	ScopeRule      *scope.RuleService

	// Permission Sync
	PermVersion *accesscontrol.PermissionVersionService
	PermCache   *accesscontrol.PermissionCacheService
	// ServiceKeyGate ties service-account keys to their creator's access.
	ServiceKeyGate apikey.ServiceKeyGate

	// Membership cache (Redis-backed wrapper around tenant.Repository
	// .GetMembership). Read by RequireMembership +
	// RequireActiveMembershipFromJWT middlewares so the membership
	// status check on every tenant-scoped request becomes a Redis GET
	// instead of a DB round trip. Invalidated by TenantService when
	// role / status / membership rows change.
	MembershipCache *accesscontrol.MembershipCacheService

	// Module Service (all modules enabled, UI metadata only)
	Module *module.ModuleService

	// SLA
	SLA *sla.Service

	// Priority Classification (RFC-004)
	PriorityClassification *finding.PriorityClassificationService
	// ControlLowering ends the notice period of compensating controls.
	ControlLowering     *controllowering.Service
	AssetRiskGovernance *finding.AssetRiskGovernance
	// VulnMatch is inventory vulnerability matching (RFC-066).
	VulnMatch *vulnmatch.Service

	// Finding-priority recompute (docs/architecture/scoring-versions.md):
	// the durable queue, the publisher producers call, and the reclassifier
	// drained by the finding-priority worker registered in workers.go.
	ReclassifyQueue  *reclassify.Queue
	Scoring          *postgres.ScoringRepository
	ControlChangePub *controller.ControlChangePublisher
	Reclassifier     *reclassify.Reclassifier

	// IOC catalog.
	IOCRepo *postgres.IOCRepository

	// bulk-action guard (attached to finding bulk handlers).
	BulkGuard *finding.BulkGuard

	// Pentest
	Pentest *compliance.PentestService
	// PentestChecklists: methodology checklist templates and campaign checklists.
	PentestChecklists *compliance.PentestChecklistService
	Attachment        *integration.AttachmentService
	// EASMLookalikes runs passive lookalike-domain monitoring (RFC-083).
	EASMLookalikes *easmapp.LookalikeService
	// EASMNetworkSeeds manages AS number and organization seeds (RFC-082).
	EASMNetworkSeeds *easmapp.NetworkSeedService
	// WebEvidence stores and serves web assets' captures (RFC-081).
	WebEvidence *webevidenceapp.Service
	// PageMonitor runs web page monitoring (RFC-138).
	PageMonitor *pagemonapp.Service

	// Compliance
	Compliance *compliance.ComplianceService

	// Attack Simulation & Control Testing
	Simulation *compliance.SimulationService

	// Validation (CTEM Stage-4): proof-of-fix / technique-execution evidence
	// recorded by sensors, reconciling finding status from the outcome.
	ValidationEvidence *validation.EvidenceIngestService
	// Retest runs continuous retests (RFC-039): Retest now, settle, auto ticks.
	Retest *retestapp.Service
	// RetestCheck manages findings' custom retest checks.
	RetestCheck *retestcheckapp.Service
	// Evidence: masked finding evidence, encrypted secret values, audited reveal.
	Evidence *evidenceapp.Service

	// ValidationRun dispatches validation (safe-check) jobs for findings.
	ValidationRun *validation.RunService
	// ProofOfFix runs re-checks of a fix report under the retest limits.
	ProofOfFix *retestapp.ProofOfFix

	// Threat Actor Intelligence
	ThreatActor *threat.ActorService

	// Remediation Campaigns
	RemediationCampaign *exposure.RemediationCampaignService
	RemediationTask     *remediation.TaskService
	Participation       *participation.Service // watchers of findings and tasks
	// Query runs custom queries (one instance: its concurrency caps are
	// per process).
	Query              *queryapp.Service
	RemediationSuggest *remediation.SuggestionService
	RemediationGroup   *remediation.GroupService

	// Business Units
	BusinessUnit *asset.BusinessUnitService

	// API Keys & Webhooks
	APIKey *apikey.Service

	// Jira Bidirectional Sync
	JiraSync *jira.SyncService
	// TicketPolicy is the per-integration ticket create policy in front of
	// the automatic and manual finding → issue paths (nil without its
	// repository).
	TicketPolicy  *jira.PolicyGate
	TicketOptions *jira.OptionsService
	// TicketRoutes is the organization's ticket route table (nil without
	// its repository).
	TicketRoutes *jira.RouteService
	// TicketMapping manages ticket field and status mapping profiles.
	TicketMapping *appticketmap.Service
	// ImportMapping manages the organization's import mappings (RFC-126).
	ImportMapping *appimportmapping.Service

	// GitHub Issues ticket provider (create-from-finding + link only)
	GitHubTicket *ticketing.GitHubTicketService

	// AI Triage
	AITriage *aitriage.AITriageService
	// AILimits refuses a loosening of an AI setting to whoever may only tighten.
	AILimits *ailimitapp.Guard
	// AIAccess is the list of who can use AI.
	AIAccess *aiaccess.Service
	// AIRequesterRights: may a person still have an AI triage of a finding.
	AIRequesterRights aitriage.RequesterRights
	WorkflowExecutor  *automation.WorkflowExecutor
	// AIQueueWorker runs what waits in the AI work queue on this replica.
	AIQueueWorker *aitriage.QueueWorker
	// AIChecks moves the AI checks of many findings along on this replica.
	AIChecks *aicheckapp.Engine
	AIBudget *aitriage.BudgetService
	// AICheckPeople and AICheckResults are what people do with a check.
	AICheckPeople  *aicheckapp.Checks
	AICheckResults *aicheckapp.Results
	aiQueue        *postgres.AIWorkQueue
	// AIAnalysis manages AI agents (service accounts that triage like a
	// person, with accountable owners) and their runs.
	AIAnalysis *aianalysis.Service
	// AIKnowledge manages the knowledge organizations give their AI agents
	// and retrieves it for runs.
	AIKnowledge *aiknowledge.Service
	// AIExecutor runs single-shot AI kinds in the API process.
	AIExecutor *aianalysis.BuiltinExecutor
	// AIWorker sends AI agents' runs to the organization's AI workers and
	// applies their results (nil when AI or the command queue is off).
	AIWorker *aianalysis.WorkerExecutor

	// WebSocket
	WebSocketHub *websocket.Hub
	// ModuleChangeBus fans module toggles out to every replica's route-gate
	// cache; nil without Redis. Started with the WebSocket bridge.
	ModuleChangeBus *redis.ModuleChangeBus
	// ModuleGate is the process-wide module state cache (see NewServices).
	ModuleGate *middleware.ModuleGate
	// IPAllowlistBus fans IP allowlist changes out to every replica's gate.
	IPAllowlistBus *redis.CacheInvalidationBus
	// F-8: Single-use ticket service used by WS upgrade auth.
	// SessionRevocations rejects access tokens of signed-out sessions
	// immediately (nil without Redis).
	SessionRevocations *redis.SessionRevocationStore

	// Email
	Email        *auth.EmailService
	EmailEnqueue tenantapp.EmailJobEnqueuer

	// Encryption
	Encryptor crypto.Encryptor
	// CredentialSecrets seals leaked-credential secrets (built on Encryptor).
	CredentialSecrets *credential.SecretProtector
	// IngestQueue stores CI results and file imports, sealed, for the
	// ingest worker (RFC-122).
	IngestQueue *ingestqueue.Queue

	// JWT
	JWTGenerator *jwt.Generator

	// SSO
	SSO *auth.SSOService

	// Social OAuth login (Google / GitHub / Microsoft). nil when no provider
	// is configured, which keeps the OAuth routes unregistered.
	OAuth *auth.OAuthService
	// PersonalOrgs makes the personal organization at sign-up (the sign-up
	// policy switch).
	PersonalOrgs *auth.PersonalOrganizations

	// Domain-ownership verification (SSO P1) — the verified-domain JIT gate.
	DomainVerify *domainverify.Service
	// AddressClassifier decides whether an invitee is internal or external
	// (RFC-058).
	AddressClassifier *tenantapp.AddressClassifier
	// OrgTrust manages trusted organizations (RFC-058).
	OrgTrust *orgtrustapp.Service

	// The platform sign-up policy (who may create an organization).
	Signup *signupapp.Service
	// Onboarding: the fork of an account without an organization and the
	// join-request inbox (RFC-104).
	Onboarding *onboardingapp.Service
	// AccountDeletion: self-service account deletion with a grace period.
	AccountDeletion *accountdeletionapp.Service
	// PlatformEmail is the platform's SMTP settings, set in the admin console
	// (RFC-079); its Sender backs Email.
	PlatformEmail *platformemail.Service
	// AlertDestinations sends to the platform administrators and knows whether
	// the messages arrive.
	AlertDestinations *platformalert.Destinations
	// Settings moved from the environment into the console (RFC-079): the
	// CAPTCHA keys, the one-time deployment region, the default storage
	// quota, the alert webhook and the platform AI provider. SettingRecorder
	// writes their audit rows and notices.
	SettingRecorder *consolesetting.Recorder
	// ScopeNames is the blocked target names policy (RFC-154): the
	// government and military rule, the operator's names and exceptions.
	ScopeNames      *scopenames.Service
	PlatformCaptcha *platformcaptcha.Service
	// PlatformSocialLogin is the console's social login setting; nil without
	// the settings store.
	PlatformSocialLogin *platformsociallogin.Service
	DeploymentRegion    *deploymentregion.Service
	StorageQuota        *storagequota.Service
	// FeedLimits is how old the vulnerability data may be before it is out
	// of date (console setting); nil without the settings store.
	FeedLimits *feedlimits.Service
	// FeedRelay receives every feed through a platform relay sensor in relay
	// mode (RFC-142); nil without a database or platform settings.
	FeedRelay *feedrelay.Service
	// EdgeSync runs external attack-surface sync links (RFC-159).
	EdgeSync *edgesync.Service
	// FeedWatch alerts and raises the all-user banner when vulnerability
	// data goes stale, in every feed mode; nil without platform settings.
	FeedWatch *feedwatch.Service
	// LookupJobs asks the platform's instance-scope sensors passive
	// questions for an organization (lookup.ct@1).
	LookupJobs    *lookupjobapp.Service
	ScanIdentity  *scanidentity.Service
	PlatformAlert *platformalert.Service
	PlatformAI    *platformai.Service
	OrgRelay      *orgrelay.Service
	// LeakedSecretPolicy is the platform default of whether imported leaked
	// secret values are kept (organizations may override it).
	LeakedSecretPolicy *leakedsecretpolicy.Service
	// SecondApproval is the optional second approval of private network
	// ranges and platform roles (off until a platform owner turns it on).
	SecondApproval *secondapprovalpolicy.Service
	// PrivateDestinations: the console's private ranges for outbound requests.
	PrivateDestinations *privatedestinations.Service
	// OutboundProxy: the console's outbound routes (direct or through a
	// proxy, per destination type).
	OutboundProxy *outboundproxy.Service
	// VulnFeedSources is where the vulnerability feed is fetched from (the
	// console setting over the environment); nil without the settings store.
	VulnFeedSources *vulnfeedsources.Service
	PlatformMFA     *platformmfa.Service
	// OrganizationSetup is whether owners set up their own sign-in.
	OrganizationSetup *organizationsetup.Service
	// TenantAI is the organizations' AI settings (consent, source, own provider).
	TenantAI *tenantai.Service
	// AIMasking is the organization's AI masking policy and its preview.
	AIMasking *tenantai.MaskingService
	// AIMaskMaps keeps each AI run's placeholder map, encrypted, until it expires.
	AIMaskMaps *aimaskmap.Store
	// ScanPolicy is the platform policy for scan approval (RFC-073)
	// (wired in wireScopeApprovers, after the email service exists).
	ScanPolicy *scanpolicy.Service
	// ScanGovernance is scan approval governance (RFC-073): settings,
	// requests and the run gate (wired in wireScopeApprovers).
	ScanGovernance *scangovapp.Service
	// The request-access queue (sign-up closed, requests allowed).
	AccessRequest *accessrequestapp.Service
	// AssistantConversations is each person's assistant conversations.
	AssistantConversations *assistantapp.ConversationService
	// Assistant answers questions, reading only through the asking person's
	// own session.
	Assistant *assistantapp.Service
	// SignupEvents is the console's sign-up feed and burst alerts.
	SignupEvents *signupeventapp.Service
	// RefusedSignIns is what an administrator reads about an address that
	// cannot sign in.
	RefusedSignIns *refusedsigninapp.Service

	// SignInDrafts records tests of the sign-in setups organizations prepare
	// and sweeps the stale ones.
	SignInDrafts *ownersso.Service
	// Plans and limits.
	Entitlement *entitlementapp.Service
	// PlatformChanges writes an administrator's change to the organization's log.
	PlatformChanges *platformchange.Recorder
	// GrantProvider answers for grants; nil unless an extension of the
	// build provides one.
	GrantProvider limits.GrantProvider
	// ExtensionHost is what the build's extensions get their Deps from.
	ExtensionHost extensionhost.Host
	// Idle Free workspaces (reminder, read-only, warnings, deletion due).
	IdleWorkspaces *lifecycleapp.Service
	// OrganizationGate refuses every credential of a suspended organization;
	// Suspension suspends and restores organizations (console).
	OrganizationGate *suspension.Gate
	Suspension       *suspension.Service
	// OrgDeletion schedules, cancels and carries out organization deletions.
	OrgDeletion *orgdeletion.Service
	// FindingLifecycle manages the organization's finding sub-statuses and
	// lifecycle schemes (RFC-110).
	FindingLifecycle *findinglifecycleapp.Service

	// SAML 2.0 SP (RFC-009 9d/9e)
	SAML *auth.SAMLService

	// Admin-console SAML / identity-provider changes wait for an owner of
	// the organization (RFC-022).
	SSOChange *auth.SSOChangeService

	// SCIM 2.0 provisioning (RFC-009)
	SCIMToken        *scim.TokenService
	SCIMProvisioning *scim.ProvisioningService
	SCIMGroups       *scim.GroupService
}

// scimMembershipAdapter adapts TenantService to scim.MembershipManager, injecting
// a system audit context so SCIM-driven membership changes go through the full
// lifecycle (session revoke + permission-cache clear + audit).
type scimMembershipAdapter struct {
	svc *tenantapp.TenantService
}

func scimAuditContext(tenantID shared.ID) audit.AuditContext {
	return audit.AuditContext{TenantID: tenantID.String(), ActorEmail: "scim-provisioning"}
}

func (a scimMembershipAdapter) AddMember(ctx context.Context, tenantID, userID shared.ID, role string) error {
	_, err := a.svc.AddMember(ctx, tenantID.String(), tenantapp.AddMemberInput{UserID: userID, Role: role}, shared.ID{}, scimAuditContext(tenantID))
	return err
}

func (a scimMembershipAdapter) SuspendMember(ctx context.Context, tenantID, membershipID shared.ID) error {
	return a.svc.SuspendMember(ctx, membershipID.String(), scimAuditContext(tenantID))
}

func (a scimMembershipAdapter) ReactivateMember(ctx context.Context, tenantID, membershipID shared.ID) error {
	return a.svc.ReactivateMember(ctx, membershipID.String(), scimAuditContext(tenantID))
}

// OffboardMember is SCIM delete: offboard, or disable when the member owns
// work that an administrator must hand to someone first.
func (a scimMembershipAdapter) OffboardMember(ctx context.Context, tenantID, membershipID shared.ID) error {
	return a.svc.DeprovisionMember(ctx, membershipID.String(), scimAuditContext(tenantID))
}

// UpdateMemberRole satisfies scim.RoleManager for SCIM group → role mapping.
// With an actor (a mapping saved in the console) the change runs as that
// person, so the owner-only rule for changing an administrator applies and
// the audit entry names them. Without one (an identity-provider push) it runs
// as SCIM provisioning and the audit entry carries the SCIM token from the
// request context. leftGroup, when set, is named in that one entry.
func (a scimMembershipAdapter) UpdateMemberRole(ctx context.Context, tenantID, membershipID shared.ID, role string, actorID *shared.ID, leftGroup string) error {
	actx := scimAuditContext(tenantID)
	if actorID != nil {
		actx = audit.AuditContext{TenantID: tenantID.String(), ActorID: actorID.String()}
	}
	_, err := a.svc.UpdateMemberRole(ctx, membershipID.String(), tenantapp.UpdateMemberRoleInput{Role: role, LeftGroup: leftGroup}, actx)
	return err
}

// ServiceDeps contains dependencies needed to create services.
type ServiceDeps struct {
	Config      *config.Config
	Log         *logger.Logger
	DB          *sql.DB
	Repos       *Repositories
	RedisClient *redis.Client
	// IngestDB is the ingest pool (DB_INGEST_MAX_CONNS); nil uses the API's.
	IngestDB *postgres.DB
	// Extensions are the build's extensions (nil or empty: the default build).
	Extensions *extensionhost.Set
}

// NewServices initializes all services.
func NewServices(deps *ServiceDeps) (*Services, error) {
	cfg := deps.Config
	log := deps.Log
	repos := deps.Repos

	s := &Services{}

	// Initialize credentials encryptor
	var err error
	s.Encryptor, err = initEncryptor(cfg, log)
	if err != nil {
		return nil, err
	}
	if repos.PlatformSetting != nil {
		s.PlatformEmail = platformemail.NewService(repos.PlatformSetting, s.Encryptor, repos.AdminAuditLog, log)
	}
	s.initConsoleSettings(cfg, repos, log)
	// Blocked target names (RFC-154): every guardrails built below reads
	// this one policy.
	s.initScopeNames(cfg, repos, deps, log)
	if s.IngestQueue, err = initIngestQueue(cfg, repos); err != nil {
		return nil, err
	}
	// Back-pressure at accept: 429 past the tenant's queue limit, refused
	// when the depth cannot be read.
	s.IngestQueue.SetBackpressure(repos.IngestJob, cfg.Ingest.MaxPendingPerTenant)

	// Initialize audit service first (used by others)
	s.Audit = audit.NewAuditService(repos.Audit, log)
	// A write that holds only the actor's id still records who acted.
	s.Audit.SetActorEmailLookup(audit.NewUserActorEmails(repos.User))

	// Limits and feature denies: every creation path checks the
	// organization's limits (docs/architecture/limits.md). Seats and
	// invitations are checked where the rows are inserted. No source beyond
	// the operator's own rows unless the internal API is on.
	s.Entitlement = entitlementapp.NewService(repos.Limits, repos.AdminAuditLog, log)
	// What an administrator changes for an organization goes to its own log.
	s.PlatformChanges = platformchange.NewRecorder(s.Audit, log)
	s.Entitlement.SetPlatformChanges(s.PlatformChanges)
	// Grants (off unless granted) come only from an extension of the
	// build; the default build has none.
	s.ExtensionHost = extensionhost.Host{
		DB: deps.DB, Log: log, Production: cfg.IsProduction(), ManagedService: cfg.App.ManagedService,
		Entitlements: extensionEntitlements{s.Entitlement},
	}
	if deps.DB != nil {
		s.GrantProvider = deps.Extensions.Grants(context.Background(), s.ExtensionHost)
		s.Entitlement.SetGrantProvider(s.GrantProvider)
	}
	if repos.PlatformSetting != nil {
		s.StorageQuota = storagequota.NewService(repos.PlatformSetting, s.Entitlement, s.SettingRecorder, cfg.Storage.TenantQuotaMB)
		s.FeedLimits = feedlimits.NewService(repos.PlatformSetting, s.SettingRecorder, log)
	}
	if repos.PlatformSetting != nil {
		s.PlatformMFA = platformmfa.NewService(repos.PlatformSetting, s.SettingRecorder, cfg.App.ManagedService, cfg.Auth.MFAFloor)
		s.OrgRelay = orgrelay.NewService(repos.PlatformSetting, s.SettingRecorder, cfg.App.ManagedService, cfg.App.OrgEmailRelayMode, log)
		s.LeakedSecretPolicy = leakedsecretpolicy.NewService(repos.PlatformSetting, s.SettingRecorder, cfg.App.ManagedService, log)
		s.SecondApproval = secondapprovalpolicy.NewService(repos.PlatformSetting, s.SettingRecorder, log)
		s.PrivateDestinations = privatedestinations.NewService(repos.PlatformSetting, s.SettingRecorder, log)
		s.PrivateDestinations.SetSignupOpen(cfg.Auth.SignupMode == config.SignupModeOpen)
		// Every replica applies the console ranges now and keeps them current.
		s.PrivateDestinations.Start(context.Background())
		s.OutboundProxy = outboundproxy.NewService(repos.PlatformSetting, s.Encryptor, s.SettingRecorder, log)
		// Every replica applies the saved routes now and keeps them current.
		s.OutboundProxy.Start(context.Background())
	}
	s.initVulnFeedSources(cfg, repos, log)
	s.IdleWorkspaces = lifecycleapp.NewService(repos.IdleLifecycle, s.Audit, repos.AdminAuditLog, repos.Admin, nil, log)
	// Suspended organizations: one access gate every credential path asks,
	// in front of a shared Redis cache so a change reaches every replica on
	// its next request (docs/architecture/organization-suspension.md).
	var orgStatusCache suspension.StatusCache
	if deps.RedisClient != nil {
		c, cerr := redis.NewCache[suspension.CachedStatus](deps.RedisClient, suspension.CachePrefix, suspension.CacheTTL)
		if cerr != nil {
			log.Warn("organization status cache off; every check reads the database", "error", cerr)
		} else {
			orgStatusCache = c
		}
	}
	s.OrganizationGate = suspension.NewGate(repos.OrganizationStatus, orgStatusCache, log)
	s.Suspension = suspension.NewService(repos.OrganizationStatus, s.OrganizationGate, repos.AdminAuditLog, s.Audit, log)
	for _, r := range []interface{ SetLimits(limits.Checker) }{
		repos.Tenant, repos.Asset, repos.APIKey, repos.CIRun, repos.Sensor, repos.SensorPairing, repos.Finding,
	} {
		r.SetLimits(s.Entitlement)
	}
	s.FindingLifecycle = findinglifecycleapp.NewService(repos.LifecycleSubStatus, repos.LifecycleScheme, s.Entitlement, s.Audit, log)

	// Initialize core services
	s.User = tenantapp.NewUserService(repos.User, log)
	s.Tenant = tenantapp.NewTenantService(repos.Tenant, log,
		tenantapp.WithTenantAuditService(s.Audit),
		tenantapp.WithUserInfoProvider(tenantapp.NewUserDisplayNames(repos.User)),
	)
	// The user service lets AddMember enforce Security.AllowedDomains and lets
	// the suspend/reactivate notifier resolve the recipient.
	s.Tenant.SetUserService(s.User)
	s.Tenant.SetSecondPersonStore(postgres.NewSecondPersonRepository(&postgres.DB{DB: deps.DB}))
	// A suspended organization takes no new member: accepting its invitation
	// is refused before anything changes.
	s.Tenant.SetOrganizationGate(s.OrganizationGate)

	// Initialize asset services
	s.Asset = asset.NewAssetService(repos.Asset, log)
	s.Asset.SetRepositoryExtensionRepository(repos.RepoExt)
	s.Asset.SetBranchRepository(repos.Branch)
	s.Asset.SetRepositoryIdentity(repos.RepoIdentity)
	// Wire owner_ref→user auto-resolution (was dead: SetUserMatcher never called,
	// so an email owner_ref never resolved to a real user_id). Membership-checked.
	s.Asset.SetUserMatcher(assetOwnerMatcher{users: repos.User, tenants: repos.Tenant})
	s.Asset.SetAssetGroupRepository(repos.AssetGroup)
	s.Asset.SetAccessControlRepository(repos.AccessControl)
	// One Layer 2 enforcer for every service: the caller comes from the HTTP
	// auth context, so the admin decision is the auth layer's. A member with
	// no scope row sees nothing, in every organization.
	s.DataScope = datascope.New(repos.DataScope, httpDataScopeCaller, log)
	s.DataScope.SetAdminLookup(membershipAdminLookup(repos.Tenant))
	// D6: a restricted viewer holding dashboards:org:view is counted over the
	// organization by the dashboard figures (ViewerScope).
	s.DataScope.SetAggregateCheck(func(ctx context.Context) bool {
		return middleware.HasPermission(ctx, permission.DashboardsOrgView.String())
	})
	s.DataScope.SetOwnerLookup(datascope.MembershipOwnerLookup(repos.Tenant))
	s.Asset.SetDataScope(s.DataScope)
	s.Asset.SetScoringConfigProvider(asset.NewTenantScoringConfigProvider(repos.Tenant))
	s.Asset.SetRedisClient(deps.RedisClient)
	// The Postgres asset repository also implements the narrow
	// LifecycleRepository side-interface; wire it so the snooze
	// endpoint can write lifecycle_paused_until without going
	// through the full load-modify-save path.
	s.Asset.SetLifecycleRepository(repos.Asset)
	s.Asset.SetStateHistoryRepository(repos.AssetStateHistory)
	// Which source decides an asset attribute (RFC-069).
	s.Asset.SetAttributeSources(repos.AssetAttributeSources, repos.Tenant)
	s.Asset.SetFreshness(repos.AssetFreshness)
	s.Asset.SetResolution(repos.AssetResolution)
	s.Asset.SetCoverage(repos.AssetCoverage)
	s.Asset.SetCoverageInfoPolicy(coverageapp.GovernanceSwitch{Settings: s.Tenant})
	s.Asset.SetResolvedPorts(repos.AssetRelationship)
	// How an asset was found: its ancestor chain (docs/architecture/easm.md).
	s.Asset.SetLineage(repos.AssetRelationship)
	s.AssetCoverage = coverageapp.NewService(repos.AssetCoverage, log)
	s.Asset.SetChangeTimeline(repos.AssetChangeEvents)
	s.Asset.SetAttributeSourceLister(repos.AssetChangeEvents)
	// A precedence change re-resolves the organization's assets (RFC-069).
	s.Tenant.SetAssetPolicyListener(s.Asset)
	// Business-aligned risk scoring: score an asset's EFFECTIVE criticality —
	// MAX(own, its business unit, the business services it powers) — the SAME
	// floor rule (and the SAME lookup adapter) that finding-priority uses, so
	// risk_score and finding priority stop disagreeing. Batch-first; nil-safe
	// (falls back to own criticality). Raises scores for BU-critical assets only.
	s.Asset.SetBusinessContextLookup(postgres.NewBusinessContextLookupRepo(deps.DB))
	// Compensating controls lower an asset's risk score (likelihood-impact model).
	s.Asset.SetControlReductionLookup(postgres.NewCompensatingControlLookupRepo(deps.DB))
	s.Asset.SetRiskContributorReader(postgres.NewAssetRiskQueueRepository(&postgres.DB{DB: deps.DB}))

	s.AssetGroup = asset.NewAssetGroupService(repos.AssetGroup, log)
	s.AssetGroup.SetDataScope(s.DataScope)
	s.AssetGroup.SetNeverScanned(postgres.NewAssetLastScanRepository(&postgres.DB{DB: deps.DB}))
	// Groups that fill themselves: rules, member sources and history. Asset
	// changes ask for the tenant's rule groups to be evaluated again
	// (debounced); the periodic controller is the safety net.
	s.AssetGroup.SetRuleStore(repos.AssetGroup, repos.Asset)
	s.AssetGroup.SetOwnerCheck(datascope.MembershipOwnerLookup(repos.Tenant))
	s.AssetGroupRules = asset.NewGroupRuleScheduler(s.AssetGroup, 0, log)
	s.Asset.SetGroupRuleNotifier(s.AssetGroupRules)
	s.AssetType = asset.NewAssetTypeService(repos.AssetType, repos.AssetTypeCat, log)
	s.Scope = scope.NewService(repos.ScopeTarget, repos.ScopeExcl, repos.Asset, log)
	// Every web job carries the path exclusions of its hosts, whatever path
	// creates it (RFC-056 §5): the command repository's create guard. A
	// web-scoped nuclei job needs a confined sensor (NO_CONFINED_SENSOR).
	webJobGuard := scope.NewWebJobGuard(s.Scope, repos.Sensor)
	repos.Command.SetCreateGuard(webJobGuard)
	// The platform's scope guardrails (RFC-054 §8): public suffixes, the deny
	// list and CIDR caps on every new entry; the deny list and the proof mode
	// at dispatch (the ownership gate below).
	scopeGuardrails, badDeny := scopedom.NewGuardrails(cfg.Scope.MaxPublicCIDRv4, cfg.Scope.MaxPublicCIDRv6, cfg.Scope.DenyExtra)
	if len(badDeny) > 0 {
		return nil, fmt.Errorf("SCOPE_DENY_EXTRA has entries that are neither a domain nor an address range: %v", badDeny)
	}
	scopeGuardrails = scopeGuardrails.WithPublicCodeHosts(cfg.Scope.PublicCodeHostsExtra)
	s.Scope.SetGuardrails(scopeGuardrails)
	s.Scope.SetRecordedAddresses(repos.Attribution) // the addresses of excluded names
	s.Scope.SetOtherNames(repos.Attribution)        // former, merged and recorded names
	s.Scope.SetZones(repos.ScanZone)                // the scan zones a pattern replacement reports on
	s.ScopeGuardrails = scopeGuardrails
	scopeCoverage := postgres.NewScopeCoverageRepository(&postgres.DB{DB: deps.DB})
	s.Scope.SetCoverage(scopeCoverage, s.DataScope)
	s.Scope.SetCITrustLinks(postgres.NewScopeCITrustLinkRepository(&postgres.DB{DB: deps.DB})) // CI trusts manage repository entries
	s.Scope.SetExclusionMatches(scopeCoverage)                                                 // bulk exclusion preview (research/124)
	s.Scope.SetEntryImpact(scopeCoverage)                                                      // bulk entry change preview
	// The Scope page's provider addresses card (research/531): decisions,
	// the move out of scope, the person-confirmed addresses.
	s.Scope.SetProviderAddresses(postgres.NewScopeProviderRepository(&postgres.DB{DB: deps.DB}))
	// Out of scope for good closes the findings, back in scope reopens
	// them (research/320); every exclusion change kicks a pass.
	effectsRepo := postgres.NewScopeEffectsRepository(&postgres.DB{DB: deps.DB})
	s.ScopeEffects = scope.NewEffects(effectsRepo, s.Audit, log)
	s.Asset.SetHiddenKeeper(effectsRepo)
	s.ScopeEffects.SetHiding(cfg.Scope.HideOutOfScope)
	s.Scope.SetEffects(s.ScopeEffects)
	s.Asset.SetScopeKick(s.ScopeEffects.Kick) // archiving hides, unarchiving shows
	s.AssetLiveness = livenessapp.NewService(postgres.NewAssetLivenessRepository(&postgres.DB{DB: deps.DB}), s.Tenant, s.Audit, log)
	if s.AssetCoverage != nil {
		s.AssetCoverage.WithLiveness(s.AssetLiveness)
	}
	// Program entries (RFC-065) cover nothing a program lists as out of
	// scope: the authority check reads the program exclusions.
	programRepo := postgres.NewBountyProgramRepository(&postgres.DB{DB: deps.DB})
	s.Scope.SetProgramExclusions(programRepo)
	s.Scope.SetProgramLister(programRepo)
	s.ScopeSnapshots = postgres.NewScopeSnapshotRepository(&postgres.DB{DB: deps.DB})
	letterRepo := postgres.NewAuthorizationLetterRepository(&postgres.DB{DB: deps.DB})
	s.Scope.SetLetters(letterRepo)
	s.BountyProgram = bountyprogramapp.NewService(programRepo, s.DataScope, log)
	// Program sync (RFC-065 §14): the outbound guard, the token encrypted
	// with APP_ENCRYPTION_KEY, and every sync that narrows audited as the
	// system or the person who ran it.
	s.BountyProgram.SetSync(bountysource.New(), s.Encryptor,
		func(err error) bool { return errors.Is(err, bountysource.ErrGone) },
		programSyncAuditor(s.Audit))
	s.BountyProgram.SetAssigner(programRepo)
	// Program channels and the organization-channel opt-in (RFC-065 §15.4).
	programDelivery := postgres.NewProgramDeliveryRepository(&postgres.DB{DB: deps.DB})
	s.BountyProgram.SetDeliveryStore(programDelivery)
	s.ProgramDelivery = programDelivery
	s.ProgramAssigner = programRepo
	// The public program catalog and the feed importer (RFC-065 §16).
	catalogRepo := postgres.NewPublicProgramRepository(&postgres.DB{DB: deps.DB})
	s.BountyProgram.SetCatalog(catalogRepo)
	// Chunked (v2) bundles are fetched through the SSRF-guarded client with
	// retries, resume and mirror fall-back, and applied chunk by chunk with
	// a durable checkpoint (docs/architecture/feed-transfer.md); the v1 reader stays the fallback.
	feedTransfer := programfeedapp.Transfer{URLs: cfg.Scope.ProgramFeedURLs, CacheDir: cfg.Scope.FeedCacheDir,
		Client: httpsec.FeedHTTPClient(0), Registerer: prometheus.DefaultRegisterer}
	if (cfg.Scope.ProgramFeedDir != "" || len(cfg.Scope.ProgramFeedURLs) > 0) && cfg.Scope.ProgramFeedRootKeyID != "" {
		s.ProgramFeed = programfeedapp.NewImporter(programfeedapp.DirSource(cfg.Scope.ProgramFeedDir), catalogRepo,
			s.BountyProgram, cfg.Scope.ProgramFeedRootKeyID, log).WithChunks(catalogRepo, feedTransfer)
	}
	if cfg.Scope.ProgramFeedLocalBundleDir != "" {
		localTransfer := feedTransfer
		localTransfer.URLs, localTransfer.Registerer = nil, nil
		s.ProgramFeedLocal = programfeedapp.NewLocalImporter(cfg.Scope.ProgramFeedLocalBundleDir, catalogRepo,
			s.BountyProgram, catalogRepo, log).WithChunks(catalogRepo, localTransfer)
	}
	s.BountyProgram.SetGuardrails(scopeGuardrails)
	s.BountyProgram.SetNotifier(s.Scope)
	// A program entry over the organization's own scope waits for approval
	// when the importer's data scope is limited.
	s.BountyProgram.SetAssetAccess(s.Scope)
	// Program rules (RFC-065 §12) are matched against the scope entries.
	s.BountyProgram.SetRuleScope(s.Scope)
	// RFC-040 §11.5: program entries reach the job signer's ledger through
	// the scope service's hook (a no-op without a signer).
	s.BountyProgram.SetLedger(s.Scope)
	// Scan windows (RFC-067): policies selected by assets, scope entries,
	// zones and programs; program testing windows are a source.
	s.ScanWindowResolver = scanwindowapp.NewResolver(repos.ScanWindowPolicy, repos.ScanWindowOverride)
	s.ScanWindowResolver.SetAssets(repos.ScanWindowAsset)
	s.ScanWindowResolver.SetScope(s.Scope, programRepo)
	s.AttackSurface = attack.NewSurfaceService(repos.Asset, repos.AssetRelationship, log)
	// Wire the KEV/critical finding counter for exposure-chain analysis.
	s.AttackSurface.SetFindingRiskCounter(repos.Finding)
	s.AttackSurface.SetPathFindingReader(repos.Finding) // lead finding and counts per step of the attack paths to one asset
	s.AttackSurface.SetDataScope(s.DataScope)
	s.AttackSurface.SetStateHistory(repos.AssetStateHistory) // recent changes: real removals + exposure changes
	if repos.Attribution != nil {
		// recent changes say "Added · needs review" for names not in the inventory (RFC-054 §4.4)
		s.AttackSurface.SetAttributionRecords(repos.Attribution)
	}
	// Continuous threat modeling: composes exposure chains + attacker profiles +
	// ATT&CK catalog + live findings into a per-scope threat model.
	s.ThreatModel = threatmodel.NewService(
		repos.ThreatModel, s.AttackSurface, repos.Asset, repos.AssetRelationship,
		repos.AttackerProfileReader, repos.Finding, log)
	s.ThreatModel.SetDataScope(s.DataScope)
	s.AssetRelationship = asset.NewAssetRelationshipService(repos.AssetRelationship, repos.Asset, log)
	s.AssetRelationship.SetDataScope(s.DataScope)
	s.AssetRelationship.SetGraphReader(repos.AssetRelationship)
	s.RelationshipSuggestion = asset.NewRelationshipSuggestionService(repos.RelationshipSuggestion, repos.Asset, repos.AssetRelationship, log)
	s.RelationshipSuggestion.SetDataScope(s.DataScope)
	s.AssetImport = asset.NewAssetImportService(repos.Asset, log)
	s.AssetImport.SetAssetService(s.Asset)
	s.AssetImport.SetExclusions(s.Scope)

	// Initialize finding source service (read-only system configuration)
	s.FindingSource = finding.NewFindingSourceService(repos.FindingSource, repos.FindingSourceCat, log)

	// Initialize finding source cache service (global cache, 24h TTL)
	s.FindingSourceCache, err = finding.NewFindingSourceCacheService(deps.RedisClient, repos.FindingSource, log)
	if err != nil {
		return nil, fmt.Errorf("failed to create finding source cache service: %w", err)
	}

	// Initialize component & branch services
	s.Component = asset.NewComponentService(repos.Component, repos.Asset, log)
	s.Component.SetDataScope(s.DataScope)
	s.SBOMImport = asset.NewSBOMImportService(repos.Component, repos.Asset, log)
	s.SBOMImport.SetDataScope(s.DataScope)
	// One remediation-group key applier for every path that creates findings
	// (scan ingest, CVE matching, manual, license policy).
	remediationKeys := remediation.NewKeyApplier(repos.FindingRemediationKey, log)
	s.LicensePolicy = licapp.NewService(repos.LicensePolicy, repos.Finding, repos.Tenant, log)
	s.LicensePolicy.SetRemediationKeyApplier(remediationKeys)
	s.SBOMImport.SetLicenseEvaluator(s.LicensePolicy)
	s.VEX = vexapp.NewService(repos.VEXStatement, s.DataScope, s.Audit, log)
	s.ReportSchedule = module.NewReportScheduleService(repos.ReportSchedule, log)
	s.ReportSchedule.SetRecipientPolicy(repos.Tenant)
	s.UserDashboard = dashboardapp.NewService(repos.UserDashboard, log)
	s.UserDashboard.SetAuditService(s.Audit)
	s.UserDashboard.SetLimitReader(s.Entitlement)
	s.UserDashboard.SetMembershipReader(repos.Tenant)
	s.UserDashboard.SetSettingsStore(s.Tenant)
	// Widget results from the fact tables, stored as snapshots.
	s.DashboardWidgets = dashwidgets.NewService(s.UserDashboard, s.DataScope, repos.DashboardWidget, log)
	s.DashboardWidgets.SetSnapshots(repos.DashboardSnapshot, repos.UserDashboard, repos.Tenant, s.Tenant)
	s.DashboardWidgets.SetAttackPaths(s.AttackSurface)
	s.Posture = postureapp.NewService(repos.EASMPosture, s.DataScope, log.With("service", "easm-posture"))
	s.DashboardWidgets.SetPosture(s.Posture)
	s.DashboardWidgets.SetComplianceBenchmarks(repos.ComplianceChecks)
	// Saved list views (D15): one page config per page that has views.
	s.SavedView = savedviewapp.NewService(repos.SavedView, map[string]savedviewapp.PageConfig{
		savedview.PageFindings: {
			Registry:   vulnerability.FindingFields,
			Permission: permission.FindingsRead.String(),
			GroupBy:    vulnerability.FindingGroupDimensions(),
			Extra:      []string{"branch_status", savedviewapp.ModeParam},
			Params:     savedviewapp.ListModeParams,
		},
		// The vulnerabilities list: the findings filter plus the list's own
		// params (kev, epss_gte, q, sort...). The /views routes need
		// findings:read; this page also needs vulnerabilities:read.
		savedview.PageVulnerabilities: {
			Registry:   vulnerability.FindingFields,
			Permission: permission.VulnerabilitiesRead.String(),
			Extra:      append([]string{"branch_status"}, vulnerability.CVEListParams...),
			Params:     vulnerability.CVEListPageParams,
		},
		// The asset inventory: its own registry, run as the viewer like
		// every view (GET /assets?view=<id>).
		savedview.PageAssets: {
			Registry:   assetlist.Fields,
			Permission: permission.AssetsRead.String(),
			Extra:      []string{"properties", "with_triage", savedviewapp.ModeParam},
			Params:     savedviewapp.ListModeParams,
		},
	}, log)
	s.SavedView.SetAuditService(s.Audit)
	s.Branch = asset.NewBranchService(repos.Branch, log)

	// Initialize vulnerability & exposure services
	s.Vulnerability = finding.NewVulnerabilityService(repos.Vulnerability, repos.Finding, log)
	s.Vulnerability.SetRemediationKeyApplier(remediationKeys)
	s.Vulnerability.SetCommentRepository(repos.FindingComment)
	s.Vulnerability.SetCommentReactionRepository(repos.CommentReaction)
	s.Vulnerability.SetAuditService(s.Audit)                     // audits reaction moderation and duplicate marking
	s.Vulnerability.SetDataFlowRepository(repos.DataFlow)        // Wire data flow loading
	s.Vulnerability.SetIssueLinkStore(repos.FindingIssueLinks)   // same-issue groups
	s.Vulnerability.SetApprovalRepository(repos.FindingApproval) // Wire approval workflow
	// An AI agent never lowers risk alone, whatever the organization's levels.
	s.Vulnerability.SetAIAgentChecker(repos.AIAnalysis)
	s.Vulnerability.SetDecisionKeepStore(repos.FindingDecisionKeep) // review flags and keeping a decision
	s.Vulnerability.SetSeverityRequestRepository(repos.SeverityRequest)
	s.Vulnerability.SetAccessControlRepository(repos.AccessControl)
	s.Vulnerability.SetAssigneeProfileReader(repos.AccessControl) // list rows carry the assignee name
	s.Vulnerability.SetAssigneeChecker(repos.AccessControl)       // an assignee must be an active member of the tenant (21b C2)
	s.Vulnerability.SetDataScope(s.DataScope)
	s.Vulnerability.SetLocationReader(repos.SoftwareMatch) // a version-match finding's services, filtered by data scope
	s.Vulnerability.SetFindingViewSettings(s.Tenant)       // the organization's work-view defaults
	s.Vulnerability.SetMemberSearcher(repos.Tenant)        // the assignee picker lists only members who can read the finding
	s.Vulnerability.SetKEVChecker(repos.ThreatIntel.KEV()) // governed classification: does the new CVE keep KEV standing
	s.Vulnerability.SetAssetRefChecker(s.DataScope)        // POST /findings asset_id: tenant + caller scope
	s.Vulnerability.SetBranchLookup(repos.Branch)          // a finding branch must belong to its asset
	// Bulk changes by filter run as operations the caller reads back.
	s.Vulnerability.SetOperationStore(postgres.NewOperationRepository(&postgres.DB{DB: deps.DB}))
	// They outlive their request: the author's rights are read again before
	// each chunk.
	s.Vulnerability.SetWorkRights(workrights.New(s.DataScope, repos.Tenant, workflowPermissionReader{roles: repos.Role}, middleware.BindWorkRights))
	// Bulk dismiss of findings: idempotency, the daily budget and undo.
	s.Vulnerability.SetBulkDismissStore(postgres.NewFindingBulkDismissRepository(&postgres.DB{DB: deps.DB}))
	s.FindingActivity = activity.NewFindingActivityService(repos.FindingActivity, repos.Finding, log)
	s.FindingActivity.SetUserRepo(repos.User) // Wire user lookup for activity broadcasts
	// Note: WebSocket broadcaster is wired later after WebSocketHub is initialized

	// Wire activity service dependencies
	s.Vulnerability.SetActivityService(s.FindingActivity)    // Wire activity tracking
	s.Vulnerability.SetAIChangeReader(repos.Finding)         // undo of changes made at once
	s.Vulnerability.SetTaskRecomputer(repos.RemediationTask) // a delete re-derives the tasks that held the findings
	s.Vulnerability.SetUserRepository(repos.User)            // Wire user lookup for activity records

	// Note: AITriage is wired to VulnerabilityService later after AITriage initialization

	// Initialize finding lifecycle service (closed-loop: fix_applied → verify → resolved)
	s.FindingActions = finding.NewFindingActionsService(
		repos.Finding, repos.AccessControl, repos.Group, repos.Asset,
		s.FindingActivity, deps.DB, log,
	)
	s.FindingActions.SetDataScope(s.DataScope)
	// Every route that marks a fix applied uses the same ownership rule.
	s.Vulnerability.SetFixApplierCheck(s.FindingActions.FixAppliers)
	s.FindingActions.SetConfirmerNames(s.Vulnerability.ConfirmerNames)
	// Organization finding lifecycles (RFC-110): every status path is also
	// decided by the scheme selected for the finding, which can only narrow
	// the platform's decision.
	s.Vulnerability.SetLifecycles(s.FindingLifecycle)
	s.FindingActions.SetLifecycles(s.FindingLifecycle)
	// A bulk fix claim (findings bulk, remediation group and campaign
	// resolves) queues a proof-of-fix re-check per finding, like the
	// dedicated fix-applied action.
	s.Vulnerability.SetProofOfFixQueuer(s.FindingActions.QueueProofOfFix)
	s.Vulnerability.SetProofOfFixWaiting(s.FindingActions.WaitingChecks)
	// One path for the side effects of a status change (finding actions, VEX).
	s.FindingActions.SetStatusEffects(s.Vulnerability)
	s.VEX.SetStatusEffects(s.Vulnerability)
	// Finding source analytics: Tool Insights + the DefectDojo-dependency ratio
	// (RFC-013's measure-to-phase-out guardrail). repos.Finding provides the
	// SourceBreakdown query.

	s.Exposure = exposure.NewExposureService(repos.Exposure, repos.ExposureStateHistory, log)
	s.Exposure.SetDataScope(s.DataScope)
	s.Exposure.SetAnyScan(postgres.NewAssetLastScanRepository(&postgres.DB{DB: deps.DB}))
	// Analyst severity override: stored on the exposure, audited.
	s.Exposure.SetSeverityStore(repos.Exposure)
	s.Exposure.SetItemReader(repos.Exposure)
	s.Exposure.SetAuditService(s.Audit)
	// Accepting or dismissing a high or critical exposure or leaked
	// credential (one gate for both routes).
	exposureDispositions := exposure.NewDispositionGate(
		postgres.NewExposureDispositionRepository(&postgres.DB{DB: deps.DB}), s.Audit, log)
	// The gate follows the organization's false-positive and risk
	// acceptance levels (one person decides under "off", the default).
	exposureDispositions.SetApprovalLevels(s.Tenant)
	s.Exposure.SetDispositionGate(exposureDispositions)
	s.ThreatIntel = threat.NewIntelService(repos.ThreatIntel, log)
	if s.FeedLimits != nil {
		s.ThreatIntel.SetLimits(s.FeedLimits.Limits)
	}
	if repos.PlatformSetting != nil {
		// The platform layer of the scan identification markers.
		s.ScanIdentity = scanidentity.NewService(repos.PlatformSetting, s.SettingRecorder)
	}
	// Feed relay (RFC-142): the signed releases (vulnerability data with
	// KEV and EPSS, release notices) through a platform relay sensor.
	s.FeedRelay = newFeedRelayService(cfg, deps.DB, repos, s, log)
	if s.FeedRelay != nil && repos.AdminAuditLog != nil {
		// A relay sensor designated on enrollment is audited (critical).
		s.FeedRelay.SetAudit(repos.AdminAuditLog)
	}
	s.FeedWatch = newFeedWatch(repos, s, log)
	s.VersionCheck = versioncheck.New(postgres.NewVersionCheckRepository(&postgres.DB{DB: deps.DB}), versioncheck.Config{
		Enabled: cfg.Worker.VersionCheckEnabled, URL: cfg.Worker.VersionCheckURL,
		Verifier: releaseFeedVerifier(cfg, log), Running: version.Get().Version,
		OnFeed: learnComponentReleases,
		// In relay mode the release feed comes through the relay sensor.
		Offline: relayMode(s),
	}, log)
	// Monitoring > Software updates switches the daily check without a restart;
	// VERSION_CHECK_ENABLED=false stays a ceiling.
	if repos.PlatformSetting != nil {
		s.VersionCheck.SetSettings(repos.PlatformSetting)
	}
	// The first-party sensor and SDK releases the stored feed lists, before
	// the first request (the controller reloads them every hour).
	refreshCtx, cancelRefresh := context.WithTimeout(context.Background(), 10*time.Second)
	if err := s.VersionCheck.Refresh(refreshCtx); err != nil {
		log.Warn("release feed not loaded at start-up; built-in sensor and SDK versions apply until the next reload", "error", err)
	}
	cancelRefresh()
	// EASM producers write exposures through one writer that announces new
	// and reopened rows through the notification outbox in the same
	// transaction (research/22 P0-7, decision E4).
	easmDB := &postgres.DB{DB: deps.DB}
	easmAlerts := postgres.NewEASMAlerter(easmDB)
	easmExposures := postgres.NewEASMExposureWriter(easmDB, easmAlerts)
	repos.EASMDNS.WithAlerts(easmAlerts)
	// Immediate alerts of web endpoint changes share the exposure alerts'
	// outbox, hourly budget and attribution rules.
	repos.WebEndpoint.SetAlerter(postgres.NewWebAlerter(easmAlerts))
	s.CertMonitor = certmonitorapp.NewService(repos.Asset, easmExposures, log)
	// CT queries are lookup jobs on the platform's sensors (lookup.ct@1):
	// the platform makes no CT request itself. CT monitoring is available
	// while such a sensor is connected.
	s.LookupJobs = newLookupJobService(cfg, deps.DB, log)
	if s.LookupJobs != nil {
		s.CertMonitor.SetSource(certmonitorapp.SensorSource{Jobs: s.LookupJobs})
	}
	s.CertMonitor.SetDomainSources(repos.VerifiedDomain, repos.ScopeTarget)
	// Stored CT exposures follow their host to its own asset (research/22 P0-9).
	s.CertMonitor.SetRelinker(repos.Exposure)
	s.CertMonitor.SetExpiryResolver(repos.EASMDNS)
	// A daily step judges stored end dates: a host not read again must not
	// stay "expiring soon" after its date.
	s.CertExpiry = certmonitorapp.NewExpirySweep(repos.Exposure, repos.Exposure, repos.ExposureStateHistory, easmExposures, repos.EASMDNS)
	// Excluded names are neither queried nor discovered (RFC-042 F16).
	s.CertMonitor.SetExclusions(s.Scope)
	s.CertMonitor.SetStateStore(repos.CTMonitorState)
	// Re-check a little under the sweep interval: the next scheduled run
	// re-queries, an API restart in between does not.
	s.CertMonitor.SetLimits(cfg.Worker.CertMonitorMaxDomainsPerRun, easmRecheck(cfg.Worker.CertMonitorInterval))
	// A tenant may turn CT off (E8 opt-out) or set its own interval (P0-11).
	s.CertMonitor.SetTenantSettings(s.Tenant)
	// DNS-only EASM checks (RFC-036 P1): dangling CNAME/NS, email posture.
	if cfg.Worker.EASMDNSChecksEnabled {
		dnsClient, err := dnsprobe.New(dnsprobe.Config{Server: cfg.Worker.EASMDNSResolver, QPS: cfg.Worker.EASMDNSQPS})
		if err != nil {
			log.Warn("EASM DNS checks disabled: no resolver", "error", err)
		} else {
			s.EASMDNS = easmdnsapp.NewService(s.dnsCollector(dnsClient), repos.EASMDNS, easmExposures, log)
			s.EASMDNS.SetLimits(cfg.Worker.EASMDNSMaxNamesPerRun, easmRecheck(cfg.Worker.EASMDNSInterval))
			s.EASMDNS.SetTenantSettings(s.Tenant)
		}
	}
	// Domain registrations that end soon or have ended: reads what lookups
	// stored, contacts nobody.
	s.DomainExpiry = domainexpiry.NewService(postgres.NewDomainExpiryRepository(easmDB).WithAlerts(easmAlerts), easmExposures, log)
	// Run-now and seed-triggered sweeps (research/22 P0-11): CT then DNS
	// checks for one tenant, each honoring the tenant's switches.
	var sweepCT easmapp.SweepCT
	if cfg.Worker.CertMonitorEnabled {
		// Runs only while a platform sensor serves CT lookups (checked per
		// sweep).
		sweepCT = s.CertMonitor
	}
	var sweepDNS easmapp.SweepDNS
	if s.EASMDNS != nil {
		sweepDNS = s.EASMDNS
	}
	// Passive lookalike-domain monitoring (RFC-083): its own resolver client
	// (low rate), exposures through the EASM writer (alerts) and the DNS
	// repository's auto-resolve. No CT counter: the platform makes no CT
	// request itself, so lookalike candidates carry no certificate count
	// until a platform sensor can carry CT lookups.
	var (
		lookalikeDNS       easmapp.LookalikeDNS
		lookalikeCT        easmapp.CTCounter
		lookalikeExposures easmapp.LookalikeExposures
		lookalikeResolver  easmapp.LookalikeResolver
		lookalikeLog       = log
	)
	if d, err := dnsprobe.New(dnsprobe.Config{Server: cfg.Worker.EASMDNSResolver, QPS: 5}); err != nil {
		log.Warn("lookalike checks disabled: no resolver", "error", err)
	} else {
		lookalikeDNS, lookalikeExposures, lookalikeResolver = s.dnsCollector(d), easmExposures, repos.EASMDNS
		lookalikeLog = log.With("service", "easm-lookalikes")
	}
	s.EASMLookalikes = easmapp.NewLookalikeService(repos.EASMLookalike, lookalikeDNS, lookalikeCT, lookalikeExposures, lookalikeResolver, lookalikeLog)
	if lookalikeDNS != nil {
		s.EASMLookalikes.SetSettings(s.Tenant) // per-organization opt-out of CT lookups
	}
	s.EASMSweep = easmapp.NewSweepService(sweepCT, sweepDNS, postgres.NewEASMSweepRepository(&postgres.DB{DB: deps.DB}), log)
	s.CredentialImport = integration.NewCredentialImportService(repos.Exposure, repos.ExposureStateHistory, log)
	s.CredentialImport.SetDataScope(s.DataScope)
	s.CredentialImport.SetDispositionGate(exposureDispositions)
	// Leaked-credential secrets are sealed with the platform credential key
	// on every write path, and the fingerprint HMAC is keyed per organization
	// from it.
	s.CredentialSecrets = credential.NewSecretProtector(s.Encryptor, []byte(cfg.Encryption.Key))
	s.CredentialImport.SetSecretProtector(s.CredentialSecrets)
	s.Exposure.SetSecretProtector(s.CredentialSecrets)
	if deps.DB != nil {
		s.LeakedSecretPolicy.SetFieldStore(postgres.NewLeakedClearFields(deps.DB, s.CredentialSecrets))
	}
	// Whether a secret value is kept at all: the organization's choice, else
	// the platform default. Without the console settings store nothing is
	// kept (fail closed).
	secretStorage := leakedsecretpolicy.NewResolver(s.LeakedSecretPolicy, repos.Tenant, log)
	s.CredentialImport.SetStoragePolicy(secretStorage)
	s.CredentialReveals = newPersonLimiter(deps.RedisClient, "credential_reveal", integration.MaxRevealsPerPerson, integration.RevealWindow, log)
	s.CredentialRevealNotices = newPersonLimiter(deps.RedisClient, "credential_reveal_notice", 1, integration.RevealWindow, log)
	s.Exposure.SetStoragePolicy(secretStorage)

	// Initialize dashboard service
	s.Dashboard = module.NewDashboardService(repos.Dashboard, log)
	s.Dashboard.SetDataScope(s.DataScope)
	// D6 (dashboards:org:view) is decided once, by s.DataScope.ViewerScope.
	// The home page's open findings figure is kept for a minute per
	// organization and reader's scope.
	if deps.RedisClient != nil {
		kept, err := redis.NewCache[module.OpenSummary](deps.RedisClient, "dashboard:open", time.Minute)
		if err != nil {
			return nil, fmt.Errorf("open findings cache: %w", err)
		}
		repos.Dashboard.KeepOpenSummaries(kept)
	}

	// Initialize SLA service
	s.SLA = sla.NewService(repos.SLA, log)

	// Initialize Priority Classification service (RFC-004)
	epssAdapter := postgres.NewEPSSAdapter(repos.ThreatIntel.EPSS().(*postgres.EPSSRepository))
	kevAdapter := postgres.NewKEVAdapter(repos.ThreatIntel.KEV().(*postgres.KEVRepository))
	s.PriorityClassification = finding.NewPriorityClassificationService(
		repos.Finding, repos.Asset,
		epssAdapter, kevAdapter,
		repos.PriorityRule, repos.PriorityAudit, log,
	)
	// Wire compensating controls into priority classification (RFC-005 Gap 6)
	s.PriorityClassification.SetDataScope(s.DataScope)
	// Feed exploitation evidence (CISA SSVC) as a priority input.
	s.PriorityClassification.SetSSVCLookup(postgres.NewSSVCLookup(deps.DB))
	s.PriorityClassification.SetControlLookup(postgres.NewCompensatingControlLookupRepo(deps.DB))
	// A control never lowers a priority, except during an organization's
	// notice period.
	controlLowering := postgres.NewControlLoweringRepository(deps.DB)
	s.PriorityClassification.SetControlLoweringDates(controlLowering)

	// Business-aligned prioritization: raise an asset's effective criticality to
	// the MAX of {own, its business unit, the business services it powers} so BU /
	// service criticality actually drives priority. Batch-first; nil-safe.
	s.PriorityClassification.SetBusinessContextLookup(postgres.NewBusinessContextLookupRepo(deps.DB))

	// CTEM ownership rule: a finding on an asset with NO assigned owner cannot be
	// safely deprioritized, so it is floored at P2. Opt-in per tenant via
	// RiskScoring.FloorUnownedAtP2 (default OFF — no silent change for existing
	// tenants). The owner-presence lookup is batch + tenant-scoped and only runs
	// for tenants that enabled the floor.
	s.PriorityClassification.SetAssetOwnerLookup(postgres.NewAssetOwnershipLookupRepo(deps.DB))
	s.PriorityClassification.SetOwnershipFloorPolicy(finding.NewTenantOwnershipFloorPolicy(repos.Tenant))
	// RFC-036 §6.8: findings on assets whose attribution is not confirmed
	// (needs_review, candidate, rejected) are capped at P2.
	if repos.Attribution != nil {
		s.PriorityClassification.SetAttributionLookup(repos.Attribution)
	}

	// Edits that lower an asset's exposure, criticality or crown-jewel flag are
	// decided under the organization's approval policy when they would drop an
	// open P0/P1 finding (docs/architecture/asset-risk-governance.md).
	s.AssetRiskGovernance = finding.NewAssetRiskGovernance(s.Vulnerability, s.PriorityClassification,
		repos.Asset, repos.AssetRiskRequest, s.Asset, log)
	s.Asset.SetRiskGovernor(assetRiskGovernor{s.AssetRiskGovernance})

	// anti-flap priority flood guard. Caps per-tenant top-class
	// fan-out at 50/hour — protects Jira/outbox from scanner-induced
	// bursts while keeping the classification itself intact on the
	// dashboard.
	s.PriorityClassification.SetPriorityFloodGuard(finding.NewPriorityFloodGuard(finding.PriorityFloodConfig{}))

	// Close-the-loop: feed attack-path reachability (from the exposure-chain
	// graph) into prioritization, so an internal asset on a validated
	// internet→KEV/crown-jewel path is treated as reachable. Cached 5m/tenant.
	// One oracle serves both consumers (classification and exposure enrichment):
	// the underlying chains are cached per tenant by the surface service.
	var reachOracle *reachabilityOracle
	if s.AttackSurface != nil {
		reachOracle = newReachabilityOracle(s.AttackSurface, time.Minute, log)
		s.PriorityClassification.SetReachabilityOracle(reachOracle)
	}

	// CTEM Discovery: enrich EXPOSURE events on the read path with the SAME
	// machinery findings use — effective (business-aligned) criticality, asset
	// reachability / internet-exposure, and EPSS/KEV for any exposure carrying a
	// CVE id. Additive and best-effort: nil-safe deps degrade gracefully, and no
	// exposure row is mutated or migrated.
	if s.Exposure != nil {
		exposureEnricher := exposure.NewExposureEnricher(repos.Asset, log)
		exposureEnricher.SetBusinessContextLookup(postgres.NewBusinessContextLookupRepo(deps.DB))
		if reachOracle != nil {
			exposureEnricher.SetReachabilityOracle(reachOracle)
		}
		exposureEnricher.SetThreatIntel(exposureEPSSShim{epssAdapter}, exposureKEVShim{kevAdapter})
		s.Exposure.SetEnricher(exposureEnricher)
	}

	// Close-the-loop (Part 1): feed the threat-model engine's output into
	// prioritization, so an asset the engine placed on an OPEN, high-score
	// modeled attack chain is treated as reachable. Nil-safe: no threat model /
	// no matching threat → no effect. Cached 5m/tenant.
	if repos.ThreatModel != nil {
		s.PriorityClassification.SetThreatModelOracle(
			newThreatModelOracle(repos.ThreatModel, defaultThreatScoreThreshold, 5*time.Minute))
	}

	// Finding-priority recompute wiring:
	//   producers → ControlChangePublisher → finding_priority_queue (DB;
	//   triggers queue the rest) → finding-priority worker (workers.go) →
	//   Reclassifier → EnrichAndClassifyBatch on the asset's open findings.
	s.Scoring = postgres.NewScoringRepository(&postgres.DB{DB: deps.DB})
	s.ReclassifyQueue = reclassify.NewQueue(s.Scoring)
	s.ControlChangePub = controller.NewControlChangePublisher(s.ReclassifyQueue, log)
	s.Reclassifier = reclassify.NewReclassifier(
		repos.Finding, repos.Asset, s.PriorityClassification, log,
	)
	s.Reclassifier.SetQueue(s.Scoring, s.Scoring)
	repos.FindingIssueLinks.SetPriorityQueue(s.Scoring) // a confirmed version match is scored again
	s.Reclassifier.SetWriter(s.Scoring)
	s.Tenant.SetScoringVersions(s.Scoring)
	// Recompute the SLA deadline when a sweep escalates a finding's priority
	// (e.g. a CVE newly listed in KEV → P0), so the deadline tightens instead
	// of staying at its laxer pre-escalation value.
	s.Reclassifier.SetSLARecomputer(sla.NewApplier(s.SLA))

	// Manually-created findings (VulnerabilityService.CreateFinding, source=
	// 'manual') must run through the SAME priority/SLA brain as ingested
	// findings — otherwise they land with priority_class/sla_deadline NULL and
	// is_reachable=false, invisible to the P0-P3 dashboards, the priority queue,
	// and SLA. Reuse the exact classifier + SLA-service instances the ingest
	// path uses (see SetPriorityClassifier / SetSLAApplier on s.Ingest below).
	s.Vulnerability.SetAssetRepository(repos.Asset)
	s.Vulnerability.SetPriorityClassifier(s.PriorityClassification)
	if s.SLA != nil {
		s.Vulnerability.SetSLAApplier(sla.NewApplier(s.SLA))
	}

	// IOC catalog. Runtime telemetry reached the correlator only through
	// the protocol v1 /telemetry-events route, which is retired.
	s.IOCRepo = repos.IOC

	// bulk-action safety rail. Defaults: 500 rows/request,
	// 10k rows/tenant/hour. Attached to bulk finding handlers below.
	s.BulkGuard = finding.NewBulkGuard(finding.BulkGuardConfig{})
	s.Vulnerability.SetBulkGuard(s.BulkGuard)

	// Initialize Pentest service
	s.Pentest = compliance.NewPentestService(
		repos.PentestCampaign, repos.Finding,
		repos.PentestRetest, repos.PentestTemplate,
		repos.PentestReport, log,
	)
	s.Pentest.SetAssetRefChecker(s.DataScope)
	// A lead or reviewer accepting a risk goes through the exception record.
	s.Pentest.SetRiskAcceptanceRequester(pentestRiskAcceptanceAdapter{findings: s.Vulnerability})
	s.Pentest.SetCampaignMemberRepository(repos.PentestCampaignMember)
	s.Pentest.SetCampaignGroupGrantRepository(repos.PentestCampaignGroups)
	s.Pentest.SetCampaignSignoffRepository(repos.PentestSignoff)
	s.Pentest.SetAttachmentLookup(repos.Attachment) // authorization letter must be a file of the campaign
	s.Pentest.SetCampaignSecrets(repos.PentestSecret, s.Encryptor)
	s.Pentest.SetPentestPolicyReader(pentestPolicyReader{tenants: s.Tenant})
	s.Pentest.SetReportTemplateRepository(repos.PentestReportTemplate)
	s.PentestChecklists = compliance.NewPentestChecklistService(
		repos.PentestChecklistTpl, repos.PentestChecklist, repos.PentestCampaign,
		repos.PentestCampaignMember, repos.Finding, log,
	)
	s.Pentest.SetChecklistCoverage(s.PentestChecklists) // checklist coverage in reports
	if s.SLA != nil {
		s.Pentest.SetSLACalculator(s.SLA) // deadline from the org SLA policy when a finding is published
	}
	s.Pentest.SetAuditService(s.Audit)                     // audit logging for team changes + status changes
	s.Pentest.SetFindingActivityService(s.FindingActivity) // finding activity trail
	// Cross-tenant guard: reject adding a campaign member from another tenant.
	// The SetTenantMemberChecker seam was never wired, so the check was dead.
	s.Pentest.SetTenantMemberChecker(pentestTenantMemberAdapter{tenants: repos.Tenant})
	// Note: Pentest notification wiring happens later after NotificationService is initialized

	// Initialize Attachment service (file upload/download).
	// The server-wide storage is operator configuration (STORAGE_PROVIDER):
	//   local (default)  files under STORAGE_LOCAL_PATH (./data/attachments);
	//                    in Docker/Kubernetes mount a volume there.
	//   s3 | minio       an S3-compatible bucket (STORAGE_BUCKET, _REGION,
	//                    _ENDPOINT, _ACCESS_KEY, _SECRET_KEY); needed when more
	//                    than one API replica serves attachments without a
	//                    shared (ReadWriteMany) volume.
	// Attachments record the provider "local" for this server-wide storage
	// whatever its driver: before switching STORAGE_PROVIDER, copy the files
	// with `bootstrap-admin storage migrate` (file-storage.md).
	var fileStorage attachment.FileStorage
	switch cfg.Storage.Provider {
	case "local", "":
		storagePath := cfg.Storage.LocalPath
		if storagePath == "" {
			storagePath = "./data/attachments"
		}
		fileStorage = storage.NewLocalStorage(storagePath)
		log.Info("attachment storage: local filesystem", "path", storagePath)
	case attachment.ProviderS3, attachment.ProviderMinIO:
		s3Store, err := storage.NewOperatorS3Storage(cfg.Storage.Bucket, cfg.Storage.Region,
			cfg.Storage.Endpoint, cfg.Storage.AccessKey, cfg.Storage.SecretKey)
		if err != nil {
			return nil, fmt.Errorf("attachment storage: %w", err)
		}
		if err := s3Store.SetServerSideEncryption(cfg.Storage.SSE, cfg.Storage.SSEKMSKeyID); err != nil {
			return nil, fmt.Errorf("attachment storage: %w", err)
		}
		fileStorage = s3Store
		log.Info("attachment storage: S3-compatible bucket", "provider", cfg.Storage.Provider,
			"bucket", cfg.Storage.Bucket, "endpoint", cfg.Storage.Endpoint, "sse", cfg.Storage.SSE)
	default:
		// Used to fall back to local storage with only a warning, so a typo
		// (or "gcs") silently kept files on an ephemeral container disk.
		return nil, fmt.Errorf("unsupported STORAGE_PROVIDER %q (local, s3 or minio)", cfg.Storage.Provider)
	}
	fileStorage = storage.Instrument(fileStorage, storage.BackendServer)
	s.Attachment = integration.NewAttachmentService(repos.Attachment, fileStorage, log)
	s.AuditArchive = fileStorage
	s.Attachment.SetMetrics(storage.Metrics{})
	s.Attachment.SetDirectDownloads(cfg.Storage.DirectDownload)
	s.Attachment.SetTenantQuota(cfg.Storage.TenantQuotaMB << 20)
	if s.StorageQuota != nil {
		s.Attachment.SetTenantQuotaSource(s.StorageQuota.QuotaBytes)
	}
	// Retention: evidence of deleted findings/campaigns and never-linked
	// uploads are purged by the attachment-retention controller.
	s.Attachment.SetRetention(repos.Attachment, integration.RetentionSettings{
		OrphanGrace:       time.Duration(cfg.Storage.OrphanGraceDays) * 24 * time.Hour,
		UnlinkedRetention: time.Duration(cfg.Storage.UnlinkedRetentionHours) * time.Hour,
	}, s.Audit)
	// Stored files of deleted rows (report templates, stored reports) are
	// removed by the same sweep.
	s.Attachment.SetBlobDeletionQueue(repos.Attachment)
	// Report templates and stored reports live in the organization's file
	// storage; the report-file-migration job moves rows that still hold bytes.
	repos.PentestReport.SetFileStore(integration.NewReportFiles(s.Attachment))
	repos.PentestReportTemplate.SetFileStore(integration.NewReportFiles(s.Attachment))
	// Optional malware scanning of new uploads (marks, never blocks).
	if cfg.Storage.ClamdAddress != "" {
		clamd, err := malware.NewClamd(cfg.Storage.ClamdAddress, 0)
		if err != nil {
			return nil, fmt.Errorf("STORAGE_CLAMD_ADDRESS: %w", err)
		}
		s.Attachment.SetMalwareScanner(clamd, repos.Attachment, s.Audit)
		log.Info("attachment malware scanning: clamd", "address", cfg.Storage.ClamdAddress)
	}
	s.Pentest.SetEvidenceImageReader(s.Attachment) // evidence images in reports
	// Authorization letters keep their file in the attachment storage (RFC-065 §13).
	s.ScopeLetters = scope.NewLetterService(postgres.NewAuthorizationLetterRepository(&postgres.DB{DB: deps.DB}),
		letterFiles{svc: s.Attachment}, s.Scope.NotifyAdminsMsg)
	// A revoked letter's entries leave the job signer's ledger at once.
	s.ScopeLetters.OnRevoke(s.Scope.NarrowLetter)
	// Wire per-tenant storage resolution (tenants can configure S3/MinIO in settings)
	storageResolver := auth.NewSettingsStorageResolver(deps.DB, s.Encryptor, log)
	// "local" is always the operator storage above, never a tenant-chosen
	// path; a tenant's own S3/MinIO bucket goes through the SSRF guard.
	s.Attachment.SetTenantStorageResolver(storageResolver, storage.NewTenantStorageFactory(fileStorage))
	// Wire the attachment store as the backing store for manual finding evidence
	// (POST/GET /findings/{id}/evidence). Tenant-scoped; does not touch the
	// pentest campaign gate.
	s.Vulnerability.SetEvidenceStore(s.Attachment)
	// Organization deletion erases the tenant's stored files (every backend)
	// before its rows, and refuses when it cannot.
	s.Tenant.SetBlobEraser(s.Attachment)
	// An owner's deletion waits out a grace period (the organization is
	// closed meanwhile); the purge worker and the console delete through
	// DeleteTenant (docs/architecture/organization-deletion.md).
	s.OrgDeletion = orgdeletion.NewService(repos.OrganizationStatus, s.Tenant, s.OrganizationGate, repos.AdminAuditLog, s.Audit, log)

	// Initialize Compliance service
	s.Simulation = compliance.NewSimulationService(repos.Simulation, repos.ControlTest, log)
	// Persist simulation runs (previously the run repo was never wired, so every
	// run was computed and discarded — run history was always empty).
	s.Simulation.SetRunRepo(repos.SimulationRun)
	// Simulation targets follow the scan act-scope rule (RFC-050 W3, 21b H4).
	s.Simulation.SetActScope(actscope.New(s.DataScope, repos.Asset, s.Scope, repos.VerifiedNames).SetPrograms(programRepo, s.DataScope), s.DataScope)
	// Validation (CTEM Stage-4): sensors POST proof-of-fix / technique evidence,
	// which is persisted (redacted) and reconciled into finding status.
	evidenceStore := validation.NewEvidenceStore(repos.ValidationEvidence)
	// Stage-4's second question: "did our controls react?". Correlates
	// the tenant's runtime telemetry against each validation's execution
	// window. Reports no_telemetry_source (an explicit UNKNOWN) when no
	// telemetry is reaching the platform at all, so a missing EDR/XDR
	// integration is never rendered as a failed control.
	evidenceStore.SetDetectionCorrelator(
		validation.NewDetectionCorrelator(repos.TelemetryProbe),
	)
	s.ValidationEvidence = validation.NewEvidenceIngestService(
		evidenceStore,
		findingMutatorAdapter{repo: repos.Finding},
		nil, // retest notifier: optional; status revert still happens without it
		findingMutatorAdapter{repo: repos.Finding}, // verdict recorder (validation_outcome / downgraded_at)
		log,
	)
	// Producer side: dispatch a safe-check validation job for a finding. The
	// sensor runs the probe and reports back; the command-completion hook maps
	// the result into evidence via ValidationEvidence above.
	// One dispatcher, the only producer of validate commands, for every
	// re-check, retest and simulation probe. Each job passes the active-probe
	// gate (scope exclusions, private-range policy, attribution, scan zones)
	// of the scan service, set below once it exists; until then it refuses.
	probeGate := &lateTargetGate{}
	validationDispatcher := validation.NewCommandDispatcher(repos.Command, probeGate, log)
	s.ValidationRun = validation.NewRunService(
		repos.Finding,
		repos.Asset,
		validationDispatcher,
		validation.DefaultSelector{},
		[]validation.ExecutorKind{validation.KindSafeCheck},
		log,
	)
	// Capability-gate the dispatch on a live per-tenant check for an online
	// validation-capable sensor, mirroring scan dispatch. Without this the API
	// would enqueue validate commands (on fix_applied auto-retest and live
	// simulation runs) even when no sensor can execute them — the command would
	// sit unconsumed and the simulation run would strand in "running". With it,
	// dispatch is observably skipped until a validation sensor is deployed, then
	// self-activates. See validation.ErrNoValidationSensor.
	s.ValidationRun.SetSensorAvailability(validationSensorAvailability{sensors: repos.Sensor})
	// RFC-011.2 Phase 2b: route the deeper `nuclei` re-verify rung when — and only
	// when — a `validate:nuclei`-capable sensor is online. Inert-safe: with no such
	// sensor this gate returns false and routing is byte-for-byte Phase 2a
	// (safe-check only). Reuses the same sensor-registry capability query.
	s.ValidationRun.SetNucleiAvailability(validationSensorAvailability{sensors: repos.Sensor})
	// A cross-scanner finding re-runs the template named after its CVE only
	// when that template ran on one of the tenant's sensors before.
	s.ValidationRun.SetTemplateEvidence(repos.Finding)
	// RFC-012 Phase 1b: real safe-check dispatch. An eligible simulation
	// (network-addressable target + safe-checkable technique) runs for real via
	// the validation dispatcher; the command-completion hook finalizes the run.
	//
	// This MUST come after s.ValidationRun is assigned above. It used to sit 14
	// lines earlier, which stored a nil *validation.RunService in the
	// SafeCheckDispatcher interface — and a nil pointer in a non-nil interface
	// passes `s.safeCheck == nil`, so tryDispatchLive called through it and
	// panicked on the nil receiver instead of falling back to the synthetic
	// path.
	s.Simulation.SetSafeCheckDispatcher(s.ValidationRun)

	// Continuous retest (RFC-039): re-run a finding's own nuclei template plus a
	// reachability probe through the same validate-command dispatcher, so the
	// same fail-closed active-probe gate applies (exclusions, zones,
	// attribution). Evidence is recorded advisory-only; the retest service
	// settles the finding (fixed / still present / unknown).
	s.Retest = retestapp.NewService(
		repos.FindingRetest,
		repos.Finding,
		repos.Asset,
		repos.Command,
		validationDispatcher,
		validationSensorAvailability{sensors: repos.Sensor},
		log,
	)
	s.Retest.SetAuditLogger(s.Audit)
	// RFC-057 R2: a confirmed fix resolves only when the tenant opted in.
	s.Retest.SetPolicy(retestapp.TenantPolicy{Tenants: repos.Tenant})
	s.Retest.SetClosureSettings(s.Tenant) // the organization's closing mode decides a confirmed fix's close

	// Finding evidence (docs/architecture/finding-evidence.md): secret values
	// are sealed with the platform key (re-keyed by cmd/rekey).
	s.Evidence = evidenceapp.NewService(repos.FindingEvidence, s.Encryptor, s.Tenant, repos.FindingActivity, s.Audit, log)
	s.Evidence.SetFindings(repos.Finding)
	s.Evidence.SetCampaignTeam(s.DataScope)
	if err := pentesttext.SetSecret(cfg.Encryption.Key); err != nil {
		return nil, fmt.Errorf("pentest text: %w", err)
	}
	s.Evidence.SetDailyCap(cfg.Ingest.EvidenceDailyCap) // 0 = built-in per-tenant default
	s.Retest.SetEvidenceStore(s.Evidence)
	s.Retest.SetDetectionURLs(repos.FindingEvidence)
	if s.Pentest != nil {
		s.Pentest.SetEvidenceState(s.Evidence)       // a write-up records the evidence version it was written against
		s.Pentest.SetManualEvidenceStore(s.Evidence) // recorded request/responses: masked, secrets encrypted
	}
	// The finding verification plan asks the retest service whether a
	// retest would run and why not.
	s.Vulnerability.SetRetestAvailability(s.Retest)
	s.Vulnerability.SetCoverageAutoResolveMode(string(ingest.ParseCoverageAutoResolveMode(cfg.Ingest.CoverageAutoResolve)))
	s.Vulnerability.SetClosureSettings(s.Tenant)

	s.ThreatActor = threat.NewActorService(repos.ThreatActor, log)
	s.RemediationCampaign = exposure.NewRemediationCampaignService(repos.RemediationCampaign, log)
	// A campaign holds tasks: what a restricted caller sees and may change of
	// it follows their data scope over its tasks' findings.
	s.RemediationCampaign.SetDataScope(s.DataScope)
	// Creates, edits, task adds and removals, status changes and deletes go
	// to audit_logs.
	s.RemediationCampaign.SetAuditLogger(s.Audit)
	// An AI helps the person who holds the work and never holds it.
	people := assignablePeople{members: repos.AccessControl, ai: repos.AIAnalysis}
	s.RemediationCampaign.SetAssigneeChecker(people) // a campaign owner must be an active member (21b C2)
	// Remediation tasks (RFC-098): who fixes an action and by when; state,
	// deadline and counters derived from the member findings.
	s.RemediationTask = remediation.NewTaskService(repos.RemediationTask, log)
	s.RemediationTask.SetDataScope(s.DataScope)
	s.RemediationTask.SetAssigneeChecker(people)
	// An owner who cannot see the task's findings: the picker explains it and naming one needs findings:assign.
	s.RemediationTask.SetOwnerAccess(repos.RemediationOwnerAccess)
	s.RemediationTask.SetAuditLogger(s.Audit)
	// Campaign <-> task: the campaign checks every task it takes; a task's
	// own campaign change goes through the campaign's write check.
	s.RemediationCampaign.SetTasks(s.RemediationTask.CampaignTasks())
	s.RemediationTask.SetCampaignGate(s.RemediationCampaign)
	// Mark fixed = the finding bulk path (legal steps, a note, the owner's
	// own findings, proof-of-fix queued) behind the abuse guard.
	s.RemediationTask.SetFixClaimer(s.Vulnerability, s.BulkGuard)
	// One exception over a task's open findings (RFC-111 §7).
	s.RemediationTask.SetExceptionRequester(s.Vulnerability)
	// Watchers of findings and tasks (RFC-120): the item services own the read
	// rules, so a watcher can never see more than a member could open.
	s.workMailStore = repos.WorkMail
	s.Participation = participation.NewService(repos.WorkItemSubscription, repos.AccessControl, log)
	s.Participation.SetItemAccess(participationdom.ItemFinding, s.Vulnerability.ParticipationAccess())
	s.Participation.SetItemAccess(participationdom.ItemTask, s.RemediationTask.ParticipationAccess())
	s.Participation.SetAuditLogger(s.Audit)
	s.Participation.SetAutoWatchPreference(repos.Notification)
	// Comments, status changes, fix claims and assignments reach the watchers;
	// people who take part become watchers.
	s.Vulnerability.SetParticipants(s.Participation)
	if deps.DB != nil {
		s.Query = queryapp.NewService(postgres.NewQueryExecutor(&postgres.DB{DB: deps.DB}, postgres.InteractiveQueryTimeout), s.DataScope, log)
	}
	// Remediation suggestions: algorithms propose, a person accepts.
	s.RemediationSuggest = remediation.NewSuggestionService(repos.RemediationSuggestion, log)
	s.RemediationSuggest.SetDataScope(s.DataScope)
	s.RemediationSuggest.SetAuditLogger(s.Audit)
	s.RemediationSuggest.SetTasks(s.RemediationTask)
	s.RemediationSuggest.SetSecretPlaces(repos.Finding)
	// Keys derived by older key rules are derived again before a run uses them.
	s.RemediationSuggest.SetKeyRederiver(remediationKeys)
	s.BusinessUnit = asset.NewBusinessUnitService(repos.BusinessUnit, repos.Asset, log)
	s.BusinessUnit.SetDataScope(s.DataScope)
	s.BusinessUnit.SetNeverScanned(postgres.NewAssetLastScanRepository(&postgres.DB{DB: deps.DB}))

	s.Compliance = compliance.NewComplianceService(
		repos.ComplianceFramework, repos.ComplianceControl,
		repos.ComplianceAssessment, repos.ComplianceMapping, log,
	)
	s.Compliance.SetFindingRepository(repos.Finding)
	s.Compliance.SetAudit(s.Audit)
	s.Compliance.SetDataScope(s.DataScope)

	// AI triage: always built, so an organization's own key works and the
	// platform provider can be turned on in the console without a restart.
	// Platform AI stays off until environment keys or the console set it.
	{
		llmFactory := llm.NewFactoryWithEncryption(cfg.AITriage, s.Encryptor)
		s.LLM = llmFactory
		// How many calls each model connection gets at the same time, over every
		// API replica.
		places := llm.NewMemoryPlaces()
		if deps.RedisClient != nil {
			places = redis.NewAIPlaces(deps.RedisClient)
		}
		s.LLM.SetPlaces(places)
		s.aiQueue = postgres.NewAIWorkQueue(&postgres.DB{DB: deps.DB})
		s.AIAccess = aiaccess.NewService(postgres.NewAIAccessRepository(&postgres.DB{DB: deps.DB}), s.Audit, log)
		s.AIAccess.SetWork(s.aiQueue)
		s.LLM.SetPause(aiPaused(s.aiQueue))
		if s.PlatformAI != nil {
			s.LLM.SetPlatformSource(s.PlatformAI)
			s.PlatformAI.SetTester(platformAITester(llmFactory))
		}
		s.AITriage = aitriage.NewAITriageService(
			repos.AITriage,
			repos.Finding,
			repos.Tenant,
			s.FindingActivity,
			triageProviders(llmFactory),
			cfg.AITriage,
			log,
		)
		s.AITriage.SetAuditService(s.Audit)
		s.AILimits = ailimitapp.NewGuard(s.Audit, log)
		s.AITriage.SetLimits(s.AILimits)
		s.AITriage.SetDataScope(s.DataScope)
		// Whoever sends finding data reads the settings with the platform's
		// mark of its model as internal.
		var aiSettings tenant.AISettingsRepository = repos.TenantAISettings
		if s.PlatformAI != nil {
			aiSettings = tenantai.WithInternalModel(repos.TenantAISettings, s.PlatformAI, log)
		}
		s.AITriage.SetAISettingsRepository(aiSettings)
		var orgPolicy tenantai.OrgPolicy // nil: own providers allowed
		if s.PlatformAI != nil {
			s.AITriage.SetPlatformAISource(s.PlatformAI)
			s.AITriage.SetOrgProviderPolicy(s.PlatformAI)
			orgPolicy = s.PlatformAI
		}
		s.TenantAI = tenantai.NewService(repos.TenantAISettings, s.Encryptor, s.Audit, llmFactory, orgPolicy, log)
		s.TenantAI.SetLimits(s.AILimits)
		s.TenantAI.SetAutoTriageDefaults(s.AITriage.AutoTriageDefaults)
		if s.PlatformAI != nil {
			s.TenantAI.SetInternalModel(s.PlatformAI)
		}
		s.TenantAI.SetAIUsers(func(ctx context.Context, tenantID, person shared.ID) (bool, error) {
			l, err := s.AIAccess.LevelOf(ctx, tenantID, person)
			return l.Covers(aiaccessdom.Use), err
		})
		s.AssistantConversations = assistantapp.NewConversationService(repos.AIAssistant, s.Audit, log)
		if s.Tenant != nil {
			s.TenantAI.SetLooseningNotifier(s.Tenant)
		}
		s.Vulnerability.SetAITriageService(s.AITriage) // Wire auto-triage on finding creation

		// The organization's AI data-egress policy, shared with MCP: pentest
		// findings above the TLP limit for AI, or of a campaign with AI off,
		// never reach the model.
		aiEgress := aipolicy.New(mcpPolicyReader{tenants: s.Tenant}, repos.PentestCampaign)
		s.AITriage.SetEgressPolicy(aiEgress)
		// What of a finding an AI model sees unmasked, and the run maps that
		// turn its answers back into real values
		// (docs/architecture/ai-context-masking.md).
		s.AIMasking = tenantai.NewMaskingService(repos.TenantAISettings, s.Vulnerability, repos.Asset, repos.Tenant,
			aibundle.NewBuilder(aiEgress), s.Audit, log)
		s.AIMasking.SetConnections(aiSettings, repos.TenantAISettings)
		s.AIMasking.SetSecretPlaces(repos.Finding)
		maskingEvidence := aievidence.NewService(repos.FindingEvidence, repos.TenantAISettings)
		maskingEvidence.SetSecretPlaces(repos.Finding)
		s.AIMasking.SetEvidence(maskingEvidence, repos.TenantAISettings)
		s.AIMasking.SetKnownExploited(repos.ThreatIntel.KEV())
		s.AIMasking.SetOwnNames(postgres.NewOwnNamesRepository(&postgres.DB{DB: deps.DB}))
		if s.Tenant != nil {
			s.AIMasking.SetLooseningNotifier(s.Tenant)
		}
		// AI triage masks its prompt under the same policy and seeded names.
		s.AITriage.SetMaskingInputs(s.AIMasking)
		s.AIMaskMaps = aimaskmap.NewStore(repos.AIMaskMaps, s.Encryptor, cfg.AITriage.MaskMapTTL)
		// A confident false-positive verdict on a medium or low finding is
		// recorded as a pending approval for a person; never applied.
		s.AITriage.SetFalsePositiveProposer(s.Vulnerability)

		// RFC-008: per-tenant LLM token budget. Always constructed so
		// Status() works for dashboards even before enforcement.
		// Check()/Record() short-circuit when BudgetEnabled=false —
		// the Phase 1 rollout ships the flag off so there is zero
		// behavior change on this deploy.
		budgetSvc := aitriage.NewBudgetService(
			repos.AITriageBudget, aitriage.BudgetServiceConfig{
				Enabled:               cfg.AITriage.BudgetEnabled,
				Strict:                cfg.AITriage.BudgetStrict,
				DefaultTokensPerMonth: cfg.AITriage.BudgetDefaultTokensPerMonth,
			}, log,
		)
		s.AITriage.SetBudgetService(budgetSvc)
		s.AIBudget = budgetSvc

		// The built-in executor: single-shot kinds in the API process,
		// through the analyze contract and masking, acting as an AI agent
		// through the finding commands.
		s.AIExecutor = aianalysis.NewBuiltinExecutor(repos.Finding, finding.AIAgentCommands{Findings: s.Vulnerability},
			aiSettings, llmFactory, s.AIMasking,
			aibundle.NewBuilder(aiEgress), s.AIMaskMaps, aianalysis.ExecutorConfig{
				MaxTokens: cfg.AITriage.MaxTokens, Temperature: cfg.AITriage.Temperature,
			}, log)
		s.AIExecutor.SetBudget(budgetSvc)

		// The in-product assistant: the organization's provider, masking
		// policy and token budget (docs/architecture/ai-assistant.md).
		s.TenantAI.SetTenantProviders(llmFactory)
		var assistantRuns assistantapp.RunStore = assistantapp.NewMemoryRuns()
		if deps.RedisClient != nil {
			assistantRuns = redis.NewAssistantRunStore(deps.RedisClient)
		}
		help, helpErr := assistantapp.LoadHelp()
		if helpErr != nil {
			log.Error("assistant: product help unavailable", "error", helpErr)
		}
		s.Assistant = assistantapp.NewService(assistantapp.Deps{
			Repo: repos.AIAssistant, Settings: s.TenantAI, Config: s.AITriage, Access: s.AIAccess, Providers: s.TenantAI, Maskers: s.AIMasking,
			Budget: budgetSvc, Runs: assistantRuns, Help: help, Product: brand.Name(), Audit: s.Audit, Log: log,
		})
		// Per-use-case settings: off refuses, suggest never applies, the data
		// class ceiling and minimum confidence (docs/architecture/ai-use-cases.md).
		s.AIExecutor.SetUseCases(s.TenantAI)
		// The organization's switch and limits on changes without a person
		// (docs/architecture/ai-autonomy.md).
		s.AIExecutor.SetAutonomy(s.TenantAI)
		s.AITriage.SetUseCases(s.TenantAI)
		s.AITriage.SetAutonomy(s.TenantAI)
		if s.PlatformAI != nil {
			s.AIExecutor.SetOwnProviderPolicy(s.PlatformAI.OrgProviderAllowed)
		}
		log.Info("AI triage service initialized",
			"budget_enabled", cfg.AITriage.BudgetEnabled,
			"budget_strict", cfg.AITriage.BudgetStrict,
		)
	}

	// Initialize API Key & Webhook services. APP_ENCRYPTION_KEY is
	// reused as the apikey pepper so any new tenant API key created
	// from now on is stored as HMAC(pepper, key) instead of plain
	// SHA-256. See crypto.HashTokenPeppered. Unset key → unpeppered
	// (dev only; production startup already refuses this above).
	// Every key hash the repository writes is stamped with the id of the
	// pepper that made it, so the keys still on a rotated-out pepper can be
	// counted (rekey -status).
	repos.APIKey.SetKeyPepperID(crypto.PepperID(cfg.Encryption.Key))
	s.APIKey = apikey.NewService(repos.APIKey, cfg.Encryption.Key, log)
	// Gate user-scoped keys on active membership so member offboarding revokes
	// them immediately (the key's own status can't reflect member lifecycle).
	// The account must be active too. Fails closed on a lookup error.
	s.APIKey.SetMembershipChecker(apikey.NewMembershipChecker(repos.Tenant, repos.User, s.OrganizationGate))
	// How many assets a key reads, shown before it is made and in the list.
	s.APIKey.SetReachCounter(repos.DataScope)
	// Audit oct_ key create / revoke / delete.
	s.APIKey.SetAuditService(s.Audit)
	// During an encryption-key rotation, keys hashed under the old key
	// (APP_ENCRYPTION_KEY_PREVIOUS) keep authenticating.
	s.APIKey.SetLegacyPeppers(cfg.Encryption.PreviousKeys...)
	// An import-only key's asset group limit must be a group of its tenant.
	if repos.AssetGroup != nil {
		s.APIKey.SetImportGroupChecker(repos.AssetGroup.GroupInTenant)
	}

	// SCIM 2.0 provisioning (RFC-009): per-tenant bearer token + user lifecycle.
	repos.ScimToken.SetKeyPepperID(crypto.PepperID(cfg.Encryption.Key))
	s.SCIMToken = scim.NewTokenService(repos.ScimToken, cfg.Encryption.Key, log)
	// A suspended organization takes no provisioning.
	s.SCIMToken.SetOrganizationGate(s.OrganizationGate)
	s.SCIMToken.SetLegacyPeppers(cfg.Encryption.PreviousKeys...)
	// Minting a SCIM token needs scim for the organization.
	s.SCIMToken.SetFeatureGate(s.Entitlement)
	s.SCIMProvisioning = scim.NewProvisioningService(
		repos.User, repos.Tenant, scimMembershipAdapter{svc: s.Tenant}, log,
	)
	s.SCIMGroups = scim.NewGroupService(
		repos.ScimGroup, repos.Tenant, scimMembershipAdapter{svc: s.Tenant}, log,
	)
	s.SCIMGroups.SetAuditService(s.Audit)
	s.SCIMGroups.SetFeatureGate(s.Entitlement)
	// Outbound Jira ticketing resolves a client per tenant from that tenant's
	// connected ticketing integration (base URL + decrypted credentials). The
	// static client stays nil; the resolver is the production path (mirrors the
	// per-tenant SMTP resolver). Without this wire, create-ticket is inert.
	s.JiraSync = jira.NewSyncService(repos.Finding, nil, log)
	jiraResolver := infrajira.NewIntegrationClientResolver(repos.Integration, s.Encryptor, log)
	s.JiraSync.SetClientResolver(jiraResolver)
	// Same resolver also surfaces the per-tenant status maps for outbound sync.
	s.JiraSync.SetMappingResolver(jiraResolver)
	if repos.TicketingSyncSettings != nil {
		jiraResolver.SetSwitches(repos.TicketingSyncSettings)
	}
	// Routing rules can match on a finding's asset scope/criticality — resolve
	// that context from the asset repository.
	// Asset groups too, so an asset_group rule matches the asset's groups by
	// id or name.
	assetRoutes := infrajira.NewAssetRouteResolver(repos.Asset)
	if repos.AssetRouteGroups != nil {
		assetRoutes.SetGroupReader(repos.AssetRouteGroups)
	}
	s.JiraSync.SetAssetRouteResolver(assetRoutes)
	// Inbound status changes are recorded with the integration as the actor.
	s.JiraSync.SetActivityRecorder(s.FindingActivity)
	// Comments (when the project's profile imports them) and status changes
	// of a linked issue are copied into its findings' timelines.
	if deps.DB != nil {
		s.JiraSync.SetTrackerHistoryStore(postgres.NewTrackerHistoryRepository(&postgres.DB{DB: deps.DB}))
	}
	// Inbound status changes go through the finding service rules (transition
	// map, gates, "mark fixed" with proof of fix) for every finding linked to
	// the issue; refusals are commented back once per window (all replicas).
	s.JiraSync.SetInboundApplier(ticketbridge.Jira{Vuln: s.Vulnerability})
	// Sync actions of its own (a note for a status with no rule) are audited.
	s.JiraSync.SetAuditor(s.Audit)
	s.JiraSync.SetWorkItemFindingLister(repos.Finding)
	if deps.RedisClient != nil {
		s.JiraSync.SetRefusalCommentGuard(redis.NewWebhookDeliveryStore(deps.RedisClient))
	}
	// Ticket links: create-ticket records its link; people link existing issues.
	if repos.TicketLink != nil {
		s.JiraSync.SetLinkStore(repos.TicketLink)
	}
	// Task issues: a person creates a task's issue (a change of the task, in
	// their data scope); the platform keeps its status in step.
	s.JiraSync.SetTaskSources(s.RemediationTask, taskIssueReader{repo: repos.RemediationTask})
	// A move, split, merge or detach comments on the issues of the tasks it
	// touched (counts and task titles only, in the background).
	if s.RemediationTask != nil {
		s.RemediationTask.SetMoveNotifier(jira.NewTaskMoveCommenter(s.JiraSync))
	}
	// One outbound gate for every tracker path (Jira and GitHub).
	ticketEgress := ticketing.NewEgressGate(trackerTLPLimit{tenants: s.Tenant}, repos.PentestCampaign)
	s.JiraSync.SetEgressGate(ticketEgress)
	s.JiraSync.SetWebBaseURL(cfg.SMTP.BaseURL)
	s.Pentest.SetCampaignTicketing(pentestJiraTicketing{svc: s.JiraSync})
	if repos.TicketCreatePolicy != nil {
		s.TicketPolicy = jira.NewPolicyGate(s.JiraSync, repos.TicketCreatePolicy, repos.Integration, log)
	}
	// The organization's ticket route table across its Jira integrations:
	// it picks the integration, project and issue type of a finding create
	// that names none (docs/architecture/ticket-routing.md).
	if repos.TicketRoute != nil {
		s.JiraSync.SetTicketRoutes(repos.TicketRoute)
		s.TicketRoutes = jira.NewRouteService(repos.TicketRoute, repos.Integration, jiraResolver, s.JiraSync)
	}
	// Ticket field and status mapping profiles: the editor reads the
	// integration's own Jira site; previews load objects through the caller's
	// data scope.
	if repos.ImportMapping != nil {
		s.ImportMapping = appimportmapping.NewService(repos.ImportMapping)
	}
	if repos.TicketMapping != nil {
		objects := ticketMappingObjects{findings: repos.Finding, assets: repos.Asset, users: repos.User,
			tasks: s.RemediationTask, taskRepo: repos.RemediationTask}
		s.TicketMapping = appticketmap.NewService(repos.TicketMapping, infrajira.NewMappingTrackerResolver(jiraResolver),
			ticketMappingScope{e: s.DataScope}, objects, cfg.SMTP.BaseURL, log)
		// Published profiles drive issue creation and status moves for their
		// destinations; without one the built-in behavior is unchanged.
		s.JiraSync.SetProfileSource(s.TicketMapping)
		// Saving an issue type whose required fields need a mapping asks
		// whether that destination has a published profile.
		jiraResolver.SetProfileCoverage(s.TicketMapping.HasPublishedProfile)
	}
	// The options of a finding's ticket use the same destination, policy and
	// mappings as its create.
	var ticketMappings jira.TicketMappings
	if s.TicketMapping != nil {
		ticketMappings = s.TicketMapping
	}
	s.TicketOptions = jira.NewOptionsService(s.JiraSync, repos.Integration, s.TicketPolicy, ticketMappings)
	// Create refusals naming fields are shown per kind on the ticketing page.
	s.JiraSync.SetIssueTypeHealth(infrajira.IssueTypeHealthStore{Repo: repos.Integration})
	// Wire campaign→Jira-epic: the campaign service owns idempotency + link
	// persistence; JiraSync provides the per-tenant epic create. Both deps set
	// here (JiraSync is created after the campaign service above).
	if s.RemediationCampaign != nil {
		s.RemediationCampaign.SetTicketing(repos.RemediationCampaignTicket, s.JiraSync)
		// Inbound: a Jira webhook moving the campaign's epic to Done marks the
		// campaign's live tasks fixed (a fix claim per finding; verification
		// closes them).
		s.JiraSync.SetCampaignSink(s.RemediationCampaign)
	}
	// GitHub Issues as a 2nd finding-ticket provider (selected per create-ticket
	// request); resolves the tenant's GitHub integration credentials on demand.
	s.GitHubTicket = ticketing.NewGitHubTicketService(repos.Finding, repos.Integration, s.Encryptor, log)
	s.GitHubTicket.SetAssetNames(infrajira.NewAssetRouteResolver(repos.Asset))
	// Inbound issue events take the same finding service path as Jira:
	// transition map, data scope, pentest and approval gates, "mark fixed"
	// with the integration as the actor, for every finding linked to the
	// issue.
	s.GitHubTicket.SetInboundApplier(ticketbridge.GitHub{Vuln: s.Vulnerability})
	s.GitHubTicket.SetWorkItemFindingLister(repos.Finding)
	s.GitHubTicket.SetEgressGate(ticketEgress)

	// Dates written to a tracker are the organization's calendar days.
	orgZone := func(ctx context.Context, tenantID shared.ID) *time.Location {
		t, err := repos.Tenant.GetByID(ctx, tenantID)
		if err != nil {
			log.Warn("organization time zone not read, ticket dates are in UTC", "tenant_id", tenantID.String(), "error", err)
			return time.UTC
		}
		return t.TypedSettings().General.Location()
	}
	s.JiraSync.SetTimezoneResolver(orgZone)
	if s.TicketMapping != nil {
		s.TicketMapping.SetTimezoneResolver(orgZone)
	}
	// The data flow of a code finding, in the organization's language, for
	// every ticket writer.
	orgLanguage := auth.NewRepoEmailLocaleResolver(nil, repos.Tenant, log)
	ticketFlows := ticketing.NewDataFlows(repos.DataFlow, cfg.SMTP.BaseURL, func(ctx context.Context, tenantID shared.ID) string {
		return orgLanguage.LocaleForUser(ctx, "", tenantID.String())
	}, log)
	ticketFlows.SetSecretPlaces(repos.Finding)
	s.JiraSync.SetDataFlows(ticketFlows)
	s.GitHubTicket.SetDataFlows(ticketFlows)
	if s.TicketMapping != nil {
		s.TicketMapping.SetDataFlows(ticketFlows)
	}

	// Initialize integration & notification services
	s.Integration = integration.NewIntegrationService(repos.Integration, repos.IntegrationSCMExt, s.Encryptor, log)
	s.Integration.SetBrand(cfg.Brand)
	s.Integration.SetTransactionDB(deps.DB)
	s.Integration.SetNotificationExtensionRepository(repos.IntegrationNotificationExt)
	s.Integration.SetOutboxEventRepository(repos.OutboxEvent)
	s.Integration.SetRepoImportRepos(repos.Asset, repos.RepoExt, repos.Branch)
	s.Integration.SetRepositoryIdentity(repos.RepoIdentity, s.Audit)
	// Test/sync of a ticketing integration checks its credentials against Jira.
	// Without it a Jira integration never leaves "pending", and jiraResolver
	// only uses connected integrations — ticket creation would stay inert.
	s.Integration.SetTicketingConnectionTester(jiraResolver)
	s.Integration.SetConnectionRetryStore(repos.Integration)
	// Changes of linked tickets: webhook messages and reading share one
	// store; a new webhook secret turns the connection's switch on.
	if repos.JiraChanges != nil && repos.TicketingSyncSettings != nil {
		s.JiraSync.SetChangeStore(repos.JiraChanges)
		s.Integration.SetJiraWebhookSwitch(repos.TicketingSyncSettings)
	}
	// Issue types chosen for a ticketing integration are checked against
	// Jira before they are saved.
	s.Integration.SetTicketingIssueTypeChecker(jiraResolver)

	s.Outbox = outbox.NewService(
		repos.Outbox,
		repos.OutboxEvent,
		repos.IntegrationNotificationExt,
		s.Encryptor.DecryptString,
		log.Logger,
	)
	// Events about private program assets reach only the programs' own
	// channels (RFC-065 §15.4): one rule for every integration provider.
	s.Outbox.SetDeliveryResolver(postgres.NewProgramDeliveryRepository(&postgres.DB{DB: deps.DB}))
	s.Outbox.SetBrand(cfg.Brand)
	// Delivered links are absolute and name their organization (pkg/weblink).
	s.Outbox.SetLinkBase(cfg.SMTP.BaseURL)
	// Channel messages name the asset, what it is and why it matters, read
	// at send time inside the event's tenant (notification-system.md).
	s.Outbox.SetFactsSource(postgres.NewNotificationFactsRepository(&postgres.DB{DB: deps.DB}))
	// Grouped alerts: similar finding events reach a channel as one message
	// (docs/architecture/notification-system.md, "Grouped alerts").
	s.Outbox.SetGroupRepository(postgres.NewNotificationGroupRepository(&postgres.DB{DB: deps.DB}))
	// An e-mail channel whose relay the managed service rules refuse is
	// stopped with a visible status and its owners are told.
	s.Outbox.SetRelayRefusedHandler(s.Integration)

	// Wire outbox notification to vulnerability and exposure services
	s.Vulnerability.SetOutboxService(deps.DB, s.Outbox)
	s.Exposure.SetOutboxService(deps.DB, s.Outbox)

	// Priority-change publisher. PriorityClassificationService emits a
	// PriorityChangeEvent on every class transition and nil-guards the
	// publisher, so leaving this unwired made the whole path — the event, the
	// transition detection and the PriorityFloodGuard that protects its
	// fan-out — inert: a finding escalating to P0 was a silent dashboard
	// update. Wired here rather than next to the other
	// PriorityClassification setters because s.Outbox does not exist yet at
	// that point. The publisher itself filters to escalations only (see its
	// doc comment) so ingest does not double-notify alongside "new_finding".
	priorityPublisher := finding.NewOutboxPriorityChangePublisher(s.Outbox, log)
	priorityPublisher.SetHeldReader(repos.Finding)
	if repos.ThreatAlert != nil {
		// A KEV addition on an alerted CVE is announced once, by the alert.
		priorityPublisher.SetAlertCoverage(repos.ThreatAlert)
	}
	s.PriorityClassification.SetChangePublisher(priorityPublisher)
	// A recompute caused by a scoring change sends one summary per change
	// instead of one escalation per finding (docs/architecture/scoring-versions.md).
	if s.Reclassifier != nil {
		s.Reclassifier.SetSummaryPublisher(finding.NewOutboxScoringSummaryPublisher(s.Outbox, log))
	}

	// Note: UserNotificationService is wired later after NotificationService is initialized

	// Note: NotificationService is wired later after WebSocketHub is initialized

	// Initialize sensor & command services
	s.Sensor = sensorapp.NewSensorService(repos.Sensor, s.Audit, log)
	// A sensor of a suspended organization is refused on every key path.
	s.Sensor.SetOrganizationGate(s.OrganizationGate)
	// A tool a sensor declares in its manifest joins its organization's
	// tool catalog (RFC-092).
	s.Sensor.SetDeclaredTools(repos.Tool)
	// Pepper the sensor API-key hash: HMAC-SHA256(pepper, key) stops a
	// DB-only leak from being brute-forced offline. The pepper is
	// SENSOR_KEY_PEPPER, else derived from APP_ENCRYPTION_KEY with HKDF (no
	// key serves two purposes; RFC-032 Phase 0). Keys stored under the
	// previous pepper (APP_ENCRYPTION_KEY itself) and plain-SHA256 rows from
	// before any pepper keep authenticating; new and renewed keys are stored
	// under the current pepper.
	// During an encryption-key rotation the peppers derived from the old key
	// (and the old key itself, the pepper before RFC-032 Phase 0) keep
	// verifying the keys sensors already hold.
	sensorPrevious := append(append([]string(nil), cfg.SensorConfig.KeyPepperPrevious...),
		sensorapp.RotatedEncryptionKeyPeppers(cfg.Encryption.PreviousKeys)...)
	sensorPepper, sensorLegacyPeppers := sensorapp.SensorKeyPeppers(cfg.SensorConfig.KeyPepper, cfg.Encryption.Key, sensorPrevious...)
	s.Sensor.SetPepper(sensorPepper)
	repos.Sensor.SetKeyPepperID(crypto.PepperID(sensorPepper))
	repos.SensorAPIKey.SetKeyPepperID(crypto.PepperID(sensorPepper))
	if len(cfg.Encryption.PreviousKeys) > 0 {
		logTokensOnPreviousPepper(&postgres.DB{DB: deps.DB}, crypto.PepperID(cfg.Encryption.Key), crypto.PepperID(sensorPepper), log)
	}
	s.Sensor.SetLegacyPeppers(sensorLegacyPeppers...)
	// Interactive pairing (RFC-052): the platform pairing key derives from
	// APP_ENCRYPTION_KEY, pairing codes are hashed with the sensor-key pepper.
	if sp, err := sensorpairing.NewService(repos.SensorPairing, repos.Sensor, cfg.Encryption.Key, sensorPepper, log); err != nil {
		log.Warn("sensor pairing disabled", "error", err)
	} else {
		s.SensorPairing = sp
		s.SensorPairing.SetAudit(s.Audit)
		s.SensorPairing.SetEvents(s.Sensor)
		// Shared sensor enrollment (RFC-100) has no tenant: console audit.
		s.SensorPairing.SetAdminAudit(repos.AdminAuditLog)
		s.SensorPairing.SetEnrollmentTokens(repos.SensorPairing)
		// The approval screen names the organization the sensor joins.
		s.SensorPairing.SetTenants(repos.Tenant)
		// A codeless request is for the organization its join hint names,
		// or the installation's only one: only that organization finds it.
		s.SensorPairing.SetOrganizations(repos.Tenant)
		// The review says when a host runs a release below the minimum.
		s.SensorPairing.SetMinSensorVersion(minSensorVersion)
		// A sensor prints <APP_URL>/activate?code=… under its code.
		s.SensorPairing.SetVerificationURL(cfg.App.URL)
		// A re-pair revokes the keys the sensor's leased commands were
		// claimed with: they are taken back at approval.
		s.SensorPairing.SetCommandReleaser(repos.Command)
	}
	// Per-sensor grants (RFC-052 §5): enforced on poll, claim, results
	// without a job and heartbeat actions; a pairing approval sets the
	// chosen profile in its transaction.
	s.SensorGrant = sensorgrant.NewService(repos.SensorGrant, repos.Sensor, log)
	s.SensorGrant.SetUsage(repos.SensorGrant, repos.Sensor)
	s.SensorGrant.SetAudit(s.Audit)
	s.SensorGrant.SetZoneChecker(repos.SensorGrant)
	if s.SensorPairing != nil {
		s.SensorPairing.SetApprovalHook(s.SensorGrant)
		s.SensorPairing.SetZones(repos.ScanZone)
	}
	// Optional short-lived sensor credentials (RFC-014 Phase 1b). Zero =
	// disabled (renewed keys never expire), preserving today's behavior.
	s.Sensor.SetKeyTTL(cfg.SensorConfig.KeyTTL)
	// A renewal retires the key it was made with (and any other the sensor
	// held) after this grace.
	s.Sensor.SetRenewGrace(cfg.SensorConfig.KeyRenewGrace)
	s.Sensor.SetSlimHeartbeat(cfg.SensorConfig.SlimHeartbeat)
	// Multi-key store for rotation overlap (RFC-014 Phase 3). Additive: auth
	// still accepts the inline key; renewal under a TTL issues overlapping keys.
	s.Sensor.SetAPIKeyRepository(repos.SensorAPIKey)
	// Key-bound sensors (RFC-052): public keys and the shared nonce store
	// of signed requests.
	s.Sensor.SetSigningKeyRepository(repos.SensorSigningKey)
	s.Sensor.SetIdentityPolicyRepository(postgres.NewSensorIdentityPolicyRepository(&postgres.DB{DB: deps.DB}))
	if deps.RedisClient != nil {
		s.Sensor.SetNonceStore(redis.NewSensorNonceStore(deps.RedisClient))
	}
	// Operator-tunable load-balancing weights (SENSOR_LB_*). Applied to the
	// load_score recomputed on every heartbeat.
	s.Sensor.SetLoadBalancingWeights(cfg.Worker.LoadBalancing.Weights())
	// Activity timeline: heartbeat diffs and online/offline transitions are
	// recorded in sensor_events; GET /sensors/{id}/activity reads them merged
	// with the sensor's jobs and audit rows.
	s.Sensor.SetEventRepository(repos.SensorEvent, sensordom.DefaultEventLimits())
	s.Sensor.SetActivityReader(repos.SensorEvent)
	// Heartbeat gaps: the fleet histogram and each tenant sensor's 48 h
	// history (the Control channel sparkline; RFC-035).
	s.Sensor.SetHeartbeatHistory(repos.SensorHeartbeatHistory)
	// Heartbeat soft state (SENSOR_LIVENESS_STORE): shadow by default, so
	// the Redis verdict is compared with Postgres before the switch.
	if mode, err := sensordom.ParseLivenessMode(cfg.SensorConfig.LivenessStore); err == nil && mode != sensordom.LivenessPostgres && deps.RedisClient != nil {
		store := redis.NewSensorLivenessStore(deps.RedisClient.Client())
		s.Sensor.SetLiveness(mode, store, repos.Sensor, repos.SensorHeartbeatHistory)
		if mode == sensordom.LivenessRedis {
			// Postgres holds checkpoints only: every read of a sensor
			// overlays the live deadline.
			repos.Sensor.SetLivenessOverlay(store)
		}
		log.Info("sensor liveness store", "mode", string(mode))
		if w := redis.EvictionPolicyWarning(context.Background(), deps.RedisClient.Client()); w != "" {
			log.Warn(w)
		}
	}
	s.Sensor.SetHeartbeatGapObserver(telemetry.SensorHeartbeatMetrics{})
	// Command leases (RFC-035 D6): a claim holds for SENSOR_COMMAND_LEASE
	// and every heartbeat renews what the sensor holds; job recovery takes
	// back what runs out, fenced against a late completion.
	repos.Command.SetLeaseDuration(cfg.SensorConfig.CommandLease)
	s.Sensor.SetLeaseRenewer(repos.Command)
	s.Sensor.SetCancelFinder(repos.Command)
	// A sensor whose local policy changed may claim again what it refused.
	s.Sensor.SetRefusalForgetter(repos.Command)
	// Revoking or disabling a sensor takes back its leased commands at once
	// (RFC-040 §5.2) instead of at lease expiry.
	s.Sensor.SetHolderReleaser(repos.Command)
	// Custom templates leave for sensors signed with the tenant's key
	// (sensors refuse unsigned ones; RFC-038 "Custom template trust").
	s.TemplateKeys = initTemplateKeyring(cfg, log)
	// Content packs are stored in each tenant's namespace of the operator
	// file storage and signed with the tenant's content key.
	contentSigner := initContentSigner(cfg, log)
	s.ContentSigner = contentSigner
	s.ContentPacks = contentpackapp.NewService(repos.ContentPack, fileStorage, contentSigner, s.Audit, log)
	// Platform packs: their own storage namespace (not a tenant id, so an
	// organization's erasure never reaches it) and the platform content key.
	s.PlatformContentPacks = contentpackapp.NewPlatformService(repos.PlatformContentPack, fileStorage, contentSigner, log)
	s.PlatformContentPacks.SetRelayMode(s.feedsOverRelay)
	if contentSigner != nil && s.SensorPairing != nil {
		// A sensor pins the content keys at pairing (RFC-061 §3.7).
		s.SensorPairing.SetContentKeys(contentSigner)
	}
	s.ContentDelivery = contentpackapp.NewDelivery(s.ContentPacks, s.PlatformContentPacks)
	s.ContentCatalog = initContentCatalog(cfg, repos.ContentCatalog, s.Audit, repos.AdminAuditLog, log)
	s.ContentCatalog.SetPublishing(contentPublishing(s.ContentPacks, s.PlatformContentPacks, contentSigner,
		func(ctx context.Context, id shared.ID) (string, error) {
			t, err := repos.Tenant.GetByID(ctx, id)
			if err != nil {
				return "", err
			}
			return t.Slug(), nil
		}))
	// Proxy pools for scan traffic: credentials encrypted with the
	// credentials key, never stored in clear.
	s.ProxyPool = proxypoolapp.NewService(repos.ProxyPool, s.Encryptor, s.Audit, log)
	// Tool source keys: encrypted with the credentials key, write-only,
	// delivered only to the sensor holding a task of the organization's job.
	s.ToolSource = toolsourceapp.NewService(repos.ToolSourceKey, s.Encryptor, s.Audit, log)
	// Task secrets: the refs a claimed job may use (in its signed payload)
	// and the sealed per-task fetch. The command reader is set once the
	// command service exists.
	s.TaskSecrets = tasksecretapp.NewService(repos.CommandSecretGrant, nil, repos.SensorGrant, s.ToolSource, s.ProxyPool, s.Audit, log)
	// The Test button: sensors test the endpoints, the platform never
	// connects to a proxy. Disabled when no https address is known for the
	// echo (PROXY_TEST_ECHO_URL, SENSOR_PUBLIC_API_URL or APP_URL).
	s.ProxyPool.EnableTest(repos.Sensor, repos.Command, proxypoolapp.TestConfig{
		EchoBase: cfg.ProxyTestEchoBase(), AltPort: cfg.SensorConfig.ProxyTestAltPort})
	// Scanner addresses: exits the platform's echo saw, sensors' observed
	// addresses, and the shared sensors' published egress for an
	// organization allowed to use them.
	s.ProxyPool.EnableScannerAddresses(repos.ProxyPool, s.proxyScannerPlatformEgress)
	contentPlanner := contentpin.New(s.ContentDelivery, postgres.NewKnownNamesRepository(&postgres.DB{DB: deps.DB}), nil)
	// The organization's own wordlists join its DNS label jobs inline, and
	// the preview counts what a job would carry (docs/architecture/wordlists.md).
	wordlistRepo := postgres.NewTenantWordlistRepository(&postgres.DB{DB: deps.DB})
	s.ContentPlanner = contentPlanner
	s.ContentPlanner.SetOrganizationLists(wordlistRepo)
	// Path discovery jobs carry a candidate list derived from the
	// organization's own web inventory, filtered by its path exclusions
	// (docs/architecture/web-discovery.md).
	s.ContentPlanner.SetWebPaths(postgres.NewWebDiscoveryRepository(&postgres.DB{DB: deps.DB}), s.Scope)
	// A wordlist pack runs only on origins an active scope entry names.
	s.ContentPlanner.SetPackOrigins(postgres.NewWebPathLedgerRepository(&postgres.DB{DB: deps.DB}))
	s.Wordlists = wordlistapp.NewService(wordlistRepo, s.Audit, log)
	if contentSigner != nil {
		// The curated wordlist packs embedded in this build become the
		// stable lists of a platform that has none (a fresh install), so
		// subdomain enumeration needs no import. An existing stable channel
		// is never moved (docs/architecture/wordlists.md).
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if _, err := contentpin.InstallBuiltin(ctx, s.PlatformContentPacks, log.Logger); err != nil {
				log.Error("built-in wordlist packs not installed; subdomain enumeration waits for an imported pack", "error", err)
			}
			// The curated detection rule packs, the same way.
			if _, err := contentruleapp.InstallBuiltin(ctx, s.PlatformContentPacks, log.Logger); err != nil {
				log.Error("built-in detection rule packs not installed; only organization rules run", "error", err)
			}
		}()
	}
	// Detection rules run at ingest on the web content a report carries;
	// secrets become masked exposures through the EASM writer.
	s.DetectionRules = contentruleapp.NewService(s.PlatformContentPacks, nil, easmExposures,
		postgres.NewCommandContentPinsRepository(&postgres.DB{DB: deps.DB}),
		vulnerability.NewSecretFingerprinter([]byte(cfg.FingerprintSecret())), log.Logger)
	contentRuleRepo := postgres.NewTenantContentRuleRepository(&postgres.DB{DB: deps.DB})
	s.DetectionRules.SetOrganizationRules(contentRuleRepo)
	s.ContentRules = contentruleapp.NewRulesService(contentRuleRepo, s.DetectionRules, s.Audit, log)
	cmdOpts := []command.Option{command.WithSensorLookup(repos.Sensor),
		// Each scan and retest job carries the claiming sensor's proxy pool.
		command.WithEgress(s.ProxyPool),
		// RFC-061 §3.7: each scan job pins the content it reads by digest;
		// the planner also checks every digest before the signer is asked.
		command.WithContent(contentPlanner, contentPlanner),
		// Each signed job records what it pinned, for the run page.
		command.WithContentRecorder(postgres.NewCommandContentPinsRepository(&postgres.DB{DB: deps.DB})),
		// RFC-040 §5.7: jobs a sensor refused under its local policy reach its
		// timeline and the audit log (A11); a tenant can keep private targets
		// from sensors without a policy.
		command.WithRefusalObserver(s.Sensor), command.WithPrivateTargetPolicy(s.Tenant),
		// research/25 D3: interactsh and custom templates leave only when the
		// organization enabled them (default off).
		command.WithOptInPolicy(s.Tenant),
		// RFC-060 §4.1: the organization tool HTTP layer rides on every scan job.
		command.WithHTTPPolicy(s.Tenant),
		// Per-sensor tool settings ride on every scan job, inside the signed
		// payload (settings_layers.sensor).
		command.WithToolSettings(s.Sensor),
		// A sensor tool the organization retired as a source never gets its
		// scan jobs (docs/architecture/source-retirement.md).
		command.WithRetiredSources(repos.SourceRetirement),
		// The job's secret refs ride in the signed payload (secrets).
		command.WithTaskSecrets(s.TaskSecrets),
		// RFC-052 §5: each sensor's grant, before every other gate.
		command.WithGrants(repos.SensorGrant, s.Sensor),
		// RFC-055 §6.3: the tier is assigned from the tool contract.
		command.WithToolContracts(repos.Sensor),
		// A scan job's targets pass the dispatch gate again when a sensor
		// claims it: scope can change while it waits in the queue. Until
		// the scan service exists the gate refuses (fail closed).
		command.WithScopeRecheck(probeGate),
		// A web job's path scope is read again at claim and while it runs.
		command.WithWebScopeRefresh(webJobGuard)}
	if s.ScanIdentity != nil {
		// The platform's scan identification headers merge under the
		// organization's in every job's http_policy.
		cmdOpts = append(cmdOpts, command.WithPlatformIdentity(s.ScanIdentity))
	}
	if s.BountyProgram != nil {
		// RFC-065 §12: program headers, User-Agent and rate caps travel
		// with each job a program covers.
		cmdOpts = append(cmdOpts, command.WithProgramRules(s.BountyProgram))
	}
	if s.ScanWindowResolver != nil {
		// RFC-067: jobs outside their scan windows wait (program testing
		// windows included).
		cmdOpts = append(cmdOpts, command.WithScanWindows(s.ScanWindowResolver))
	}
	if s.TemplateKeys != nil {
		cmdOpts = append(cmdOpts, command.WithTemplateSigner(template.NewPayloadSigner(s.TemplateKeys, log)))
	}
	// RFC-040 §5.6: claims carry jobs signed by the separate signer, and
	// nothing it does not sign is handed out. Off unless SIGNER_SOCKET is set.
	if sock := cfg.SensorConfig.SignerSocket; sock != "" {
		s.JobSigner = signerclient.NewClient(sock, cfg.SensorConfig.SignerTimeout)
		cmdOpts = append(cmdOpts, command.WithJobSigner(s.JobSigner))
		// RFC-040 P2: every scope change reaches the signer's own ledger
		// (widenings before they are saved), which signs only inside it.
		s.Scope.SetLedger(s.JobSigner)
		log.Info("sensor jobs are signed by the job signer", "socket", sock)
		// The pairing command carries the key set's root, so a sensor
		// checks the platform's signer against it (research/191 A-1).
		if s.SensorPairing != nil {
			s.SensorPairing.SetJobSigningRoot(s.JobSigner.RootKeyID)
			// The signed pairing grant states the hello's signer block, so
			// nothing between a sensor and the platform can swap the
			// keys it pins at pairing (research 452 N3).
			s.SensorPairing.SetSignedJobs(s.JobSigner.Hello)
		}
	} else if !cfg.IsDevelopment() {
		log.Warn("SECURITY: sensor jobs are NOT signed (SIGNER_DANGEROUS_ALLOW_UNSIGNED_JOBS); a compromised API or database can hand any sensor any job, and sensors paired from now on refuse to start")
	}
	// research/122: completed scan commands teach per-target durations.
	cmdOpts = append(cmdOpts, command.WithDurationStats(repos.ToolDurationStats))
	// RFC-100 §10: shared jobs in flight per organization, read through the
	// entitlement service by key (platform_scans_concurrent).
	if s.Entitlement != nil {
		cmdOpts = append(cmdOpts, command.WithSharedLimits(s.Entitlement))
	}
	// RFC-100 §5: the access policy again at claim time (an organization
	// that lost access or opted out keeps its queued shared jobs waiting).
	cmdOpts = append(cmdOpts, command.WithSharedAccess(s.SharedSensorsAllowed))
	s.Command = command.NewService(repos.Command, log, cmdOpts...)
	s.TaskSecrets.SetCommands(s.Command)
	s.SensorContent = sensorapp.NewContentService(repos.Sensor, s.Sensor, repos.SensorContentPolicy, repos.Command, s.Audit, log)
	// Tenable.sc sensor connector (RFC-047): connector_sync commands pinned to
	// the integration's sensor, followed to keep the sync cursor.
	s.TenableSC = tenablesc.NewService(repos.Integration, repos.Sensor, repos.Command, repos.Finding, s.Audit, log)
	s.TenableSC.SetSyncClaimer(repos.Integration)
	s.TenableSC.SetGrantReader(repos.SensorGrant)
	s.TenableSC.SetCoverageLedger(repos.ScanCoverage)
	// "This platform": the installation's own connector, an organization
	// sensor of its single organization designated by the installer's
	// enrollment token; it alone receives the keys entered in the console,
	// sealed per job.
	if repos.PlatformSetting != nil {
		s.BundledConnector = bundledconnector.NewService(repos.PlatformSetting, repos.SensorPairing, repos.Sensor,
			repos.SensorGrant, repos.Tenant, s.Audit, log)
		s.BundledConnector.SetRetirer(bundledconnector.NewRetirer(repos.Command, s.Sensor))
		s.TenableSC.SetBundledConnector(s.BundledConnector, s.Encryptor)
		s.TaskSecrets.SetConnectorKeys(s.TenableSC)
	}
	// Tenable integrations can be created only once the connector ships
	// (integrationdom.TenableConnectorEnabled, owner decision D-14): without
	// the validator the integration service refuses them.
	if integrationdom.TenableConnectorEnabled {
		s.Integration.SetTenableConnector(s.TenableSC)
	}
	s.SensorPlatformHealth = sensorapp.NewPlatformHealth(sensorapp.PlatformHealthConfig{
		SlowHeartbeat: cfg.SensorConfig.HealthSlowHeartbeat,
		StartupGrace:  cfg.SensorConfig.HealthStartupGrace,
	})

	// Initialize ingest service (unified ingestion engine)
	// The heavy ingest writes run on the ingest pool when one is open.
	ingAsset, ingFinding, ingVuln, ingComp, ingBranch := repos.Asset, repos.Finding, repos.Vulnerability, repos.Component, repos.Branch
	if deps.IngestDB != nil {
		ingAsset, ingFinding = postgres.NewAssetRepository(deps.IngestDB), postgres.NewFindingRepository(deps.IngestDB)
		ingVuln, ingComp = postgres.NewVulnerabilityRepository(deps.IngestDB), postgres.NewComponentRepository(deps.IngestDB)
		ingBranch = postgres.NewBranchRepository(deps.IngestDB)
	}
	// Tags that rules read (team access, scan approval, scan windows,
	// assignment, and the rules of asset groups teams or scans use) are
	// changed only by people holding the rule's permission, and never by an
	// import.
	s.TagGovernor = taggov.NewGovernor(15*time.Second,
		taggov.ScopeRuleSource(repos.AccessControl),
		taggov.AssignmentRuleSource(repos.AccessControl),
		taggov.ScanWindowSource(repos.ScanWindowPolicy),
		taggov.ApprovalRuleSource(s.Tenant),
		taggov.AssetGroupRuleSource(repos.AssetGroup),
		taggov.ScanSelectionSource(repos.Scan),
	)
	s.Ingest = ingest.NewService(ingAsset, ingFinding, ingVuln, ingComp, repos.Sensor, ingBranch, repos.Tenant, repos.Audit, log)
	s.Ingest.SetTagGovernor(s.TagGovernor)
	// A "fixed" row from a Tenable.sc license rotation repository never
	// closes a finding.
	if s.TenableSC != nil {
		s.Ingest.SetRotationRepositoryReader(s.TenableSC)
		// Its findings close only by per-host evidence; a settled sync
		// re-evaluates its mitigated rows once its host checks are in.
		s.TenableSC.SetMitigatedReevaluator(s.Ingest)
		// What Tenable.sc is set to scan: staged by ingest, applied when
		// the sync settles.
		s.TenableSC.SetSourceScopeStore(repos.ConnectorScope)
		s.Ingest.SetSourceScopeStage(repos.ConnectorScope)
	}
	s.Ingest.SetVAEvidenceStore(repos.VAEvidence)
	// One notice about held critical findings (a held finding sends no
	// new-finding message until it is checked).
	s.Ingest.SetHeldNoticeOutbox(s.Outbox)
	s.Tenant.SetTagRulesInvalidator(s.TagGovernor)
	// Policies are applied from a per-tenant snapshot, reloaded when their
	// version changes.
	s.Ingest.SetPolicyVersions(repos.IngestPolicyVersions)
	// Retired import sources: their reports are refused (receipt outcome
	// source_retired); the service archives and restores their findings.
	s.Ingest.SetRetiredSources(repos.SourceRetirement)
	// External attack-surface sync (RFC-159): edge links, relay jobs, and
	// the edge pages the platform opens and ingests as evidence.
	s.EdgeSync = newEdgeSyncService(s, repos, sensorPepper, log)
	if s.Outbox != nil {
		s.EdgeSync.SetNotifier(s.Outbox)
	}
	s.SourceRetire = sourceretireapp.NewService(repos.SourceRetirement, repos.Sensor, s.TenableSC, s.DataScope, s.Audit, log)
	s.Ingest.SetAssetChangeNotifier(s.AssetGroupRules)
	// DefectDojo co-existence sync (RFC-013): pull a tenant's DefectDojo findings
	// and ingest them as CTIS (one-way; OpenCTEM is the system of record).
	s.DefectDojoSync = defectdojo.NewSyncService(repos.Integration, s.Ingest, s.Encryptor, log)
	// Program targets go through the same ingest as every collector
	// (RFC-065 §16.8): source feed or import, never a scan.
	if s.BountyProgram != nil {
		s.BountyProgram.SetTargetIngester(programtarget.New(s.Ingest, postgres.NewBountyProgramRepository(&postgres.DB{DB: deps.DB})))
	}
	// Assets reported for a tenant's own scan commands get tenant_scanned
	// attribution evidence (RFC-036 O8).
	if repos.Attribution != nil {
		// Names a permanent scope entry covers are confirmed without review
		// (RFC-054 §4.3); the join also backs the start-up backfill, and the
		// scope service runs it (debounced per tenant) after every committed
		// change that can confirm a waiting name.
		s.ScopeJoin = easmapp.NewScopeJoin(s.Scope, s.Scope, repos.Attribution, repos.Asset, log)
		s.ScopeJoin.SetAudit(s.Audit)
		s.ScopeJoin.SetSettings(s.Tenant)
		s.ScopeJoin.SetWildcardDNS(repos.AssetWildcardDNS)
		joinScheduler := easmapp.NewJoinScheduler(s.ScopeJoin, 0, log)
		s.Scope.SetScopeJoin(joinScheduler, postgres.NewScopeCoverageRepository(&postgres.DB{DB: deps.DB}))
		s.BountyProgram.SetJoiner(joinScheduler)
		stamper := easmapp.NewScanStamper(repos.Attribution, repos.VerifiedNames)
		stamper.SetScopeJoin(s.ScopeJoin)
		stamper.SetProgramAssigner(programRepo)
		stamper.SetSettings(s.Tenant)
		s.Ingest.SetScanAttributionStamper(stamper)
		s.Ingest.SetImportCandidateHolder(stamper)
	}
	// A nuclei takeover-template match from a tenant scan confirms an open
	// dangling_cname as subdomain_takeover (RFC-036 P1).
	if repos.EASMDNS != nil && repos.Exposure != nil {
		confirmer := easmdnsapp.NewTakeoverConfirmer(repos.EASMDNS, postgres.NewEASMExposureWriter(&postgres.DB{DB: deps.DB}, postgres.NewEASMAlerter(&postgres.DB{DB: deps.DB})), log)
		// A takeover match on a name hosted by a listed provider (its CNAME
		// target always resolves) is confirmed from the name's CNAME chain,
		// read through the platform's resolver (DNS only).
		if d, err := dnsprobe.New(dnsprobe.Config{Server: cfg.Worker.EASMDNSResolver, QPS: 5}); err != nil {
			log.Warn("takeover confirmation limited to open dangling CNAMEs: no resolver", "error", err)
		} else {
			confirmer.SetResolver(d)
		}
		s.Ingest.SetTakeoverConfirmer(confirmer)
	}
	// CT names become inventory assets through this same ingest path, with
	// attribution evidence (RFC-036 P0). Wired here because the CT monitor is
	// built before ingest.
	if s.CertMonitor != nil {
		s.CertMonitor.SetPromotion(s.Ingest, repos.Asset, repos.Attribution)
		s.CertMonitor.SetTombstones(repos.Attribution)
		if s.ScopeJoin != nil {
			s.CertMonitor.SetScopeJoin(s.ScopeJoin)
		}
		// The names in every certificate an ingest writes become candidate
		// subdomains under the tenant's roots, through the same promotion
		// (docs/architecture/easm.md, "Certificate SAN promotion").
		s.CertMonitor.SetNameAddresses(repos.Attribution)
		s.Ingest.SetCertificateNamePromoter(s.CertMonitor)
	}
	s.Ingest.SetEvidenceStore(s.Evidence)
	// A tool ported to the tool contract declares what it produces in its
	// sensor's manifest; that narrows what its reports may carry.
	s.Ingest.SetToolContractSource(repos.Sensor)
	// A new descriptor can declare what held reports carry: re-check this
	// sensor's held items (quarantine_release.go).
	s.Sensor.SetManifestChangedHook(func(tenantID, sensorID shared.ID) {
		s.Ingest.ReleaseHeldForSensor(tenantID, sensorID, quarantineRetention(cfg))
	})
	s.Ingest.SetDataFlowRepository(repos.DataFlow)          // Wire data flow persistence
	s.Ingest.SetComponentRepository(repos.Component)        // Wire component linking for SCA findings
	s.Ingest.SetLicenseEvaluator(s.LicensePolicy)           // License policy on every package write
	s.Ingest.SetVEXStatementApplier(s.VEX)                  // The organization's VEX statements cover new findings
	s.Ingest.SetWebEndpointRepository(repos.WebEndpoint)    // Web endpoints under their origin asset (RFC-056)
	s.Ingest.SetSoftwareRepository(repos.Software)          // Software inventory capture (RFC-066)
	s.Ingest.SetTechnologyRepository(repos.AssetTechnology) // Detected technologies (RFC-112)
	s.Asset.SetTechnologyFacets(repos.AssetTechnology)      // Technology filter options (RFC-112)
	s.Ingest.SetAttributeReconciler(s.Asset)                // Per-source asset values and sets, incl. open ports (RFC-069)
	// Inventory vulnerability matching (RFC-066): told by ingest when an
	// organization's software changes; findings go through the same
	// priority and SLA enrichment as ingested ones.
	s.VulnMatch = vulnmatch.NewService(repos.SoftwareMatch, vulnmatch.TenantPolicy(repos.Tenant), repos.Finding, log.With("component", "vulnmatch"))
	s.VulnMatch.SetEnrichment(s.PriorityClassification, sla.NewApplier(s.SLA), repos.Asset)
	s.VulnMatch.SetClosureSettings(s.Tenant) // Each organization's closing mode decides (version-change closes)
	s.VulnMatch.SetIssueLinker(repos.FindingIssueLinks)
	s.VulnMatch.SetReceiptRecorder(repos.IngestReceipt) // Matched findings are booked on the platform's own receipt
	s.VulnMatch.SetLinkReader(repos.Software)
	s.VulnMatch.SetRemediationKeyApplier(remediationKeys)
	s.VulnMatch.SetVEXApplier(s.VEX) // The organization's VEX statements cover matched findings too
	// Emerging-threat alerts (RFC-117): matched findings are announced by
	// their alert. The delivery sinks are wired with the workers.
	if repos.ThreatAlert != nil {
		s.ThreatAlertPlanner = threatalertapp.NewPlanner(repos.ThreatAlert, repos.Tenant, log)
		s.VulnMatch.SetAlertQueue(s.ThreatAlertPlanner)
		s.ThreatAlerts = threatalertapp.NewService(repos.ThreatAlert, s.Audit, log)
		// "Start response": a campaign with one task per owner, or one
		// task, through the campaign and task services.
		if s.RemediationTask != nil && s.RemediationCampaign != nil && repos.ThreatAlertResponse != nil {
			s.ThreatResponse = threatresponse.NewService(s.ThreatAlerts, repos.ThreatAlertResponse, s.RemediationTask, s.RemediationCampaign, log)
			s.ThreatResponse.SetJoiner(repos.RemediationSuggestion)
			s.ThreatResponse.SetAuditLogger(s.Audit)
		}
	}
	s.Ingest.SetSoftwareChangeSink(s.VulnMatch)
	s.SBOMImport.SetSoftwareChangeSink(s.VulnMatch)                  // An imported SBOM is matched in minutes
	s.Ingest.SetRepositoryExtensionRepository(repos.RepoExt)         // Wire repository extension for auto web_url
	s.Ingest.SetRelationshipRepository(repos.AssetRelationship)      // Wire subdomain-to-domain relationships
	s.Ingest.SetAssetStateHistoryRepository(repos.AssetStateHistory) // Record appeared/recovered on discovery
	s.Ingest.SetExclusionSource(s.Scope)                             // New assets matching a scope exclusion are not added (RFC-042 F16)
	// Secret findings: fingerprint keyed by the platform secret (RFC-043).
	s.Ingest.SetSecretFingerprinter(vulnerability.NewSecretFingerprinter([]byte(cfg.FingerprintSecret())))
	s.Ingest.SetDetectionRules(s.DetectionRules)
	// Template info matches become asset facts by the stable template facts pack.
	s.Ingest.SetTemplateFacts(s.DetectionRules)
	// Findings of two templates of one same-check family at one place are
	// linked as one issue; the families come from the same content.
	repos.FindingIssueLinks.SetCheckFamilies(func(ctx context.Context) func(string) string {
		return s.DetectionRules.TemplateFacts(ctx).Family
	})
	// Receipts of uploads and sensor runs, with the daily ingest fact (RFC-122).
	s.Ingest.SetReceiptRecorder(repos.IngestReceipt)
	// Coverage-scoped auto-resolve of non-repository findings (default dry_run).
	s.Ingest.SetCoverageAutoResolve(ingest.ParseCoverageAutoResolveMode(cfg.Ingest.CoverageAutoResolve), ingest.BlindingGuard{
		Ratio: cfg.Ingest.V2BlindingRatio, MinFindings: cfg.Ingest.V2BlindingMinFindings,
	})
	// Under enforce (or tenant) each organization's closing mode decides.
	s.Ingest.SetClosureSettings(s.Tenant)
	// Source-asserted resolve (Tenable.sc mitigated rows, RFC-047; default dry_run).
	s.Ingest.SetSourceResolveMode(ingest.ParseSourceResolveMode(cfg.Ingest.SourceResolve))
	s.Ingest.SetVEXMode(ingest.ParseVEXMode(cfg.Ingest.VEX))
	s.Ingest.SetVEXRequestGuard(s.Vulnerability)
	// Ingest audit events are tenant-scoped, so they must go through the SAME
	// audit service instance as every other tenant-scoped event: LogEvent also
	// extends the per-tenant tamper-evident hash chain, and its chainMu is what
	// serializes concurrent appends. Without this, ingest.completed /
	// ingest.partial_success rows land in audit_logs unchained.
	s.Ingest.SetAuditService(s.Audit)
	// Its entries are queued with what they record and written by a worker, so
	// intake never waits for an organization's audit chain.
	s.Ingest.SetAuditQueue(postgres.NewDurableJobRepository(&postgres.DB{DB: deps.DB}))
	// Wire IP correlation for host dedup (RFC-001)
	// System defaults; per-tenant overrides come from tenant settings at ingest time
	s.Ingest.SetCorrelator(ingest.NewAssetCorrelator(repos.Asset, log, ingest.CorrelationConfig{
		StaleAssetDays: ingest.DefaultIPTrustWindowDays,
		MaxIPsPerAsset: ingest.DefaultMaxIPsPerAsset,
	}))
	// Enqueue an admin dedup review when correlation finds multiple existing
	// assets sharing identity (RFC-001) — populates the previously-empty queue.
	s.Ingest.SetDedupEnqueuer(repos.AssetDedup)
	// Match assets on stable identifiers (host ID, cloud ID, BIOS UUID,
	// serial, MAC, SCM repository ID) before name and IP; conflicts go to
	// the same review queue.
	s.Ingest.SetIdentityStore(repos.AssetIdentifier, repos.AssetDedup)
	// An address the provider-address move archived comes back on a direct result.
	s.Ingest.SetProviderAddressReviver(postgres.NewProviderAddressMoveRepository(&postgres.DB{DB: deps.DB}))
	// Result binding (RFC-040 §5.3): reports name the command they belong
	// to; reports without one are applied with limits, or quarantined per the
	// tenant's policy.
	s.Ingest.SetCommandReader(repos.Command)
	s.Ingest.SetWildcardDNS(repos.AssetWildcardDNS)
	// A name the resolver left out is told apart (no DNS answer, or a probed
	// wildcard record) by asking DNS through the scan-zone resolver.
	s.Ingest.SetNameResolution(ingest.ProbeUnless(s.dnsWay, ingest.NewDNSNameProber(zoneResolver(cfg.Scope.ZoneResolver))), repos.AssetResolution)
	s.Ingest.SetVantageResolution(repos.NameResolution)
	s.Ingest.SetResultQuarantine(repos.SensorResult, sensorresult.DefaultLimits())
	// RFC-052 §5.3: results without a job need push ingest in the sensor's
	// effective grant (off by default, always off while New).
	s.Ingest.SetGrants(repos.SensorGrant, s.Sensor)
	// RFC-040 §12: a trusted collector's complete reports may change the
	// assets its source created and mark the ones it no longer lists.
	s.Ingest.SetCollectorAssets(repos.CollectorAsset)
	// Sensor lookups (fingerprint check, baseline diff, suppressions) answer
	// only about assets the sensor reaches: its commands' targets and its
	// zones' ranges.
	s.Ingest.SetReachSource(repos.SensorReach)

	// Initialize scanning services
	s.ScanProfile = scan.NewScanProfileService(repos.ScanProfile, log)
	s.ScannerTemplate = app.NewScannerTemplateService(repos.ScannerTemplate, cfg.Encryption.Key, log)
	s.ScannerTemplate.SetSigningKeys(s.TemplateKeys)
	if s.JobSigner != nil {
		// RFC-040 §11.5: a custom template version reaches sensors only
		// once approved under the scope policy and recorded by the signer.
		s.ScannerTemplate.SetLedger(s.JobSigner, s.Scope)
		s.Scope.SetLedgerTemplates(s.ScannerTemplate)
	}
	// Rule sources: the platform alone fetches them; snapshots are signed
	// content packs; credentials are sealed with the integration key.
	s.ContentSource = contentsourceapp.NewService(repos.ContentSource, s.ContentPacks, s.Entitlement, s.Encryptor, s.Audit, log)

	// A finding's custom retest check: content in the template library
	// above, run by the retest service.
	s.RetestCheck = retestcheckapp.NewService(repos.FindingRetestCheck, repos.Finding,
		retestcheckapp.LibraryTemplates{Svc: s.ScannerTemplate}, s.Audit, log)
	s.Retest.SetCheckSource(retestcheckapp.RetestSource{Svc: s.RetestCheck})

	// Initialize credential service for template sources
	// Decode hex key to bytes (64 hex chars -> 32 bytes for AES-256)
	var encryptionKey []byte
	var previousSecretStoreKeys [][]byte
	if cfg.Encryption.IsConfigured() {
		// Hex-decoded, else the raw bytes (secretstore.KeyFromConfig).
		encryptionKey = secretstore.KeyFromConfig(cfg.Encryption.Key)
		for _, prev := range cfg.Encryption.PreviousKeys {
			previousSecretStoreKeys = append(previousSecretStoreKeys, secretstore.KeyFromConfig(prev))
		}
	} else {
		// Use a zero key for development (secret store will still work but is not secure)
		log.Warn("APP_ENCRYPTION_KEY not configured - secret store using zero key (development only)")
		encryptionKey = make([]byte, 32)
	}
	s.SecretStore, err = integration.NewSecretStoreService(repos.SecretStore, encryptionKey, s.Audit, log, previousSecretStoreKeys...)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize secret store service: %w", err)
	}

	s.Tool = tool.NewService(repos.Tool, repos.TenantToolConfig, log)
	// Tool availability: the catalog joined with the tools the sensors report.
	s.Tool.SetAvailabilitySources(s.Sensor, repos.ScanZone, repos.SensorGrant)
	// RFC-055 §5: trust and the platform-assigned tier per tool.
	s.Tool.SetManifestSource(repos.Sensor)
	s.Tool.SetCategoryRepo(repos.ToolCategory) // Enable category info in responses
	s.ToolCategory = tool.NewCategoryService(repos.ToolCategory, repos.Tool, log)
	s.Capability = capability.NewCapabilityService(repos.Capability, s.Audit, log)

	// Initialize sensor selector for load balancing
	s.SensorSelector = sensorapp.NewSensorSelector(repos.Sensor, repos.Command, log)
	// Same SENSOR_LB_* weights drive job placement, so tuning them changes
	// scheduling and not just the reported score.
	s.SensorSelector.SetLoadBalancingWeights(cfg.Worker.LoadBalancing.Weights())

	// Initialize security validator for scan workflow/scan operations
	securityValidator := app.NewSecurityValidator(repos.Tool, log)

	// Create adapters for scan sub-package (clean architecture - each package defines its own interfaces)
	scanAuditAdapter := app.NewScanAuditServiceAdapter(s.Audit)
	scanSensorSelectorAdapter := app.NewScanSensorSelectorAdapter(s.SensorSelector, s.SharedSensorsAllowed)
	scanSecurityValidatorAdapter := app.NewScanSecurityValidatorAdapter(securityValidator)

	s.ActiveGate = easmapp.NewActiveGate(repos.Attribution, repos.Asset, s.Scope, repos.VerifiedNames).
		WithTakeoverEvidence(repos.EASMDNS).
		WithPlatformPolicy(s.ScopeGuardrails)
	s.ActiveGate.SetWildcardDNS(repos.AssetWildcardDNS)
	// Ownership confirmation applies only to jobs on platform sensors of the
	// hosted service (MANAGED_SERVICE).
	s.ActiveGate.SetManagedService(deps.Config.App.ManagedService)
	s.ActiveGate.SetCertificates(repos.AssetRelationship)
	// A pasted list may create the assets it names that do not exist: the
	// scope check decides which join the inventory and which wait for review
	// as candidates (the same hold an import gets).
	pasteStamper := easmapp.NewScanStamper(repos.Attribution, repos.VerifiedNames)
	pasteStamper.SetSettings(s.Tenant)
	s.AssetGroup.SetPasteAssets(newPasteAssets(s.Asset, s.ActiveGate, pasteStamper, s.Tenant))
	// RFC-065 §16.8: signed jobs for sensors that enforce scope limits carry
	// the limits of port- and path-limited targets.
	s.Command.SetScopeLimits(s.ActiveGate)
	// Connector assets are in scope by default (research/117): after a
	// successful sync, the public names and addresses it synced get their
	// exact scope entries, unless the connector's assets_in_scope is off.
	if s.TenableSC != nil {
		var audit easmapp.ScopeJoinAudit
		if s.Audit != nil {
			audit = s.Audit
		}
		s.TenableSC.SetScopeAdder(easmapp.NewConnectorScope(s.Scope, s.Scope, repos.Asset, s.ActiveGate,
			repos.IngestReport, audit, log))
		s.TenableSC.SetScopeHold(repos.Integration)
	}

	// Initialize scan service with adapters for its interfaces
	s.Scan = scan.NewService(
		repos.Scan,
		repos.ScanWorkflow,
		repos.AssetGroup,
		repos.ScanRun,
		repos.ScanWorkflowStep,
		repos.StepRun,
		repos.Command,
		repos.ScannerTemplate,
		repos.Tool,
		scanSensorSelectorAdapter,
		scanSecurityValidatorAdapter,
		log,
		scan.WithAuditService(scanAuditAdapter),
		scan.WithProfileRepo(repos.ScanProfile),
		// A scan's tool options are checked against the sensors' tool settings when saved.
		scan.WithToolConfigChecker(s.Sensor),
		// Enforce scope EXCLUSIONS on every dispatch path; unwired or failing, nothing is dispatched (fail closed).
		scan.WithScopeExclusionFilter(s.Scope),
		// Coverage of a tool that reads a platform wordlist (enumerate.subdomains)
		// pauses until the platform has the pack, instead of failing at claim.
		scan.WithCoverageContent(contentPlanner),
		// capture.screenshot is planned only for an organization that switched screenshots on.
		scan.WithCoverageSettings(s.Tenant),
		// Ownership of every actively scanned target (RFC-036 §6.3): confirmed,
		// or unrecorded inside a scope target / under a seed; never rejected.
		scan.WithAttributionGate(s.ActiveGate),
		// An exclusion of a dedicated address reaches the names resolving to it.
		scan.WithNameAddresses(repos.Attribution),
		// A scan refused only because pending scope entries cover its
		// targets may be saved to start once they are approved (RFC-054 §7).
		scan.WithScopeWaits(postgres.NewScanScopeWaitRepository(&postgres.DB{DB: deps.DB}), s.Scope),
		// Route targets to scan zones and pin jobs to zone sensors (RFC-023).
		// Hostnames route by the address they resolve to, through
		// SCAN_ZONE_RESOLVER (a public resolver on self-service installs).
		scan.WithScanZones(repos.ScanZone, zoneResolver(cfg.Scope.ZoneResolver)),
		scan.WithVantageAnswers(repos.NameResolution),
		// The widest range one scan target may name: the organization's scope
		// setting, a /8 at most; wider than a /16 runs live hosts first in
		// /16 chunks (RFC-151).
		scan.WithRangeLimits(s.Tenant),
		// Shared-sensor scans per day (RFC-100 §10): generic limits by key;
		// unset means unlimited.
		scan.WithSharedScanLimits(s.Entitlement),
		// Scan windows (RFC-067): never-opening targets refuse the run, a
		// scheduled run with nothing open is deferred to the next opening.
		scan.WithScanWindows(s.ScanWindowResolver),
		// Scan targets limited to the actor: restricted members scan only
		// assets in their data scope; free text must match a scope target
		// (research/15 L-06, decision D9).
		scan.WithActScope(actscope.New(s.DataScope, repos.Asset, s.Scope, repos.VerifiedNames).SetPrograms(programRepo, s.DataScope)),
		scan.WithScopeSnapshots(scope.NewSnapshotRecorder(s.Scope, s.ScopeSnapshots)),
		// A tenable_sc scan launches Tenable.sc scans through the connector (RFC-047).
		// Only once the connector ships (D-14): without it a tenable_sc scan is refused.
		scan.WithConnectorScans(connectorScansIfEnabled(s.TenableSC)),
		// An organization's "disabled" switch on a tool stops it at trigger time.
		scan.WithTenantToolConfigs(repos.TenantToolConfig),
		// A batch goes only to a sensor whose reported local policy accepts
		// it; a trigger no sensor would accept is refused (research/25 §3.6).
		scan.WithDispatchPolicy(repos.Sensor, s.Tenant),
		// A tool no online sensor may run refuses the trigger with the
		// reason (docs/architecture/tool-availability.md).
		scan.WithToolAvailability(s.Tool),
		// Workflow readiness: the New Scan picker, the workflow list and
		// the refusal of a workflow no sensor here can run.
		scan.WithReadinessSources(readinessSources(s.Tool, repos.Sensor, s.SharedSensorsAllowed)),
		// research/25 D3: interactsh and custom templates only when the
		// organization enabled them (default off).
		scan.WithOptInPolicy(s.Tenant),
	)
	// A scheduled run acts as the scan owner: refused without one, paused
	// when the owner is no longer an active member (RFC-050 W2).
	s.Scan.SetOwnerActivity(scanOwnerActivity{repos.DataScope})
	// Targets chosen by tag or filter: resolved at every run as the scan's owner.
	s.Scan.SetAssetSelections(selectionapp.NewService(repos.Asset, s.DataScope), repos.Scan)
	s.Scan.SetOrganizationAccess(s.DataScope)
	// A scan names only asset groups the caller can read.
	s.Scan.SetGroupReader(s.AssetGroup)
	s.Scan.SetTagRulesInvalidator(s.TagGovernor)
	// A skipped (missed) scheduled occurrence is announced as scan.schedule_missed.
	s.Scan.SetScheduleMissEvents(s.Outbox)
	// Wildcard domains and inventory-mode CIDRs are expanded from the
	// inventory at each run start (RFC-068).
	s.Scan.SetSelectorAssets(repos.ScanSelector)
	if s.BountyProgram != nil {
		s.Scan.SetProgramRules(s.BountyProgram) // RFC-065 §12
	}
	s.ScanZone = scanzoneapp.NewService(repos.ScanZone, s.Audit, log)
	s.ScanZone.SetReacher(repos.ScanZone)
	s.ScopeReach = scopereach.NewService(s.ScanZone, postgres.NewScopeSensorChoiceRepository(&postgres.DB{DB: deps.DB}),
		workrights.New(s.DataScope, repos.Tenant, workflowPermissionReader{roles: repos.Role}, middleware.BindWorkRights), log)
	if s.ScanWindowResolver != nil {
		s.ScanWindow = scanwindowapp.NewService(repos.ScanWindowPolicy, repos.ScanWindowPolicy, repos.ScanWindowOverride, s.ScanWindowResolver, log)
		s.ScanWindow.SetTagRulesInvalidator(s.TagGovernor)
		s.ScanWindow.SetAudit(s.Audit)
		s.ScanWindow.SetAssets(repos.ScanWindowAsset, s.DataScope)
		s.ScanWindow.SetHoldReleaser(repos.Command)
	}
	// The validate-command dispatcher gates every probe through the scan
	// service from here on.
	probeGate.set(s.Scan)

	// Closed-loop CTEM: auto-queue a proof-of-fix safe-check re-check when
	// findings transition to fix_applied, so a "fixed" claim is verified rather
	// than trusted. Bounded + best-effort; non-network findings are skipped.
	// RFC-039: a nuclei finding gets a proof-of-fix retest (its own template +
	// a reachability probe); any other finding falls back to the validation
	// re-check, whose verdict never resolves on a reachability probe.
	proofOfFix := retestapp.NewProofOfFix(s.Retest, s.ValidationRun)
	s.FindingActions.SetAutoValidator(proofOfFix)
	s.ProofOfFix = proofOfFix

	// B3 wire: when a Jira "Done" webhook arrives and the
	// finding transitions to fix_applied, automatically trigger a
	// verification scan via FindingActions. Per-finding 24h cooldown
	// prevents scanner thrash from chatty Jira automation rules.
	// Without this wire Jira "Done" would only update status and
	// leave the "did the fix actually work?" question unanswered.
	if s.JiraSync != nil && s.FindingActions != nil && repos.Finding != nil {
		rescanHook := jira.NewRescanHook(proofOfFix, repos.Finding, log)
		s.JiraSync.SetPostFixAppliedHook(rescanHook.Hook)
		// A GitHub issue closed as completed is the same fix claim.
		if s.GitHubTicket != nil {
			s.GitHubTicket.SetFixClaimHook(rescanHook.Hook)
		}
	}

	// RFC-039 Phase 2: a regression (a retest or a scan seeing a finding closed
	// as fixed again) gets a fresh SLA deadline from the reopen (D2), and a fix
	// or regression is announced on the linked ticket (opt-in outbound sync) and
	// as a finding_fixed / finding_reopened notification.
	regressionSLA := sla.NewRegressionRestarter(s.SLA, repos.FindingSLARestart, log)
	var ticketCommenter retestapp.TicketCommenter
	if s.JiraSync != nil {
		ticketCommenter = s.JiraSync
	}
	var notifier retestapp.NotificationEnqueuer
	if s.Outbox != nil {
		notifier = s.Outbox
	}
	changeAnnouncer := retestapp.NewChangeAnnouncer(repos.Finding, ticketCommenter, notifier, log)
	changeAnnouncer.SetPeopleNotifier(s.Vulnerability)
	s.Retest.SetRegressionSLA(regressionSLA)
	s.Retest.SetAnnouncer(changeAnnouncer)
	s.Ingest.SetRegressionHandler(retestapp.NewScanRegressions(regressionSLA, changeAnnouncer, log))

	// Create adapters for scanrun package
	pipelineAuditAdapter := app.NewScanWorkflowAuditServiceAdapter(s.Audit)
	scanRunSensorSelectorAdapter := app.NewScanRunSensorSelectorAdapter(s.SensorSelector, s.SharedSensorsAllowed)
	scanWorkflowSecurityValidatorAdapter := app.NewScanWorkflowSecurityValidatorAdapter(securityValidator)

	// Initialize scan run service with security validator, audit service, transaction support, and tool repo
	// Stage chaining storage (research/27 P0-3): what each step produced and
	// how the next stages were planned from it.
	scanHops := postgres.NewScanHopRepository(&postgres.DB{DB: deps.DB})
	s.ScanRun = scanrun.NewService(
		repos.ScanWorkflow,
		repos.ScanWorkflowStep,
		repos.ScanRun,
		repos.StepRun,
		repos.Sensor,
		repos.Command,
		scanWorkflowSecurityValidatorAdapter,
		log,
		scanrun.WithAuditService(pipelineAuditAdapter),
		scanrun.WithDB(deps.DB),
		scanrun.WithSensorSelector(scanRunSensorSelectorAdapter),
		scanrun.WithToolRepo(repos.Tool),
		// A pinned step's tool options are checked against the sensors' tool settings.
		scanrun.WithToolConfigChecker(s.Sensor),
		// A draft check warns about steps no online sensor can run now.
		scanrun.WithRunnableTools(s.Tool),
		// The builder saves drafts; a publish makes them the steps runs use.
		scanrun.WithDraftStore(repos.ScanWorkflow),
		scanrun.WithQualityGate(repos.ScanProfile, repos.Finding),
		scanrun.WithScanDeactivator(s.Scan),     // Cascade pause scans when scan workflow is deactivated
		scanrun.WithScanRunRecorder(repos.Scan), // Record run outcome back onto the scan (last_run_status/counters)
		// Targets of a directly started run pass a scan trigger's checks:
		// private-range policy, scope exclusions, scan zones (RFC-042 F16).
		scanrun.WithTargetGate(s.Scan),
		// A run's asset_id (copied into every step command) must be a live
		// asset of the tenant in the caller's scope (research doc 21b, C4).
		scanrun.WithAssetRefChecker(s.DataScope),
		// Chained steps take what their predecessors produced, through the
		// per-hop gate (hop_router.go).
		scanrun.WithHopStore(scanHops),
		// ... and take them task by task while the predecessor still runs
		// (stage streaming, RFC-137; SCAN_STAGE_STREAMING).
		scanrun.WithStageStreaming(cfg.Scope.StageStreaming),
		// A run executes the workflow version it started with (research/62 P0-10).
		scanrun.WithVersionStore(repos.ScanWorkflow),
		// Incremental web scanning: new or changed endpoints only (RFC-056).
		scanrun.WithEndpointSelector(repos.WebEndpoint),
		// A step's chunks keep a name with the addresses it resolves to.
		scanrun.WithNameAddresses(repos.Attribution),
	)
	// A workflow step that takes screenshots is skipped while the organization has them off.
	s.ScanRun.SetStepGate(s.Scan)

	// One step dispatcher (research/27 P0-2): a workflow scan's first steps
	// are queued by the scan run service, like every later step.
	s.Scan.SetStepQueuer(s.ScanRun)
	s.Scan.SetWorkflowVersions(repos.ScanWorkflow)
	// Every retest is a scan run (kind retest): Runs lists it with its tasks and logs.
	if s.Retest != nil {
		s.Retest.SetRunRecorder(s.ScanRun)
		// Retest by provenance: a version-match finding is re-checked by
		// re-running its fingerprint (a quick scan) and evaluating the
		// version seen; template sightings pick the sensor that has a template.
		s.Retest.SetVersionRecheck(repos.SoftwareMatch, retestFingerprinter{scans: s.Scan}, repos.ScanRun)
		s.Retest.SetTemplateEvidence(repos.Finding)
	}
	// Every finding validation is a run too (kind validation).
	if s.ValidationRun != nil {
		s.ValidationRun.SetRunRecorder(s.ScanRun)
	}
	// Ingest records what each step's reports wrote and tells the scan run service
	// service when a v2 report of a command finished, so a chained step
	// waiting for it is planned.
	s.Ingest.SetStepOutputRecorder(scanHops)
	s.Ingest.SetStepInfoRecorder(scanHops)
	s.Ingest.SetStepDispositionRecorder(scanHops)
	s.Ingest.SetCommandIngestedHook(s.ScanRun.OnCommandIngested)

	// Wire up scan workflow deactivator to tool service for cascade deactivation
	// When a tool is deactivated/deleted, all active scan workflows using it will be deactivated
	s.Tool.SetScanWorkflowDeactivator(s.ScanRun)

	// Every automation run acts as one person (a manual run: who started
	// it; an event run: the owner), checked live before each step.
	workflowAuthorizer := automation.NewPrincipalAuthorizer(
		workflowMemberReader{tenants: repos.Tenant, access: repos.AccessControl},
		workflowPermissionReader{roles: repos.Role},
		s.DataScope,
		workflowPrincipalContext,
	)
	workflowAuthorizer.SetLogger(log)

	requesterRights := aiRequesterRights{auth: workflowAuthorizer, campaigns: s.DataScope, access: s.AIAccess, findings: repos.Finding}
	s.AIRequesterRights = requesterRights
	if s.AITriage != nil {
		s.AITriage.SetRequesterRights(s.AIRequesterRights)
		s.AIQueueWorker = aitriage.NewQueueWorker(s.AITriage, s.aiQueue, log)
		s.AITriage.SetQueue(s.aiQueue, s.AIQueueWorker.Wake)
		s.AITriage.SetAnswers(postgres.NewAIAnswers(&postgres.DB{DB: deps.DB}))
		checks := postgres.NewAIChecks(&postgres.DB{DB: deps.DB})
		evidence := aievidence.NewService(repos.FindingEvidence, repos.TenantAISettings)
		evidence.SetSecretPlaces(repos.Finding)
		s.AITriage.SetDataFlows(repos.DataFlow)
		s.AITriage.SetCheckQuestions(checks, checkEvidence{allowed: evidence, evidence: evidence, parameter: checks})
		s.AIChecks = aicheckapp.NewEngine(checks, requesterRights, checkQuestions{s.AITriage}, checkQuestions{s.AITriage}, log)
		s.AIChecks.SetGroups(checks)
		s.AIChecks.SetProber(checkQuestions{s.AITriage})
		s.AICheckPeople = aicheckapp.NewChecks(checks, checks, s.DataScope, s.AIChecks.Wake)
		s.aiCheckMails, s.aiCheckAs = checks, &aiCheckAs{rights: requesterRights, scope: s.DataScope, checks: checks}
		s.AICheckPeople.SetBudgets(s.AITriage)
		s.AICheckPeople.SetPlaces(checkQuestions{s.AITriage})
		s.AICheckResults = aicheckapp.NewResults(checks, checks, checkQuestions{s.AITriage}, aicheckapp.NewFindingsDecider(s.Vulnerability))
	}

	// Versions the migration backfilled carry a placeholder digest; store the
	// canonical one (idempotent, a no-op once repaired).
	if n, err := repos.WorkflowVersion.RepairBackfilledDigests(context.Background()); err != nil {
		return nil, fmt.Errorf("repair automation version digests: %w", err)
	} else if n > 0 {
		log.Info("repaired automation version digests", "versions", n)
	}

	// Initialize workflow executor
	workflowExecutor := automation.NewWorkflowExecutor(
		repos.Workflow,
		repos.WorkflowRun,
		repos.WorkflowNodeRun,
		log, automation.WithExecutorDB(deps.DB), automation.WithExecutorOutboxService(s.Outbox), automation.WithExecutorIntegrationService(s.Integration), automation.WithExecutorAuditService(s.Audit),
		automation.WithExecutorStepAuthorizer(workflowAuthorizer),
		automation.WithExecutorFindings(repos.Finding),
		automation.WithExecutorVersions(repos.WorkflowVersion),
		// Simulate runs reach only this read-only evaluator; egress steps
		// record what they sent or would have sent.
		automation.WithExecutorEvaluator(automation.NewSimulateEvaluator(repos.Finding)),
		automation.WithExecutorDeliveries(repos.WorkflowDelivery),
	)
	s.WorkflowExecutor = workflowExecutor

	// Register all action handlers for the workflow executor. Use the AI-aware
	// variant so trigger_ai_triage is actually registered (it was coded but the
	// non-AI register never wired it), and pass the Jira/GitHub ticket adapters
	// so create_ticket/update_ticket file real issues instead of returning a
	// false success. Adapters are built only when the underlying service exists
	// so a nil service yields a nil interface (not a non-nil box over nil).
	var wfJira automation.JiraTicketService
	if s.JiraSync != nil {
		wfJira = workflowJiraTicketAdapter{svc: s.JiraSync, policy: s.TicketPolicy}
	}
	var wfGitHub automation.GitHubTicketService
	if s.GitHubTicket != nil {
		wfGitHub = workflowGitHubTicketAdapter{svc: s.GitHubTicket, policy: s.TicketPolicy}
	}
	automation.RegisterAllActionHandlersWithAI(
		workflowExecutor,
		s.Vulnerability,
		s.ScanRun,
		s.Scan,
		s.Integration,
		s.AITriage,
		wfJira,
		wfGitHub,
		log,
	)

	// Initialize workflow service with executor
	s.Workflow = automation.NewWorkflowService(
		repos.Workflow,
		repos.WorkflowNode,
		repos.WorkflowEdge,
		repos.WorkflowRun,
		repos.WorkflowNodeRun,
		log, automation.WithWorkflowAuditService(s.Audit), automation.WithWorkflowExecutor(workflowExecutor),
		automation.WithWorkflowStepAuthorizer(workflowAuthorizer),
		automation.WithWorkflowSubjectReaders(repos.Finding, repos.Asset),
		automation.WithWorkflowVersions(repos.WorkflowVersion),
		automation.WithWorkflowRunReaders(s.DataScope, repos.WorkflowDelivery),
		automation.WithWorkflowPreview(repos.WorkflowRun, automation.NewSimulateEvaluator(repos.Finding), repos.Integration),
		automation.WithWorkflowUserDirectory(repos.User),
	)

	// Initialize workflow event dispatcher for automatic workflow triggering
	s.WorkflowDispatcher = automation.NewWorkflowEventDispatcher(
		repos.Workflow,
		repos.WorkflowNode,
		s.Workflow,
		log,
	)
	// Automations are organization-wide: events about private program
	// assets start none (RFC-065 §15.4).
	s.WorkflowDispatcher.SetDeliveryResolver(postgres.NewProgramDeliveryRepository(&postgres.DB{DB: deps.DB}))

	// Wire workflow dispatcher to ingest service for automatic workflow triggering
	// when new findings are created during ingestion
	s.Ingest.SetFindingCreatedCallback(s.WorkflowDispatcher.DispatchFindingsCreated)
	// Durable and batched: the automations of new findings run from the
	// ingest queue after the batch is committed.
	if repos.IngestJob != nil {
		s.Ingest.SetSideEffectQueue(repos.IngestJob)
	}

	// Wire workflow dispatcher to the vulnerability service so a status change
	// (e.g. a resolve) auto-dispatches a `finding_status_changed` workflow event
	// — closes the resolve→verification automation loop the old inline TODO left
	// open. Best-effort/async inside the dispatcher.
	s.Vulnerability.SetWorkflowStatusDispatch(s.WorkflowDispatcher.DispatchFindingStatusChanged)
	s.MoveFollowers = &moveFollowers{tickets: repos.TicketingSyncSettings, automations: s.WorkflowDispatcher,
		tasksOff: func(ctx context.Context, tenantID shared.ID) bool {
			return s.Module != nil && s.Module.TenantDisabledModules(ctx, tenantID.String())[moduledom.ModuleRemediation]
		}}
	s.FindingActions.SetMoveFollowers(s.MoveFollowers)
	// A finding held until it reaches its tracker policy's create-from status
	// gets its issue right after the status change, not at the next release
	// job run.
	if s.TicketPolicy != nil {
		if s.Module != nil {
			// Skip tenants that turned the integrations module off.
			s.TicketPolicy.SetModuleChecker(s.Module)
		}
		s.Vulnerability.SetTicketStatusRelease(s.TicketPolicy.ReleaseWaitingAsync)
	}

	// Wire AI-triage completion/failure into the same workflow dispatcher so
	// automation rules can trigger on triage verdicts. The SetWorkflowDispatcher
	// seam was never called, so AITriage silently emitted no workflow events.
	// s.WorkflowDispatcher is built just above (after the AITriage init block),
	// so the wire lives here rather than where AITriage is constructed.
	if s.AITriage != nil {
		s.AITriage.SetWorkflowDispatcher(s.WorkflowDispatcher)
	}

	// Wire priority classification into ingest (RFC-004)
	s.Ingest.SetPriorityClassifier(s.PriorityClassification)

	// F3 wire: every ingest now computes an SLA deadline using
	// priority class (falls back to severity) right after classification.
	// Without this wire the sla_deadline column stays NULL on new rows
	// and the sla_escalation controller has nothing to breach on.
	if s.SLA != nil {
		s.Ingest.SetSLAApplier(sla.NewApplier(s.SLA))
	}

	// Initialize suppression service (platform-controlled false positive management)
	s.Suppression = suppression.NewService(repos.Suppression, log)
	// Four-eyes on approvals (owner decision B16) reads who may approve.
	s.Suppression.SetApproverDirectory(repos.Suppression)
	// Rules follow the approval policy (RFC-111): tier by the worst finding
	// they match, security pool, asset owners excluded, sign-offs.
	if s.Vulnerability != nil {
		s.Suppression.SetApprovalPolicy(finding.NewRulePolicyEvaluator(s.Vulnerability, repos.Suppression))
	}
	// An asset-bound rule names an asset of the tenant the requester may see
	// (RFC-050 W8, 21b M-10).
	s.Suppression.SetAssetRefChecker(s.DataScope)
	// The approval preview lists only findings of assets the caller sees.
	s.Suppression.SetScopeFilter(s.DataScope.FilterForCaller)
	s.Suppression.SetScopeResolver(s.DataScope.Resolve) // organization-wide rules need full data access

	// A final decision the CI gate honors (a finding marked false positive,
	// duplicate or accepted, a suppression rule fully approved) re-judges
	// the blocked merge requests, queued as a durable job after the
	// decision commits.
	s.CIRejudge = cirunapp.NewRejudgeQueue(postgres.NewDurableJobRepository(&postgres.DB{DB: deps.DB}), log)
	s.Vulnerability.SetCIRejudgeQueue(s.CIRejudge)
	s.Suppression.SetApprovedHook(s.CIRejudge)

	// Enforce approved suppression rules during ingest: a new finding matching an
	// active (approved, non-expired) rule lands resolved+suppressed (out of the
	// open backlog) and records which rule suppressed it. Loads rules once per
	// batch (tenant-scoped). Without this wire the suppression engine + CRUD +
	// approve/reject UI exist but suppress nothing on the ingest path. Nil-safe.
	s.Ingest.SetSuppressionChecker(s.Suppression)
	// Cross-rule correlation of DAST findings (research/134 section 12).
	s.Ingest.SetCorrelationStore(repos.FindingCorrelation)
	// Every compliance result is the state of its control, with history.
	s.Ingest.SetComplianceCheckRecorder(repos.ComplianceChecks)
	s.Ingest.SetIssueLinkStore(repos.FindingIssueLinks)
	s.Ingest.SetVulnAliasResolver(repos.CVECorpus)

	// Initialize access control services
	s.Group = accesscontrol.NewGroupService(repos.Group, log,
		accesscontrol.WithGroupAuditService(s.Audit),
		accesscontrol.WithExpiredMemberLister(repos.Group),
		accesscontrol.WithAccessControlRepository(repos.AccessControl),
		accesscontrol.WithGroupDataScope(s.DataScope),
		accesscontrol.WithScopeDelegationCap(s.DataScope),
	)

	// Edits of the security pool group of the approval policy need a recent
	// re-authentication (the gate is wired with the others).
	s.Group.SetSecurityPoolGuard(func(ctx context.Context, tenantID, groupID shared.ID) (bool, error) {
		st, err := s.Tenant.GetFindingApprovalSettings(ctx, tenantID.String())
		if err != nil {
			return false, err
		}
		if st.Policy.SecurityPoolGroupID == groupID.String() {
			return true, nil
		}
		return st.PendingPolicy != nil && st.PendingPolicy.SecurityPoolGroupID == groupID.String(), nil
	})

	s.AssignmentRule = assignment.NewRuleService(repos.AccessControl, repos.Group, log)
	s.ScopeRule = scope.NewRuleService(repos.AccessControl, repos.Group, log)
	// A saved rule changes which tags are governing at once, not after the cache TTL.
	s.AssignmentRule.SetTagRulesInvalidator(s.TagGovernor)
	s.ScopeRule.SetTagRulesInvalidator(s.TagGovernor)
	s.ScopeRule.SetAssetGroupValidator(repos.AccessControl)
	s.ScopeRule.SetAssetGroupReader(repos.AccessControl)
	s.ScopeRule.SetScopeDelegationCap(s.DataScope)

	// Wire scope rule hooks for real-time evaluation
	s.Asset.SetScopeRuleEvaluator(s.ScopeRule.EvaluateAsset)
	s.AssetGroup.SetScopeRuleReconciler(s.ScopeRule.ReconcileByAssetGroup)
	// A group that a privileged team's scope rules use is changed only by
	// the owner after a recent sign-in.
	s.AssetGroup.SetAccessGuard(s.Group)

	// Initialize assignment engine and wire to vulnerability service for auto-routing
	assignmentEngine := assignment.NewEngine(repos.AccessControl, log)
	// Resolve a finding's asset (type and tags) so rules scoped by AssetTypes
	// or AssetTags can match (without this, such rules never fire).
	assignmentEngine.SetAssetFactsResolver(func(ctx context.Context, tenantID, assetID shared.ID) (assignment.AssetFacts, error) {
		a, err := repos.Asset.GetByID(ctx, tenantID, assetID)
		if err != nil {
			return assignment.AssetFacts{}, err
		}
		return assignment.AssetFacts{
			Type: assetdom.TypeRef{Type: a.Type(), SubType: a.SubType()},
			Tags: a.Tags(),
		}, nil
	})
	s.Vulnerability.SetAssignmentEngine(assignmentEngine)

	// Close the auto-assign gap on bulk ingest: route scanner-created findings
	// to groups post-insert, mirroring the single CreateFinding path. Lists
	// rules once per batch (not per finding) and bulk-inserts the assignments.
	s.Ingest.SetAssignmentApplier(assignment.NewBatchAssigner(assignmentEngine, repos.AccessControl, repos.Finding, log))

	// Remediation groups (RFC-015): derive each ingested finding's fix-identity
	// key so a whole "solution family" can be resolved in one action. The service
	// reuses the finding bulk-status path + its abuse guard.
	s.Ingest.SetRemediationKeyApplier(remediationKeys)

	// Continuous leaked-credential discovery: promote secret-scan findings
	// (betterleaks/trufflehog → FindingSourceSecret) into the exposure store so a
	// hardcoded secret shows up in the Credentials/Exposures view without a
	// manual import. Labeled discovery_source=secret_scan so it stays distinct
	// from an external breach import. Reuses the same exposure repo + state
	// history as the credential-import service.
	exposureBridge := exposurebridge.NewBridge(repos.Exposure, repos.ExposureStateHistory, log)
	s.Ingest.SetExposureBridge(exposureBridge)
	s.Ingest.SetTemplateMatchProjector(exposureBridge)

	// Continuous attack-surface discovery: project recon-discovered assets (open
	// ports, exposed services, weak/expiring TLS certificates) into the Exposure
	// Register so they surface continuously — filling the port_open /
	// service_detected / certificate_* / ssl_issue event types that had no
	// producer. Post-asset-insert, best-effort; reuses the same exposure repo +
	// state history + dedupe/reactivate as the secret/misconfig bridge.
	// Recon exposures (port_open, service_detected, certificate, TLS) are
	// announced through the notification outbox like the other EASM ones
	// (research/22 P0-6 with P0-7).
	reconDB := &postgres.DB{DB: deps.DB}
	reconBridge := exposurebridge.NewAssetBridge(
		postgres.NewAnnouncingExposureRepository(reconDB, postgres.NewEASMAlerter(reconDB)), repos.ExposureStateHistory, log)
	if repos.EASMDNS != nil {
		// Host certificate exposures resolve when a later scan sees a good
		// certificate (tenant, source and fingerprint scoped).
		reconBridge.SetAutoResolver(repos.EASMDNS)
	}
	s.Ingest.SetAssetExposureProjector(reconBridge)
	s.RemediationGroup = remediation.NewGroupService(repos.FindingRemediationKey, s.Vulnerability, s.BulkGuard, log)
	s.RemediationGroup.SetDataScope(s.DataScope)

	// The findings a rule is tried on (TestRule)
	s.AssignmentRule.SetFindingRepository(repos.Finding)
	s.AssignmentRule.SetDataScope(s.DataScope)

	// Initialize permission sync services
	s.PermVersion = accesscontrol.NewPermissionVersionService(deps.RedisClient, log)
	s.PermCache, err = accesscontrol.NewPermissionCacheService(deps.RedisClient, repos.Role, s.PermVersion, log)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize permission cache service: %w", err)
	}

	// Initialize membership cache. Hard error if Redis is unreachable
	// at boot — without this cache the RequireMembership middleware
	// hammers the database on every request.
	s.MembershipCache, err = accesscontrol.NewMembershipCacheService(deps.RedisClient, repos.Tenant, log)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize membership cache service: %w", err)
	}

	s.Role = accesscontrol.NewRoleService(repos.Role, repos.RolePermission, log,
		accesscontrol.WithRoleAuditService(s.Audit),
		accesscontrol.WithRolePermissionVersionService(s.PermVersion),
		accesscontrol.WithRolePermissionCacheService(s.PermCache),
		accesscontrol.WithRoleMembershipReader(s.MembershipCache),
		accesscontrol.WithRoleMembershipCacheInvalidator(s.MembershipCache),
	)
	// Team role bindings (decisions G1-G12): teams hand their members custom
	// roles under the role service's grant ceiling and step-up gate.
	if s.Group != nil {
		s.Group.SetRoleBindings(repos.GroupRoleBinding, s.Role)
		if s.AIAccess != nil {
			s.Group.SetAIGivers(s.AIAccess.Givers)
		}
	}
	// Service accounts: organization-owned identities that act only through
	// API keys, held to the external-member role ceiling.
	s.ServiceAccount = accesscontrol.NewServiceAccountService(repos.ServiceAccount, s.Audit, log)
	s.Role.SetServiceAccountReader(repos.ServiceAccount)
	s.Role.SetServiceKeyRevoker(repos.MemberLifecycle)

	// Bound every oct_ key by what its user holds now, not at mint time.
	if s.APIKey != nil {
		s.APIKey.SetHolderPermissions(apikey.NewHolderPermissions(repos.Tenant, s.PermCache))
		// A service-account key answers to the person who minted it. The holder
		// reads the role tables directly (no cache): a team membership ends by
		// the clock, which no cache invalidation can signal.
		// No organization gate here: Authenticate already checks the key's
		// organization, and the sweep must not revoke keys over an organization
		// suspension that may be lifted.
		gateMembers := apikey.NewMembershipChecker(repos.Tenant, repos.User, nil)
		gateHolder := apikey.NewHolderPermissions(repos.Tenant, rolePermissionSource{repos.Role})
		s.ServiceKeyGate = apikey.NewServiceKeyGate(repos.ServiceAccount, gateMembers, gateHolder)
		s.APIKey.SetServiceKeyGate(s.ServiceKeyGate)
	}
	if s.APIKey != nil && s.Tenant != nil {
		// The organization's maximum lifetime of a new key (default 90 days,
		// never above the platform ceiling).
		s.APIKey.SetLifetimePolicy(s.Tenant)
	}

	// AI agents: service accounts that triage like a person. What they may
	// do is read from the role tables (no cache) at every run start, bounded
	// by what their accountable owners hold.
	s.AIAnalysis = aianalysis.New(repos.AIAnalysis, repos.AIAnalysis,
		apikey.NewHolderPermissions(repos.Tenant, rolePermissionSource{repos.Role}), s.DataScope,
		aianalysis.SettingsConsent{Repo: repos.TenantAISettings}, s.Audit, log)
	s.AIKnowledge = aiknowledge.New(repos.AIKnowledge, repos.AIAnalysis, s.Audit, log)
	// A second person approves an author's knowledge only when the
	// organization asks for one (research note 549 OD-7).
	s.AIKnowledge.SetSecondApproverPolicy(s.Tenant)
	s.AIKnowledge.SetEncryptor(s.Encryptor)
	if s.AIExecutor != nil {
		s.AIExecutor.SetAIAgents(s.AIAnalysis)
		s.AIExecutor.SetKnowledge(s.AIKnowledge)
		// AI agents that run on the organization's AI workers: the same
		// checks and masked bundle, then an analysis job on the command
		// queue (docs/architecture/ai-analysis.md).
		if s.Command != nil {
			jobs := analysisJobQueue{cmds: s.Command}
			s.AIWorker = aianalysis.NewWorkerExecutor(s.AIExecutor, jobs, s.Audit, log)
			s.AIAnalysis.SetJobCanceler(jobs)
			// A result left untaken (its request ended first) is taken by
			// the run sweep before it ends runs for lack of a result.
			s.AIAnalysis.SetResultApplier(s.AIWorker)
		}
	}

	// Wire permission services to tenant service
	s.Tenant.SetPermissionServices(s.PermCache, s.PermVersion)

	// Wire membership cache so mutations (suspend / reactivate / role
	// change / member removal) can drop the cached entry immediately.
	s.Tenant.SetMembershipCache(s.MembershipCache)

	// Wire role service so invitation.RoleIDs() are applied on accept.
	// Without this, the RBAC roles attached to an invitation are
	// silently dropped — security audit finding (privilege escalation
	// inverse: legitimate roles never granted).
	s.Tenant.SetRoleService(s.Role)

	// Modules: the registry from the database, the organization's
	// preferences and the entitlement service's denies.
	s.Module = module.NewModuleService(repos.Module, log)
	s.Module.SetTenantModuleRepo(repos.TenantModule)
	s.Module.SetAuditService(s.Audit)
	// Module entitlements (RFC-064): the plan to module map and the platform
	// grants decide what an organization may switch on; a change refreshes
	// the module state everywhere.
	if s.Entitlement != nil {
		s.Module.SetEntitlements(s.Entitlement)
		s.Entitlement.SetModulesChangeNotifier(s.Module.NotifyEntitlementChange)
	}
	// Per-tenant module-config version counter (Redis-backed). Used
	// for ETag generation on module-list endpoints and as the cache-
	// key suffix in any future Redis payload cache. Bumped on every
	// toggle / preset apply / reset via notifyModuleChange.
	s.Module.SetVersionService(module.NewVersionService(deps.RedisClient, log))
	// One gate per process, dropped by every module or entitlement change (and,
	// through the change bus, on every replica): the route gate, the dashboard
	// and the threat-alert planner all read it, so none keeps an old answer.
	s.ModuleGate = middleware.NewModuleGate(s.Module, time.Minute)
	// Events start no automation for a tenant with the workflows module off.
	if s.WorkflowDispatcher != nil {
		s.WorkflowDispatcher.SetModuleGuard(s.Module)
	}
	// Auto-triage stops for a tenant with the ai_triage module off.
	if s.AITriage != nil {
		s.AITriage.SetModuleGuard(s.Module)
	}

	// Initialize WebSocket hub for real-time features
	s.WebSocketHub = websocket.NewHub(log)
	s.WebSocketHub.SetChannelAccessChecker(wsChannelAccess{roles: s.Role, groups: repos.Group, scope: s.DataScope, runs: s.ScanRun, pentest: s.Vulnerability})
	// The live run map: a run that changes tells its run:{id} watchers,
	// at most once a second per run.
	s.ScanRun.SetRunNotifier(newRunChangeThrottle(s.WebSocketHub, time.Second))
	// Copies of system templates keep their lineage and are offered the
	// template's later changes (applied only by a person).
	s.ScanRun.SetTemplateLineage(repos.ScanWorkflow)
	// Path discovery has one gate for every caller: the organization's
	// switch, the daily request budget, the origin and target refusals and
	// the ledger of the last run per origin. The coverage planner, the
	// workflow steps and the web job guard (every job's dispatch claim) read
	// the same policy (docs/architecture/web-discovery.md).
	s.PathDiscovery = coverageapp.PathDiscoveryPolicy{Settings: s.Tenant,
		Ledger: postgres.NewWebPathLedgerRepository(&postgres.DB{DB: deps.DB}), Log: log,
		Budget: coverageapp.PathBudget{PerOrigin: cfg.Worker.PathDiscoveryRequestsPerOrigin, Daily: cfg.Worker.PathDiscoveryDailyRequests}}
	if s.BountyProgram != nil {
		s.PathDiscovery.Programs = s.BountyProgram
	}
	s.ScanRun.SetPathDiscoveryGate(s.PathDiscovery)
	webJobGuard.SetDiscoveryGate(s.PathDiscovery)
	s.Command.SetPathClaimReleaser(s.PathDiscovery)
	s.Scan.SetPathDiscoveryGate(s.PathDiscovery)
	// A role assigned, removed or redefined, or a membership removed or
	// suspended, closes the user's live sockets in that tenant; the client
	// reconnects through every upgrade gate again (RFC-045).
	if s.PermVersion != nil {
		hub := s.WebSocketHub
		s.PermVersion.SetChangeListener(func(ctx context.Context, tenantID, userID string) {
			hub.RevokeAccess(ctx, tenantID, userID)
		})
	}
	// A suspended organization's live sockets close at once.
	if s.Suspension != nil {
		s.Suspension.SetSocketCloser(s.WebSocketHub)
	}
	if s.OrgDeletion != nil {
		s.OrgDeletion.SetSocketCloser(s.WebSocketHub)
	}
	log.Info("websocket hub initialized")

	// Wire WebSocket broadcasters - must be done AFTER WebSocketHub is initialized
	broadcaster := &wsHubBroadcaster{hub: s.WebSocketHub}

	// Wire to FindingActivity for real-time activity updates on finding:* channels
	if s.FindingActivity != nil {
		s.FindingActivity.SetBroadcaster(broadcaster)
		log.Info("FindingActivity broadcaster wired to WebSocket hub")
	}

	// Wire to AI Triage for real-time triage updates on triage:* channels
	if s.AITriage != nil {
		s.AITriage.SetTriageBroadcaster(broadcaster)
		log.Info("AI triage broadcaster wired to WebSocket hub")
	}

	// Wire to ScopeRule for real-time scope rule changes on group:* channels
	if s.ScopeRule != nil {
		s.ScopeRule.SetBroadcaster(broadcaster)
		log.Info("ScopeRule broadcaster wired to WebSocket hub")
	}

	// Wire to ModuleService so a module toggle / preset / reset pushes
	// "module.updated" on tenant:{id}. wsHubBroadcaster.Broadcast exists only
	// for this seam; without the call the Settings → Modules page and the
	// sidebar never hear about a change made in another tab or by another
	// admin and stay stale until the SWR dedup window expires.
	s.Module.SetWSBroadcaster(broadcaster)

	// Initialize user notification service (needs WebSocketHub)
	s.Notification = integration.NewNotificationService(
		repos.Notification,
		s.WebSocketHub,
		log,
	)
	s.Notification.SetDataScope(s.DataScope)
	// The people who manage connections are told when one stops syncing.
	if s.TenableSC != nil && deps.DB != nil {
		s.TenableSC.SetStoppedNotice(postgres.NewScopeActorRepository(&postgres.DB{DB: deps.DB}), s.Notification)
	}
	s.ControlLowering = controllowering.NewService(postgres.NewControlLoweringRepository(deps.DB), s.PriorityClassification,
		func(ctx context.Context, tenantID shared.ID) finding.DeadlineFor {
			fn, err := s.SLA.SLADeadlineFunc(ctx, tenantID.String())
			if err != nil {
				return nil
			}
			return finding.DeadlineForSLA(fn)
		}, s.Notification, log)
	if s.AITriage != nil {
		s.AITriage.SetBell(s.Notification)
	}
	if s.AIChecks != nil {
		db := &postgres.DB{DB: deps.DB}
		bell := aicheckapp.NewBell(postgres.NewAIChecks(db), s.Notification, postgres.NewMemberLifecycleRepository(db), log)
		bell.SetAudit(s.Audit)
		s.AIChecks.SetNews(bell)
	}
	// A model connection that refuses (no credit, key, model) is told once to
	// those who can fix it, and once more when it answers.
	if s.LLM != nil {
		s.LLM.SetOutcome(aiconnection.NewWatch(postgres.NewAIRefusals(&postgres.DB{DB: deps.DB}), repos.MemberLifecycle,
			s.Notification, func() adminnotice.Deliverer { return adminDeliverer(s) }, log).Observe)
	}
	log.Info("user notification service initialized")

	// Wire notification service to GroupService for member notifications
	s.Group.SetNotificationService(s.Notification)

	// Wire in-app notification service to vulnerability service for real-time user notifications
	s.Vulnerability.SetUserNotificationService(s.Notification)

	// Wire in-app notification service to pentest service
	s.Pentest.SetUserNotificationService(s.Notification)

	// A Jira issue deleted in the tracker: timeline entry and a notice to the
	// finding's assignee (the finding itself is never changed).
	if s.JiraSync != nil {
		s.JiraSync.SetIssueDeletedNotices(s.FindingActivity, s.Notification)
	}

	// The content catalog tells owners and administrators when install
	// approval is being switched off (RFC-099).
	s.ContentCatalog.SetNotifier(s.Notification)

	// Change detection: an asset an ingest newly created (not a re-scan merge,
	// not a manual create) fires the `asset_discovered` workflow trigger and,
	// when it is internet-facing, a throttled tenant notification. Wired here
	// because it needs both the workflow dispatcher and the in-app
	// notification service, which is only built above.
	s.AssetDiscoveryNotifier = assetdiscovery.NewNotifier(
		postgres.NewAssetNoticeQueueRepository(&postgres.DB{DB: deps.DB}),
		s.Outbox, s.Notification, assetdiscovery.DefaultWindow, log)
	s.AssetDiscoveryNotifier.SetRunResolver(stepRunResolver{steps: repos.StepRun, runs: repos.ScanRun})
	// Automatic passive enrichment of every new asset, whatever created it
	// (docs/architecture/asset-freshness.md): ingest, manual create, CSV import.
	s.AssetEnricher = assetfreshnessapp.NewEnricher(repos.AssetEnrichmentRequests, repos.Asset, s.Tenant, s.Scan,
		assetfreshnessapp.EnricherConfig{DailyBudget: cfg.Worker.AssetEnrichmentDailyBudget}, log)
	// The asset coverage loop (RFC-093) supersedes it: it resolves and looks
	// up every asset its policy names, new or not.
	enrichNew := cfg.Worker.AssetEnrichmentEnabled && !cfg.Worker.AssetCoverageEnabled
	requestNew := func(ctx context.Context, tenantID shared.ID, assets []*assetdom.Asset) {
		if enrichNew {
			s.AssetEnricher.RequestAssets(ctx, tenantID, assets, freshdom.ReasonNewAsset)
		}
	}
	s.Asset.SetCreatedAssetsHook(requestNew)
	// Resolve before active (RFC-088): active stages skip names without
	// recent resolution evidence; their enrichment is asked for again.
	var staleRefresher scan.StaleRefresher
	if enrichNew {
		staleRefresher = s.AssetEnricher
	}
	s.Scan.SetResolveEvidence(repos.AssetFreshness, staleRefresher)
	s.Scan.SetResolutionStore(repos.AssetResolution)
	s.Scan.SetNamePorts(repos.Attribution) // coverage HTTP probe of <name>:<port> (coverage_named_ports.go)
	s.AssetImport.SetCreatedAssetsHook(requestNew)
	s.Asset.SetEnrichmentRequests(repos.AssetEnrichmentRequests)
	s.Ingest.SetAssetsDiscoveredCallback(func(ctx context.Context, tenantID shared.ID, assets []*assetdom.Asset) {
		s.WorkflowDispatcher.DispatchAssetsDiscovered(ctx, tenantID, assets)
		s.AssetDiscoveryNotifier.AssetsDiscovered(ctx, tenantID, assets)
		requestNew(ctx, tenantID, assets)
	})
	// An existing asset a re-scan turned internet-facing is newly exposed
	// attack surface too: same throttled notification, no asset_discovered.
	s.Ingest.SetAssetsExposedCallback(s.AssetDiscoveryNotifier.AssetsExposed)
	// Every asset an ingest wrote moves the freshness clock of the attribute
	// classes the report's tool observes (docs/architecture/asset-freshness.md).
	freshnessRecorder := assetfreshnessapp.NewRecorder(repos.AssetFreshness, log)
	freshnessRecorder.SetResolution(repos.AssetResolution)
	s.Ingest.SetAssetsObservedCallback(freshnessRecorder.AssetsObserved)
	// Network seeds (RFC-082): expanded from RIPEstat through the SSRF guard.
	s.EASMNetworkSeeds = easmapp.NewNetworkSeedService(repos.EASMNetworkSeed, easmapp.NewRIPEstat(), s.ScopeGuardrails, log.With("service", "easm-network-seeds"))
	s.EASMNetworkSeeds.SetSettings(s.Tenant) // per-organization opt-out of RIPEstat lookups
	// Web evidence (RFC-081): status, title and masked snippet of web
	// assets; screenshots only for organizations that turned them on,
	// stored in the tenant's file storage.
	var blobs webevidenceapp.BlobStore
	if s.Attachment != nil {
		blobs = s.Attachment
	}
	s.WebEvidence = webevidenceapp.NewService(repos.AssetWebEvidence, blobs, s.Tenant, log.With("service", "web-evidence"))
	s.Ingest.SetWebEvidenceRecorder(s.WebEvidence)
	// A web service whose page changed is captured again (not only on the 30-day cadence).
	s.Ingest.SetPageChangeNotifier(repos.AssetCoverage)
	// Web page monitoring (RFC-138): fetch results of watched URLs are
	// diffed server-side; a new third-party script host is an exposure
	// through the EASM writer (alerts), resolved by the DNS repository's
	// auto-resolve when the page drops it. Dispatch is wired with the workers.
	s.PageMonitor = pagemonapp.NewService(repos.PageMonitor, s.DataScope, log.With("service", "page-monitoring"))
	s.PageMonitor.SetAlerts(easmExposures, repos.EASMDNS)
	// The detection rules read each fetched page and script while it is raw.
	s.PageMonitor.SetContentScanner(s.DetectionRules)
	s.Ingest.SetWebContentRecorder(s.PageMonitor)

	// A successful scan run fires the `scan_completed` workflow trigger.
	s.ScanRun.SetRunCompletedCallback(s.WorkflowDispatcher.DispatchScanCompleted)

	return s, nil
}

// InitAuthServices initializes authentication-related services.
// Should be called only if local auth is supported.
func (s *Services) InitAuthServices(cfg *config.Config, repos *Repositories, log *logger.Logger, redisClient *redis.Client) {
	// Initialize JWT generator
	s.JWTGenerator = jwt.NewGenerator(jwt.TokenConfig{
		Secret:               cfg.Auth.JWTSecret,
		Issuer:               cfg.Auth.JWTIssuer,
		AccessTokenDuration:  cfg.Auth.AccessTokenDuration,
		RefreshTokenDuration: cfg.Auth.RefreshTokenDuration,
	})

	// Initialize session service
	s.Session = auth.NewSessionService(repos.Session, repos.RefreshToken, log)

	// Initialize auth service
	s.Auth = auth.NewAuthService(repos.User, repos.Session, repos.RefreshToken, repos.Tenant, s.Audit, cfg.Auth, log)
	s.Auth.SetRoleService(s.Role)
	s.Auth.SetEntryMarks(repos.EntryMarks)
	// The sign-up policy (Console > Settings > Sign-up), a runtime switch below
	// the deployment ceiling SIGNUP_MODE. The ceiling seeds it on the first
	// start only; afterwards the console value wins, clamped to the ceiling.
	s.Signup = signupapp.NewService(repos.SignupPolicy, repos.AdminAuditLog, repos.Admin, nil, log)
	if s.Entitlement != nil {
		s.Signup.SetStartLimitsCheck(s.Entitlement.StartLimitsConfigured)
	}
	s.Signup.SetCeiling(signupdom.Ceiling(cfg.Auth.SignupMode))
	s.Signup.SetPersonalOrganizationSeed(cfg.Auth.SignupPersonalOrganization)
	if err := s.Signup.Seed(context.Background()); err != nil {
		log.Error("seed the sign-up policy (admin_only stays in force until it can be read)", "error", err)
	}
	s.Auth.SetSignupPolicy(s.Signup)
	// No tenant token for a suspended organization.
	s.Auth.SetOrganizationGate(s.OrganizationGate)
	if s.Entitlement != nil {
		s.Auth.SetSelfServiceLimits(s.Entitlement)
	}
	// The starting set picked when a first organization is created.
	if s.Module != nil {
		s.Auth.SetModulePresetApplier(func(ctx context.Context, tenantID, presetID string, actx audit.AuditContext) error {
			_, err := s.Module.ApplyPreset(ctx, tenantID, presetID, actx)
			return err
		})
	}
	// Self-service account deletion: signing in again within the grace
	// period cancels it.
	s.AccountDeletion = accountdeletionapp.NewService(repos.AccountDeletion, s.Tenant, s.Session,
		s.Audit, tenantapp.ErasedUserLabel, log)
	s.Auth.SetSignInHook(s.AccountDeletion.CancelOnSignIn)
	// Break-glass accounts sign in on the admin console only.
	s.Auth.SetBreakGlassGate(breakGlassChecker{admins: repos.Admin})
	// An account whose sign-in an organization's SSO manages gets no password
	// by forgot-password or a set-password link; owners and platform
	// administrators keep theirs (break-glass).
	s.Auth.SetManagedSignIn(repos.User, breakGlassChecker{admins: repos.Admin})
	// Stamp the current permission version onto issued access tokens so the
	// permission-sync middleware can reject stale tokens after a role change
	// (AUTHZ-3). Without this the JWT carries pv=0 and the stale check is inert.
	s.Auth.SetPermissionVersionService(s.PermVersion)

	// Two-factor authentication (TOTP). Secrets are encrypted with the same
	// AES-GCM key as integration credentials. New authenticator entries are
	// labeled with the product name and this installation's host.
	s.Auth.SetMFA(repos.UserMFA, s.Encryptor, auth.MFAIssuer(cfg.Brand.DisplayName(), cfg.App.URL))
	s.Session.SetMFAChallengeCleanup(repos.UserMFA)
	// What ends when an organization starts to require two-factor sign-in.
	s.Auth.SetMFAAccess(repos.MFAAccess)
	s.Auth.SetMFAPeople(repos.MFAAccess)
	// The platform two-factor floor (setting auth.mfa) and the lookup that
	// tells an administrator by effective grants. Without the settings store
	// only the organizations' own requirements apply.
	var floorSource auth.MFAFloorSource
	if s.PlatformMFA != nil {
		floorSource = s.PlatformMFA
	}
	var privilegeSource auth.PrivilegeSource
	if s.Role != nil {
		privilegeSource = s.Role
	}
	s.Auth.SetMFAFloor(floorSource, privilegeSource)

	// Immediate session revocation: signing a session out (logout, "sign out
	// this device", password change, enabling 2FA, suspension) records its id
	// in Redis so the auth middleware rejects its still-unexpired access
	// tokens on the next request. Without Redis they expire naturally.
	var revocationStore auth.SessionRevocationStore
	if redisClient != nil {
		if tokens, err := redis.NewTokenStore(redisClient, log); err != nil {
			log.Warn("session revocation store unavailable", "error", err)
		} else if store, err := redis.NewSessionRevocationStore(tokens); err != nil {
			log.Warn("session revocation store unavailable", "error", err)
		} else {
			s.SessionRevocations = store
			revocationStore = store
		}
	}
	// Every session revocation also closes the session's live WebSocket
	// connections, on every API instance (RFC-045). Wired even without Redis,
	// so a single instance still closes its own sockets on logout.
	sessionRevocations := websocket.SessionRevocationNotifier{Store: revocationStore, Hub: s.WebSocketHub}
	revocationTTL := cfg.Auth.AccessTokenDuration + time.Minute
	s.Auth.SetSessionRevocationStore(sessionRevocations)
	s.Session.SetRevocationStore(sessionRevocations, revocationTTL)

	// Wire permission services to session service
	tenantMembershipAdapter := tenantapp.NewTenantMembershipAdapter(repos.Tenant)
	s.Session.SetPermissionServices(s.PermCache, s.PermVersion, tenantMembershipAdapter)

	// Wire session service to user service for session revocation on suspension
	s.User.SetSessionService(s.Session)

	// Wire session service to tenant service so SuspendMember can revoke
	// all sessions of a suspended user immediately. Without this, the
	// user's existing JWT continues to work on JWT-claim-scoped routes
	// (e.g. /api/v1/me/*, /api/v1/notifications) until it expires.
	s.Tenant.SetSessionService(s.Session)

	// Initialize SSO service for per-tenant identity provider authentication
	s.SSO = auth.NewSSOService(
		repos.IdentityProvider,
		repos.Tenant,
		repos.User,
		repos.Session,
		repos.RefreshToken,
		s.Encryptor,
		cfg.Auth,
		log,
	)
	s.SSO.SetTenantMemberRepo(repos.Tenant)
	s.SSO.SetIdentityRepo(repos.UserIdentity)
	// Every organization sign-on records itself on the account and voids an
	// outstanding password link of a password-less account.
	s.SSO.SetOrganizationSignInStore(repos.User)
	s.SSO.SetAuditService(s.Audit)
	s.SSO.SetBreakGlassGate(breakGlassChecker{admins: repos.Admin})
	if s.AccountDeletion != nil {
		s.SSO.SetSignInHook(s.AccountDeletion.CancelOnSignIn)
	}
	s.SSO.SetSessionRevocationStore(sessionRevocations, revocationTTL)
	if redisClient != nil {
		// SSO state is single use across replicas only through a shared store.
		s.SSO.SetStateStore(redisClient)
	} else {
		log.Warn("sso: no Redis client; sign-in state kept in process (single-replica only)")
	}
	// Creating another SSO connection is capped by sso_connections; sign-in
	// through a configured connection and requiring SSO are never limited.
	s.SSO.SetLimits(s.Entitlement)

	// SSO P1: DNS-TXT domain-ownership verification. Wired as the PRIMARY JIT
	// auto-provisioning gate — a non-member is auto-joined only when the email
	// domain is DNS-verified for the tenant (see SSOService.jitProvisioningAllowed).
	s.DomainVerify = domainverify.NewService(repos.VerifiedDomain, domainverify.NewNetResolver(), log)
	// Tenant verification checks: 10 per organization per hour across
	// replicas (Redis), the in-process window on a Redis error.
	if redisClient != nil {
		if rl, err := redis.NewRateLimiter(redisClient, "easm_domain_verify", domainverify.MaxEASMVerifyPerHour, time.Hour, log); err == nil {
			s.DomainVerify.SetVerifyLimiter(&redisVerifyLimiter{rl: rl,
				fallback: domainverify.NewWindowLimiter(domainverify.MaxEASMVerifyPerHour, time.Hour)})
		}
	}
	s.SSO.SetDomainVerifier(s.DomainVerify)
	// Email-first sign-in asks which organization holds an email's SSO
	// domain (domainverify.Service.OwnerOfDomain).
	if owners, ok := any(s.DomainVerify).(auth.DomainOwnerLookup); ok {
		s.SSO.SetDomainOwnerLookup(owners)
		// Discovery hands out opaque organization references, signed with
		// a key derived from the session secret under its own label.
		dk := hmac.New(sha256.New, []byte(cfg.Auth.JWTSecret))
		dk.Write([]byte("openctem/sso-discovery/v1"))
		s.SSO.SetDiscoveryKey(dk.Sum(nil))
	} else {
		log.Warn("email-first sign-in discovery is off: no domain owner lookup")
	}
	// SCIM attaches an EXISTING account only on a domain the organization has
	// DNS-verified; anyone else must be invited (their consent).
	s.SCIMProvisioning.SetDomainVerifier(s.DomainVerify)

	// External members (RFC-058): the holder of a verified SSO domain is the
	// home organization of its addresses.
	s.AddressClassifier = tenantapp.NewAddressClassifier(s.DomainVerify, func(ctx context.Context, tenantID shared.ID) (bool, error) {
		return domainverify.OwnsAnySSODomain(ctx, repos.VerifiedDomain, tenantID)
	})
	s.Tenant.SetAddressClassifier(s.AddressClassifier)
	// A domain the home organization stops holding suspends the members it
	// managed elsewhere; proving it again restores them (RFC-058).
	s.DomainVerify.SetClaimListener(s.Tenant)
	// A lapsed SSO domain alerts the owners; turning SSO enforcement on needs a
	// verified SSO domain.
	s.DomainVerify.SetDomainLossListener(s.Tenant)
	s.Tenant.SetSSODomainChecker(s.DomainVerify)
	s.Auth.SetLapsedDomainChecker(s.DomainVerify)
	// Per-domain sign-up policy (RFC-104): sso_required, join by domain and
	// blocking new organizations for accounts on a claimed domain.
	s.Auth.SetSignupDomainPolicy(s.DomainVerify)
	// An invitation vouches for its address only when the inviting
	// organization holds the address's domain.
	s.Auth.SetAddressHolder(s.AddressClassifier)
	s.Onboarding = onboardingapp.NewService(repos.Tenant, repos.Tenant, onboardingTenants{s.Tenant}, s.DomainVerify,
		s.Signup, repos.JoinRequest, s.Audit, deriveKey(cfg.Auth.JWTSecret, "openctem/onboarding-offer/v1"), log)
	sso := s.SSO
	s.DomainVerify.SetSSOReadiness(func(ctx context.Context, tenantID shared.ID) (bool, error) {
		t, err := repos.Tenant.GetByID(ctx, tenantID)
		if err != nil {
			return false, err
		}
		return sso.HasUsableSSOPath(ctx, t.Slug())
	})
	s.SSO.SetJITApprovalNotifier(s.Tenant)
	s.Auth.SetBreakGlassNotifier(s.Tenant)
	ssoEnforcement := repos.SSOEnforcement
	s.SSO.SetSSOSignInRecorder(ssoEnforcement)
	// Linking an organization's sign-in to an existing account needs a code
	// or password typed for it and revokes the account's other sessions
	// (auth/sso_link.go).
	s.SSO.SetLinkProofVerifier(s.Auth)
	s.SSO.SetSessionRevoker(s.Session)
	s.Tenant.SetSSOEnforcementStore(ssoEnforcement)
	s.Tenant.SetFactorAccess(s.Auth)
	s.Role.SetPrivilegeNotifier(s.Tenant)
	s.Auth.SetInvitationAcceptor(s.Tenant)

	// The personal organization at sign-up: a self-service sign-up with no
	// other way in gets its own organization once its address is verified
	// (the sign-up policy switch, off by default).
	s.PersonalOrgs = auth.NewPersonalOrganizations(repos.Tenant, s.Signup, log)
	s.PersonalOrgs.SetDomainPolicy(s.DomainVerify)
	s.PersonalOrgs.SetInvitationLookup(repos.Tenant)
	s.PersonalOrgs.SetAuditService(s.Audit)
	if s.Entitlement != nil {
		s.PersonalOrgs.SetLimits(s.Entitlement)
	}
	s.Auth.SetPersonalOrganizations(s.PersonalOrgs)

	// Trusted organizations (RFC-058): home-realm sign-in for external
	// members, the role ceiling, proposed end of access and API keys.
	s.OrgTrust = orgtrustapp.NewService(repos.OrgTrust, s.DomainVerify, s.Tenant, s.Audit, log)
	trustPolicy := orgtrustapp.NewPolicy(repos.OrgTrust, repos.Tenant)
	s.Tenant.SetTrustPolicy(trustPolicy)
	s.Auth.SetHomeRealm(repos.OrgTrust, s.DomainVerify)
	if s.Role != nil {
		s.Role.SetExternalRoleCeiling(func(ctx context.Context, host, home shared.ID) (string, error) {
			r, err := trustPolicy.MaxRoleFor(ctx, host, home)
			return string(r), err
		})
	}
	if s.APIKey != nil {
		s.APIKey.SetExternalKeyPolicy(trustPolicy)
	}

	// Social OAuth (Google / GitHub / Microsoft). Built only when at least one
	// provider actually has credentials, so the login surface the API advertises
	// on /auth/providers matches the routes it registers — see registerAuthRoutes.
	// With the console setting store the service is built even when no provider
	// is configured yet: an administrator can turn one on in the console and it
	// applies without a restart. /auth/providers still reports only providers
	// that are on.
	if cfg.OAuth.Enabled && (cfg.OAuth.HasAnyProvider() || s.PlatformSocialLogin != nil) {
		s.OAuth = auth.NewOAuthService(
			repos.User,
			repos.Session,
			repos.RefreshToken,
			cfg.OAuth,
			cfg.Auth,
			log,
		)
		if s.PlatformSocialLogin != nil {
			s.OAuth.SetProviderSource(s.PlatformSocialLogin)
		}
		if auth.TestSeamActive() {
			log.Warn("TEST BUILD: social sign-in providers are reached at a stand-in (build tag authtestseam); never run this binary in production")
		}
		// PKCE verifiers live in Redis keyed by state (TTL = state lifetime,
		// GETDEL = single use) so a login can finish on any replica. Without
		// Redis the service keeps them in process.
		// A social sign-in creates an account only when the sign-up policy
		// admits it (self-service, or a pending invitation for the email).
		if s.Signup != nil {
			s.OAuth.SetSignupPolicy(s.Signup)
			if s.DomainVerify != nil {
				s.OAuth.SetSignupDomainPolicy(s.DomainVerify)
			}
			if s.AccountDeletion != nil {
				s.OAuth.SetSignInHook(s.AccountDeletion.CancelOnSignIn)
			}
		}
		s.OAuth.SetInvitationLookup(repos.Tenant)
		s.OAuth.SetPersonalOrganizations(s.PersonalOrgs)
		if s.DomainVerify != nil {
			s.OAuth.SetClaimGuard(repos.Tenant, s.DomainVerify)
			s.OAuth.SetDomainOwnerLookup(s.DomainVerify)
		}
		s.OAuth.SetBreakGlassGate(breakGlassChecker{admins: repos.Admin})
		s.OAuth.SetIdentityRepo(repos.UserIdentity)
		s.OAuth.SetAuditService(s.Audit)
		// A linked password account signs in through its provider only with
		// the second step of its password sign-in; an automatic link revokes
		// the account's sessions (identity_link.go).
		s.OAuth.SetSecondFactorGate(s.Auth)
		s.OAuth.SetSessionRevoker(s.Session)
		// Linking or unlinking a sign-in method needs a code or password
		// typed for it (auth/link_proof.go).
		s.OAuth.SetLinkProofVerifier(s.Auth)
		if redisClient != nil {
			s.OAuth.SetPKCEStore(redisClient)
		} else {
			log.Warn("oauth: no Redis client; PKCE verifiers kept in process (single-replica only)")
		}
	}

	// SAML 2.0 SP (RFC-009 9d/9e): reuses SSO's session/provisioning tail.
	s.SAML = auth.NewSAMLService(repos.SAMLProvider, repos.Tenant, s.SSO, log)
	// The page before an address an organization entered. No setting lets an
	// organization enter one, so there is no origin and the page never shows.
	leaving := auth.NewLeavingGate(auth.LeavingKey(cfg.Auth.JWTSecret), nil)
	s.SSO.SetLeavingGate(leaving)
	s.SAML.SetLeavingGate(leaving)
	// The sign-in page lists the organization's SAML connection, and
	// Require SSO counts it as a usable path.
	s.SSO.SetSAMLLookup(s.SAML)
	// Each assertion is accepted once across every replica; without Redis the
	// IDs are kept in process (single replica only).
	if redisClient != nil {
		s.SAML.SetReplayStore(redisClient)
		s.SAML.SetTestStore(samlTestRedisStore{c: redisClient})
		s.SSO.SetTestStore(samlTestRedisStore{c: redisClient})
	} else {
		log.Warn("saml: no Redis client; assertion replay cache kept in process (single-replica only)")
	}
	s.SAML.SetCertExpiryAlerts(repos.SAMLProvider, repos.Tenant, s.Notification)
	s.SSO.SetSecretExpiryAlerts(repos.IdentityProvider, repos.Tenant, s.Notification)
	// An owner who signs in only through the company sets up an authenticator
	// (the code mail is wired in main once the email service exists).
	s.Auth.SetIdentityStore(repos.UserIdentity)
	s.Auth.SetCompanySetupNotices(s.Notification, repos.Tenant)

	// A platform administrator's SAML / identity-provider change waits for an
	// owner of the organization; owners are told in-app (and by email, wired
	// in main once the email service exists).
	s.SSOChange = auth.NewSSOChangeService(repos.SSOChange, s.SAML, s.SSO, repos.Tenant, repos.Tenant, log)
	s.SSOChange.SetNotificationService(s.Notification)
	if s.DomainVerify != nil {
		s.SSOChange.SetDomainJITStore(s.DomainVerify)
	}

	// Wire the SSO-path checker so TenantService can refuse enabling sso_enforced
	// when the tenant has no usable SSO login path. main.go rebuilds s.Tenant, so
	// this is re-applied there too.
	s.Tenant.SetSSOPathChecker(s.SSO)
	// An organization's 2FA settings may tighten the platform floor, not
	// loosen below it.
	if s.PlatformMFA != nil {
		s.Tenant.SetMFAFloorSource(s.PlatformMFA)
	}
	s.Tenant.SetKeyCheckForbidden(cfg.LeakedKeyCheckDisabled)
	if cfg.LeakedKeyCheckDisabled {
		log.Info("checking whether leaked keys still work is forbidden on this server (LEAKED_KEY_CHECK_DISABLED)")
	}
	s.Tenant.SetSessionReader(repos.Session)

	// Member lifecycle (RFC-050): disable / re-enable / offboard / erase run
	// in one transaction each; administrators are told in-app when a disable
	// pauses schedules or a deprovisioned member still owns work.
	s.Tenant.SetLifecycleRepository(repos.MemberLifecycle)
	s.Tenant.SetLifecycleNotifier(s.Notification)
	if s.APIKey != nil {
		s.APIKey.SetExpiryNotifier(s.Notification)
	}
	if s.ProxyPool != nil {
		s.ProxyPool.EnableReachNotices(repos.ProxyPool, s.Notification)
	}
	// Teams on invitations: checked for the inviter, applied at acceptance.
	s.Tenant.SetInvitationTeams(s.Group)
	// Ownership transfer: owner asks, the member accepts with step-up.
	s.Tenant.SetOwnershipTransferRepository(repos.OwnershipTransfer)
	// Ownership invitations: an organization created for an existing
	// account waits until that account accepts.
	s.Tenant.SetOwnerInvitationRepository(repos.Tenant)

	// Sensor pairing approvals need step-up re-authentication and notify
	// every administrator (RFC-052 D-2, D-6).
	if s.SensorPairing != nil {
		s.SensorPairing.SetStepUp(s.Auth)
		s.SensorPairing.SetNotifications(repos.MemberLifecycle, s.Notification)
	}
	// A widened grant notifies every administrator (RFC-052 D-5).
	if s.SensorGrant != nil {
		s.SensorGrant.SetNotifications(repos.MemberLifecycle, s.Notification)
	}
	if s.WorkflowExecutor != nil {
		s.WorkflowExecutor.SetAdminNotice(repos.MemberLifecycle, s.Notification)
	}
	// A scan paused for want of an active owner tells every administrator
	// once.
	if s.Scan != nil {
		s.Scan.SetOwnerNotifications(repos.MemberLifecycle, s.Notification)
	}
	// A new task owner and the owners of tasks a move touches are told in the
	// app; the inbox and push show a task notice only to members who can read
	// one of its findings.
	if s.RemediationTask != nil && s.Notification != nil {
		s.RemediationTask.SetNotifier(s.Notification)
	}
	// Tasks from a query: the query runs as the creator; auto mode re-reads
	// the owner's membership and permissions on every run and tells them
	// of additions and suspensions.
	if s.RemediationTask != nil && s.Query != nil {
		s.RemediationTask.SetQueryTasks(repos.RemediationTask, s.Query, queryTaskOwners{
			workflowMemberReader{tenants: repos.Tenant, access: repos.AccessControl},
			workflowPermissionReader{roles: repos.Role},
		}, s.Notification)
		s.RemediationTask.SetModuleGuard(s.Module)
	}
	if s.ThreatResponse != nil && s.Module != nil {
		s.ThreatResponse.SetModuleGuard(s.Module)
	}

	// Scope entries: settings, the approval count and the widening notice to
	// every administrator (RFC-054 §7).
	if s.Scope != nil {
		s.Scope.SetEntryPolicy(s.Tenant, repos.MemberLifecycle, s.Notification)
	}

	// Scan window overrides notify every administrator in the app and on
	// the security-alert channel (RFC-067 §8).
	if s.ScanWindow != nil {
		var channels scanwindowapp.ChannelEnqueuer
		if s.Outbox != nil {
			channels = s.Outbox
		}
		s.ScanWindow.SetNotifications(repos.MemberLifecycle, s.Notification, channels)
	}
}

// InitEmailServices builds the e-mail service on the platform e-mail
// settings (admin console, Settings > E-mail). It always exists once those
// settings can be read; whether it can send is decided per message, so a
// change in the console applies without a restart.
func (s *Services) InitEmailServices(cfg *config.Config, log *logger.Logger) error {
	if s.PlatformEmail == nil {
		log.Warn("platform e-mail settings unavailable - email features will be disabled")
		return nil
	}
	s.Email = auth.NewEmailService(s.PlatformEmail.Sender(), cfg.SMTP, cfg.Brand.DisplayName(), log)
	s.Email.SetBranding(email.Branding{FooterText: cfg.Brand.EmailFooter, PoweredBy: cfg.Brand.ShowPoweredBy()})
	if !s.Email.IsConfigured() {
		log.Info("platform e-mail not configured yet: set it in the admin console (Settings > E-mail)")
	}
	// E-mail about people's own work: assignments, decisions, verdicts on a
	// fix, regressions. Who may open an item is asked again when it is sent.
	if s.workMailStore != nil && s.Participation != nil {
		s.WorkMail = workmail.NewService(s.workMailStore, s.Participation, s.Email, log)
		s.Vulnerability.SetWorkMail(s.WorkMail)
		if s.RemediationTask != nil {
			s.RemediationTask.SetWorkMail(s.WorkMail)
		}
	}
	if s.workMailStore != nil && s.aiCheckAs != nil {
		s.AICheckMails = aicheckapp.NewMails(s.aiCheckMails, s.workMailStore, *s.aiCheckAs, s.Email, log)
		s.AICheckMails.SetModuleGuard(s.Module) // nothing for organizations with ai_triage off
	}
	return s.guardPublicSignupMail(cfg, log)
}

// guardPublicSignupMail refuses to start a deployment that allows public
// sign-up (SIGNUP_MODE=domain or open) without working platform e-mail: every
// self-registered address must be verified, and an address that cannot be
// verified must never become an account that joins or is invited by domain.
// While running, the sign-up policy also closes public sign-up whenever the
// e-mail settings stop working (signup.Service.Effective).
func (s *Services) guardPublicSignupMail(cfg *config.Config, log *logger.Logger) error {
	if !cfg.Auth.PublicSignup() {
		return nil
	}
	if s.Email == nil || !s.Email.IsConfigured() {
		return fmt.Errorf("SIGNUP_MODE=%s needs the platform e-mail to verify sign-ups: set it with bootstrap-admin (BOOTSTRAP_SMTP_*) or start with SIGNUP_MODE=disabled, set it in the admin console (Settings > E-mail) and restart", cfg.Auth.SignupMode)
	}
	if s.Signup != nil {
		email := s.Email
		s.Signup.SetMailReady(email.IsConfigured)
		// Open sign-up in production needs a CAPTCHA (unless accepted
		// without one); the keys may come from the console at any time.
		if cfg.IsProduction() && cfg.Auth.SignupMode == config.SignupModeOpen &&
			cfg.Auth.SignupCaptcha != config.SignupCaptchaOffAccepted && s.PlatformCaptcha != nil {
			captcha := s.PlatformCaptcha
			s.Signup.SetCaptchaReady(func() bool {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				return captcha.Active(ctx)
			})
		}
	}
	log.Warn("public sign-up is allowed by this deployment's configuration", "signup_mode", cfg.Auth.SignupMode)
	return nil
}

// Note: SetEmailEnqueuer was removed. The previous implementation
// rebuilt s.Tenant with `tenant.NewTenantService(nil, nil, ...)`, which
// dropped the repo and the logger and would panic on any subsequent
// call. The actual wiring of the email enqueuer happens in main.go
// where it can also re-attach the permission and session services
// after the tenant service is reconstructed.

// initTemplateKeyring returns the keyring custom templates are signed with
// for sensors: from APP_TEMPLATE_SIGNING_KEY, else derived from
// APP_ENCRYPTION_KEY. nil (no key at all, development only): templates go
// unsigned and every sensor refuses them.
func initTemplateKeyring(cfg *config.Config, log *logger.Logger) *scannertemplate.Keyring {
	if k := cfg.Encryption.TemplateSigningKey; k != "" {
		raw, err := crypto.ParseKey(k, "")
		if err == nil {
			if kr, err := scannertemplate.NewKeyring(raw); err == nil {
				log.Info("custom template signing enabled", "key_source", "APP_TEMPLATE_SIGNING_KEY")
				return kr
			}
		}
		log.Error("APP_TEMPLATE_SIGNING_KEY is invalid; custom templates go unsigned and sensors refuse them")
		return nil
	}
	if cfg.Encryption.IsConfigured() {
		raw, err := crypto.ParseKey(cfg.Encryption.Key, cfg.Encryption.KeyFormat)
		if err == nil {
			if kr, err := scannertemplate.NewKeyringFromEncryptionKey(raw); err == nil {
				log.Info("custom template signing enabled", "key_source", "derived from APP_ENCRYPTION_KEY")
				return kr
			}
		}
	}
	log.Warn("no template signing key (APP_TEMPLATE_SIGNING_KEY / APP_ENCRYPTION_KEY); custom templates go unsigned and sensors refuse them")
	return nil
}

// initContentSigner returns the signer of content packs (RFC-061): from
// APP_CONTENT_SIGNING_KEY, else derived from APP_ENCRYPTION_KEY under the
// content label, a key family separate from template, job and sensor CA
// keys. nil (no key at all, development only): uploads are refused.
func initContentSigner(cfg *config.Config, log *logger.Logger) *contentpackdom.Signer {
	if k := cfg.Encryption.ContentSigningKey; k != "" {
		raw, err := crypto.ParseKey(k, "")
		if err == nil {
			if s, err := contentpackdom.NewSigner(raw); err == nil {
				log.Info("content pack signing enabled", "key_source", "APP_CONTENT_SIGNING_KEY")
				return s
			}
		}
		log.Error("APP_CONTENT_SIGNING_KEY is invalid; content pack uploads are refused")
		return nil
	}
	if cfg.Encryption.IsConfigured() {
		raw, err := crypto.ParseKey(cfg.Encryption.Key, cfg.Encryption.KeyFormat)
		if err == nil {
			if s, err := contentpackdom.NewSignerFromEncryptionKey(raw); err == nil {
				log.Info("content pack signing enabled", "key_source", "derived from APP_ENCRYPTION_KEY")
				return s
			}
		}
	}
	log.Warn("no content signing key (APP_CONTENT_SIGNING_KEY / APP_ENCRYPTION_KEY); content pack uploads are refused")
	return nil
}

// initIngestQueue builds the queue of CI results and file imports. Raw
// reports are sealed under a key derived per tenant from APP_ENCRYPTION_KEY
// (previous keys still open what they sealed).
func initIngestQueue(cfg *config.Config, repos *Repositories) (*ingestqueue.Queue, error) {
	if repos.IngestJob == nil || repos.IngestPayload == nil {
		return nil, nil
	}
	current, err := crypto.ParseKey(cfg.Encryption.Key, cfg.Encryption.KeyFormat)
	if err != nil {
		return nil, fmt.Errorf("ingest queue key: %w", err)
	}
	previous := make([][]byte, 0, len(cfg.Encryption.PreviousKeys))
	for i, k := range cfg.Encryption.PreviousKeys {
		b, perr := crypto.ParseKey(k, "")
		if perr != nil {
			return nil, fmt.Errorf("APP_ENCRYPTION_KEY_PREVIOUS entry %d: %w", i+1, perr)
		}
		previous = append(previous, b)
	}
	sealer, err := ingestpayload.NewSealer(current, previous...)
	if err != nil {
		return nil, err
	}
	q := ingestqueue.New(repos.IngestJob, repos.IngestPayload, sealer)
	repos.IngestJob.SetMaxRunningPerTenant(cfg.Ingest.MaxRunningPerTenant)
	return q, nil
}

// initEncryptor initializes the credentials encryptor.
func initEncryptor(cfg *config.Config, log *logger.Logger) (crypto.Encryptor, error) {
	if !cfg.Encryption.IsConfigured() {
		// Credentials are never stored in plaintext, in any environment. A
		// development checkout uses the published key in server/.env.example.
		return nil, fmt.Errorf("APP_ENCRYPTION_KEY is required (development: copy the key from server/.env.example; anywhere else: openssl rand -hex 32)")
	}

	current, err := crypto.NewCipherFromKey(cfg.Encryption.Key, cfg.Encryption.KeyFormat)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize credentials encryptor: %w", err)
	}
	if len(cfg.Encryption.PreviousKeys) == 0 {
		log.Info("credentials encryption enabled")
		return current, nil
	}

	// Key rotation in progress: encrypt with the new key, still decrypt
	// values written under the previous ones until cmd/rekey re-encrypts them.
	previous := make([]*crypto.Cipher, 0, len(cfg.Encryption.PreviousKeys))
	for i, k := range cfg.Encryption.PreviousKeys {
		c, perr := crypto.NewCipherFromKey(k, "")
		if perr != nil {
			return nil, fmt.Errorf("APP_ENCRYPTION_KEY_PREVIOUS entry %d: %w", i+1, perr)
		}
		previous = append(previous, c)
	}
	log.Warn("credentials encryption enabled with previous keys (rotation in progress); run cmd/rekey, then remove APP_ENCRYPTION_KEY_PREVIOUS",
		"previous_keys", len(previous))
	return crypto.NewKeyRing(current, previous...), nil
}

// NewJobClient creates a new job client for background processing.
func NewJobClient(cfg *config.Config, log *logger.Logger) (*jobs.Client, error) {
	redisAddr := fmt.Sprintf("%s:%d", cfg.Redis.Host, cfg.Redis.Port)
	redisTLS, err := redis.TLSConfig(&cfg.Redis)
	if err != nil {
		return nil, fmt.Errorf("failed to configure job client redis TLS: %w", err)
	}
	jobClientCfg := jobs.ClientConfig{
		RedisAddr:     redisAddr,
		RedisPassword: cfg.Redis.Password,
		RedisDB:       cfg.Redis.DB,
		RedisTLS:      redisTLS,
	}

	client, err := jobs.NewClient(jobClientCfg, log)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize job client: %w", err)
	}

	log.Info("job client initialized", "redis_addr", redisAddr)
	return client, nil
}

// NewJobWorker creates a new job worker for processing background jobs.
//
// Every argument except cfg and log is optional; a nil dependency only disables
// its own handler. In particular a nil emailService must NOT stop the worker
// from being built: the AI-triage handlers live on the same asynq server,
// their tasks are enqueued whether or not SMTP is on, and SMTP_ENABLED
// defaults to false. Returning early here (as this used to)
// left those queues with no consumer in a default deployment.
func NewJobWorker(cfg *config.Config, emailService *auth.EmailService, aiQueue *aitriage.QueueWorker, log *logger.Logger) (*jobs.Worker, error) {
	redisAddr := fmt.Sprintf("%s:%d", cfg.Redis.Host, cfg.Redis.Port)
	redisTLS, err := redis.TLSConfig(&cfg.Redis)
	if err != nil {
		return nil, fmt.Errorf("failed to configure job worker redis TLS: %w", err)
	}
	workerCfg := jobs.WorkerConfig{
		RedisAddr:     redisAddr,
		RedisPassword: cfg.Redis.Password,
		RedisDB:       cfg.Redis.DB,
		RedisTLS:      redisTLS,
		Concurrency:   5,
		AIConcurrency: 20,
	}

	// Build worker options
	var opts []jobs.WorkerOption
	if aiQueue != nil {
		// Tasks from before the queue: each puts its row into the queue.
		opts = append(opts, jobs.WithAITriageProcessor(aiQueue))
	}

	worker, err := jobs.NewWorker(workerCfg, emailService, log, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize job worker: %w", err)
	}

	log.Info("job worker initialized")
	return worker, nil
}

// logTokensOnPreviousPepper reports, at start-up during an encryption-key
// rotation, how many active tokens still verify only through
// APP_ENCRYPTION_KEY_PREVIOUS. They are re-hashed on their next use; the
// previous key can be removed once every count is zero (rekey -status).
func logTokensOnPreviousPepper(db *postgres.DB, keyPepperID, sensorPepperID string, log *logger.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	counts, err := postgres.TokensNotUnderPepper(ctx, db, postgres.TokenPepperIDs{
		APIKey: keyPepperID, SCIM: keyPepperID, Sensor: sensorPepperID,
	})
	if err != nil {
		log.Warn("could not count tokens still on the previous encryption key", "error", err)
		return
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	log.Warn("APP_ENCRYPTION_KEY_PREVIOUS is set; active tokens not yet re-hashed under the current key",
		"total", total, "api_keys", counts["api_keys"], "scim_tokens", counts["scim_tokens"],
		"sensors", counts["sensors"], "sensor_api_keys", counts["sensor_api_keys"])
}

// connectorScansIfEnabled is the Tenable.sc connector as the scan service's
// connector, or nil while integrationdom.TenableConnectorEnabled is off.
func connectorScansIfEnabled(c *tenablesc.Service) scan.ConnectorScans {
	if !integrationdom.TenableConnectorEnabled || c == nil {
		return nil
	}
	return c
}

// redisVerifyLimiter counts tenant domain-verification checks in Redis, and
// in-process when Redis fails (never unlimited).
type redisVerifyLimiter struct {
	rl       *redis.RateLimiter
	fallback *domainverify.WindowLimiter
}

func (l *redisVerifyLimiter) Allow(ctx context.Context, tenantID shared.ID) (bool, error) {
	res, err := l.rl.Allow(ctx, "tenant:"+tenantID.String())
	if err != nil || res == nil {
		return l.fallback.Allow(ctx, tenantID)
	}
	return res.Allowed, nil
}

// redisPersonLimiter counts what one person does in Redis, and in-process when
// there is no Redis or it fails (never unlimited).
type redisPersonLimiter struct {
	rl       *redis.RateLimiter
	fallback *domainverify.WindowLimiter
}

func newPersonLimiter(client *redis.Client, name string, limit int, window time.Duration, log *logger.Logger) *redisPersonLimiter {
	l := &redisPersonLimiter{fallback: domainverify.NewWindowLimiter(limit, window)}
	if client != nil {
		if rl, err := redis.NewRateLimiter(client, name, limit, window, log); err == nil {
			l.rl = rl
		}
	}
	return l
}

func (l *redisPersonLimiter) Allow(ctx context.Context, userID shared.ID) (bool, error) {
	if l.rl != nil {
		if res, err := l.rl.Allow(ctx, "user:"+userID.String()); err == nil && res != nil {
			return res.Allowed, nil
		}
	}
	return l.fallback.Allow(ctx, userID)
}

// easmRecheck is the default re-check window of the EASM sweeps for an
// interval: half an hour short of it, so the hourly controller tick re-queries
// a name once per interval (research/22 P0-11).
func easmRecheck(interval time.Duration) time.Duration {
	if interval <= time.Hour {
		return interval * 5 / 6
	}
	return interval - 30*time.Minute
}

// pentestPolicyReader reads the organization's pentest settings for the
// pentest service.
type pentestPolicyReader struct{ tenants *tenantapp.TenantService }

func (r pentestPolicyReader) RequireAuthorizationBeforeStart(ctx context.Context, tenantID shared.ID) (bool, error) {
	ps, err := r.tenants.GetPentestSettings(ctx, tenantID.String())
	if err != nil {
		return false, err
	}
	return ps.RequireAuthorizationBeforeStart, nil
}

// trackerTLPLimit reads the organization's TLP limit for trackers (pentest
// settings) for the outbound ticket gate.
type trackerTLPLimit struct{ tenants *tenantapp.TenantService }

func (r trackerTLPLimit) TrackerMaxTLP(ctx context.Context, tenantID shared.ID) (string, error) {
	ps, err := r.tenants.GetPentestSettings(ctx, tenantID.String())
	if err != nil {
		return "", err
	}
	return ps.TicketMaxTLP, nil
}

// pentestJiraTicketing adapts the Jira sync service to the pentest
// campaign's ticket links and finding tickets.
type pentestJiraTicketing struct{ svc *jira.SyncService }

func (a pentestJiraTicketing) JiraSiteURL(ctx context.Context, tenantID shared.ID) (string, error) {
	return a.svc.SiteURL(ctx, tenantID)
}

func (a pentestJiraTicketing) SearchJiraIssues(ctx context.Context, tenantID shared.ID, query string) ([]compliance.TicketIssue, error) {
	refs, err := a.svc.SearchIssues(ctx, tenantID, query)
	if err != nil {
		return nil, err
	}
	out := make([]compliance.TicketIssue, len(refs))
	for i, r := range refs {
		out[i] = compliance.TicketIssue{Key: r.Key, Summary: r.Summary, Type: r.Type, Status: r.Status, URL: r.URL}
	}
	return out, nil
}

func (a pentestJiraTicketing) CreateFindingTicket(ctx context.Context, tenantID, findingID shared.ID, projectKey, parentKey string) (string, error) {
	// The campaign route: the lead's action (route gate), for the
	// campaign's own findings.
	info, err := a.svc.CreateTicketFromFinding(ctx, jira.CreateTicketInput{
		TenantID: tenantID.String(), FindingID: findingID.String(), ProjectKey: projectKey, ParentKey: parentKey,
		Route: ticketing.RouteCampaign,
	})
	if err != nil {
		return "", err
	}
	return info.TicketURL, nil
}

// SharedSensorsAllowed is the shared sensor access policy (RFC-100 §5) of
// the scan policy service, read when called: the service is wired after the
// scan services that hold this method. Without it every organization is
// refused.
func (s *Services) SharedSensorsAllowed(ctx context.Context, tenantID shared.ID) (bool, string) {
	if s == nil || s.ScanPolicy == nil {
		return false, scanpolicy.ReasonSharedSensorsUnavailable
	}
	return s.ScanPolicy.SharedSensorsAllowed(ctx, tenantID)
}

// SharedSensorsEgress is the egress addresses the instance administrator
// published for shared sensors (RFC-100 §9): the global list first, then
// each region, sorted. Nothing without the scan policy service.
func (s *Services) SharedSensorsEgress(ctx context.Context) ([]sensorapp.PlatformEgress, error) {
	if s == nil || s.ScanPolicy == nil {
		return nil, nil
	}
	v, _, err := s.ScanPolicy.SharedSensorsEgress(ctx)
	if err != nil {
		return nil, err
	}
	return sensorapp.EgressFromLists(v.Global, v.Regions), nil
}

// proxyScannerPlatformEgress is the shared sensors' published egress for an
// organization that may use shared sensors; nothing otherwise.
func (s *Services) proxyScannerPlatformEgress(ctx context.Context, tenantID shared.ID) ([]proxypoolapp.PlatformEgress, error) {
	if ok, _ := s.SharedSensorsAllowed(ctx, tenantID); !ok {
		return nil, nil
	}
	eg, err := s.SharedSensorsEgress(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]proxypoolapp.PlatformEgress, 0, len(eg))
	for _, e := range eg {
		out = append(out, proxypoolapp.PlatformEgress{Region: e.Region, Addresses: e.Addresses})
	}
	return out, nil
}

// learnComponentReleases makes the first-party component releases of the
// verified release feed the effective latest versions (internal/versions):
// install snippets, "update available" and the SDK status follow a sensor or
// SDK release without an API release (docs/rfcs/RFC-037 §12). A nil feed
// forgets them (the built-in versions apply).
func learnComponentReleases(f *releasefeed.Feed) {
	cs := f.ComponentVersions()
	learned := make(map[string]versions.Learned, len(cs))
	for k, c := range cs {
		learned[k] = versions.Learned{Version: c.Version, Digest: c.Digest}
	}
	versions.SetLearned(learned)
}

// assetRiskGovernor adapts the finding package's risk governance to the asset
// service's decision hook (the two packages do not import each other).
type assetRiskGovernor struct{ g *finding.AssetRiskGovernance }

func (a assetRiskGovernor) GovernRisk(ctx context.Context, in asset.RiskGovernInput) (asset.RiskGovernOutcome, error) {
	out, err := a.g.Govern(ctx, finding.GovernInput{
		TenantID: in.TenantID, AssetID: in.AssetID, Before: in.Before, After: in.After,
		Actor: in.Actor, CanApprove: in.CanApprove, Reason: in.Reason, Audit: in.Audit,
	})
	return asset.RiskGovernOutcome{Held: out.Held}, err
}

// rolePermissionSource reads a user's effective permissions straight from the
// role tables (direct roles and active, unexpired team bindings), skipping the
// permission cache.
type rolePermissionSource struct{ roles role.Repository }

func (r rolePermissionSource) GetPermissionsWithFallback(ctx context.Context, tenantID, userID string) ([]string, error) {
	tid, err := role.ParseID(tenantID)
	if err != nil {
		return nil, err
	}
	uid, err := role.ParseID(userID)
	if err != nil {
		return nil, err
	}
	return r.roles.GetUserPermissions(ctx, tid, uid)
}

// samlTestRedisStore keeps SAML sign-in test records in Redis, so a test
// started on one replica finishes on any other.
type samlTestRedisStore struct{ c *redis.Client }

func (s samlTestRedisStore) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return s.c.Set(ctx, key, value, ttl)
}

func (s samlTestRedisStore) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := s.c.Get(ctx, key)
	if errors.Is(err, redis.ErrKeyNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func (s samlTestRedisStore) GetDel(ctx context.Context, key string) (string, bool, error) {
	return s.c.GetDel(ctx, key)
}

// minSensorVersion is the oldest supported release of a sensor product; ""
// for a product the platform has no release line for.
func minSensorVersion(product string) string {
	for _, p := range versions.Products() {
		if p.ID == product {
			return p.Min
		}
	}
	return ""
}
