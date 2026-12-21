// Package threatresponse turns a threat alert's findings into remediation
// work: "Start response" (docs/architecture/emerging-threat-alerts.md,
// "Start response").
//
// The plan splits the alert's open findings by the primary owner of their
// asset (the owner team, else the owner person, else "No owner"). Two or
// more owners, or any P0 finding, make a remediation campaign with one task
// per owner; one owner makes a single task with no campaign. A campaign
// holds tasks, never findings; a finding stays in at most one task, so the
// findings already in a task are left out and listed. The campaign's due
// date caps every task's deadline (the task service derives it).
//
// Authorization: the route needs findings:remediation:write (the gate of
// creating a remediation campaign or task) and findings:vulnerabilities:read.
// The alert and its findings are read in the caller's data scope, and the
// campaign and task services apply the same scope checks as a manual
// create. Every start is audited and an alert has at most one response, so
// a second start shows the existing one. Later matches of the alert join
// their owner's task only when the person who started the response sees
// every asset of the organization (the platform adds them, unscoped).
package threatresponse

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AlertReader reads an alert in the viewer's scope (*threatalert app Service).
type AlertReader interface {
	Get(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, id shared.ID) (*threatalert.Detail, error)
}

// TaskCreator creates remediation tasks (*remediation.TaskService).
type TaskCreator interface {
	CreateTask(ctx context.Context, in remediationapp.CreateTaskInput, actx auditapp.AuditContext) (*remediationdom.Task, error)
}

// CampaignCreator creates remediation campaigns
// (*exposure.RemediationCampaignService).
type CampaignCreator interface {
	CreateCampaign(ctx context.Context, input exposure.CreateRemediationCampaignInput, actx auditapp.AuditContext) (*exposure.CampaignView, error)
	UpdateCampaignStatus(ctx context.Context, tenantID, campaignID, newStatus string, expectedVersion *int, actx auditapp.AuditContext) (*exposure.CampaignView, error)
	GetCampaign(ctx context.Context, tenantID, campaignID string) (*exposure.CampaignView, error)
	DeleteCampaign(ctx context.Context, tenantID, campaignID string, actx auditapp.AuditContext) error
}

// TaskJoiner adds later matches to a response task as the platform
// (*postgres.RemediationSuggestionRepository).
type TaskJoiner interface {
	JoinResponseTask(ctx context.Context, tenantID, actionID, taskID shared.ID, findingIDs []shared.ID) (int, error)
}

// ModuleGuard reports the modules a tenant has off (*module.ModuleService).
type ModuleGuard interface {
	TenantDisabledModules(ctx context.Context, tenantID string) map[string]bool
}

// AuditLogger writes audit events (*audit.AuditService).
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Service plans and starts responses.
type Service struct {
	alerts    AlertReader
	store     threatalert.ResponseStore
	tasks     TaskCreator
	campaigns CampaignCreator
	joiner    TaskJoiner
	modules   ModuleGuard
	audit     AuditLogger
	logger    *logger.Logger
	now       func() time.Time
}

// NewService creates the service. joiner, modules and audit may be nil
// (no auto-join, every module on, no audit trail: tests).
func NewService(alerts AlertReader, store threatalert.ResponseStore, tasks TaskCreator, campaigns CampaignCreator, log *logger.Logger) *Service {
	return &Service{alerts: alerts, store: store, tasks: tasks, campaigns: campaigns,
		logger: log.With("service", "threat_alert_response"), now: time.Now}
}

// SetJoiner wires the auto-join of later matches.
func (s *Service) SetJoiner(j TaskJoiner) { s.joiner = j }

// SetModuleGuard skips tenants with the remediation module off.
func (s *Service) SetModuleGuard(g ModuleGuard) { s.modules = g }

// SetAuditLogger wires the audit trail.
func (s *Service) SetAuditLogger(a AuditLogger) { s.audit = a }

// Owner kinds of a planned task.
const (
	OwnerGroup = "group"
	OwnerUser  = "user"
	OwnerNone  = "none"
)

// DefaultDueDays is the due date of a response whose findings carry no
// deadline: 14 days for a known exploited vulnerability, else 30.
const (
	DefaultDueDaysKEV = 14
	DefaultDueDays    = 30
)

// PlannedTask is one task a start creates: one owner and its findings.
type PlannedTask struct {
	OwnerKind  string      `json:"owner_kind" enums:"group,user,none"`
	OwnerID    *shared.ID  `json:"owner_id,omitempty"`
	OwnerName  string      `json:"owner_name"`
	Title      string      `json:"title"`
	FindingIDs []shared.ID `json:"-"`
	Findings   int         `json:"findings"`
	// SLADeadline is the earliest deadline of the task's findings; the
	// task's deadline is the earlier of it and the due date.
	SLADeadline *time.Time `json:"sla_deadline,omitempty"`
}

// SkippedFinding is a finding left out because another task holds it.
type SkippedFinding struct {
	FindingID shared.ID  `json:"finding_id"`
	AssetName string     `json:"asset_name"`
	TaskID    *shared.ID `json:"task_id,omitempty"`
}

// Existing is the response an alert already has.
type Existing struct {
	Mode         threatalert.ResponseMode `json:"mode"`
	CampaignID   *shared.ID               `json:"campaign_id,omitempty"`
	CampaignName string                   `json:"campaign_name,omitempty"`
	TaskID       *shared.ID               `json:"task_id,omitempty"`
	CreatedAt    time.Time                `json:"created_at"`
}

// Plan is what a start would do, or the response that exists.
type Plan struct {
	Mode         threatalert.ResponseMode `json:"mode" enums:"campaign,task"`
	CampaignName string                   `json:"campaign_name,omitempty"`
	DueDate      string                   `json:"due_date"`
	Tasks        []PlannedTask            `json:"tasks"`
	Skipped      []SkippedFinding         `json:"skipped"`
	HasP0        bool                     `json:"has_p0"`
	// AutoJoin: later matches will join their owner's task (the caller
	// sees every asset of the organization).
	AutoJoin bool      `json:"auto_join"`
	Existing *Existing `json:"existing,omitempty"`
}

// TaskFailure is a planned task that could not be created.
type TaskFailure struct {
	OwnerName string `json:"owner_name"`
	Findings  int    `json:"findings"`
	Reason    string `json:"reason"`
}

// CreatedTask is a task a start created.
type CreatedTask struct {
	ID        shared.ID `json:"id"`
	Title     string    `json:"title"`
	OwnerName string    `json:"owner_name"`
	Findings  int       `json:"findings"`
}

// Result is what a start did.
type Result struct {
	Mode         threatalert.ResponseMode `json:"mode"`
	CampaignID   *shared.ID               `json:"campaign_id,omitempty"`
	CampaignName string                   `json:"campaign_name,omitempty"`
	Tasks        []CreatedTask            `json:"tasks"`
	Failed       []TaskFailure            `json:"failed"`
	Skipped      []SkippedFinding         `json:"skipped"`
	AutoJoin     bool                     `json:"auto_join"`
	// AlreadyExisted: the alert had a response; nothing was created.
	AlreadyExisted bool      `json:"already_existed"`
	Existing       *Existing `json:"existing,omitempty"`
}

// ErrRemediationOff: the remediation module is off for the organization.
var ErrRemediationOff = fmt.Errorf("%w: remediation is turned off for this organization", shared.ErrForbidden)

// Preview returns the plan of a start, or the existing response.
func (s *Service) Preview(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, alertID shared.ID) (*Plan, error) {
	if s.moduleOff(ctx, tenantID) {
		return nil, ErrRemediationOff
	}
	d, err := s.alerts.Get(ctx, tenantID, scope, alertID)
	if err != nil {
		return nil, err
	}
	if ex, err := s.existing(ctx, tenantID, alertID); err != nil {
		return nil, err
	} else if ex != nil {
		return &Plan{Mode: ex.Mode, Existing: ex, Tasks: []PlannedTask{}, Skipped: []SkippedFinding{}}, nil
	}
	p, err := s.plan(ctx, tenantID, scope, d)
	if err != nil {
		return nil, err
	}
	p.AutoJoin = !scope.Restricted()
	return p, nil
}

func (s *Service) existing(ctx context.Context, tenantID, alertID shared.ID) (*Existing, error) {
	r, err := s.store.GetResponse(ctx, tenantID, alertID)
	if errors.Is(err, threatalert.ErrResponseNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !r.Live() {
		return nil, nil
	}
	ex := &Existing{Mode: r.Mode, CampaignID: r.CampaignID, TaskID: r.FirstTaskID, CreatedAt: r.CreatedAt}
	if r.CampaignID != nil && s.campaigns != nil {
		// The name only when the caller may see the campaign.
		if v, err := s.campaigns.GetCampaign(ctx, tenantID.String(), r.CampaignID.String()); err == nil && v != nil {
			ex.CampaignName = v.Campaign.Name()
		}
	}
	return ex, nil
}

func (s *Service) plan(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, d *threatalert.Detail) (*Plan, error) {
	var ids []shared.ID
	seen := map[shared.ID]bool{}
	for _, a := range d.Assets {
		if a.FindingID == nil || seen[*a.FindingID] || a.TaskID != nil {
			continue
		}
		seen[*a.FindingID] = true
		ids = append(ids, *a.FindingID)
		if len(ids) == threatalert.MaxResponseFindings {
			break
		}
	}
	facts, err := s.store.ResponseFindings(ctx, tenantID, scope, ids)
	if err != nil {
		return nil, err
	}
	return BuildPlan(d, facts, s.now()), nil
}

// BuildPlan splits the alert's free findings by owner. d.Assets are the
// assets the viewer sees; facts describe their free findings.
func BuildPlan(d *threatalert.Detail, facts []threatalert.ResponseFinding, now time.Time) *Plan {
	p := &Plan{Tasks: []PlannedTask{}, Skipped: []SkippedFinding{}}
	skipped := map[shared.ID]bool{}
	for _, a := range d.Assets {
		if a.FindingID == nil || a.TaskID == nil || skipped[*a.FindingID] {
			continue
		}
		skipped[*a.FindingID] = true
		p.Skipped = append(p.Skipped, SkippedFinding{FindingID: *a.FindingID, AssetName: a.Name, TaskID: a.TaskID})
	}
	buckets := map[string]*PlannedTask{}
	var earliest *time.Time
	for _, f := range facts {
		if f.Pentest || vulnerability.FindingStatus(f.Status).IsClosed() {
			continue
		}
		if strings.EqualFold(f.PriorityClass, "P0") {
			p.HasP0 = true
		}
		key, kind, id, name := ownerOf(f)
		b := buckets[key]
		if b == nil {
			b = &PlannedTask{OwnerKind: kind, OwnerID: id, OwnerName: name}
			buckets[key] = b
		}
		b.FindingIDs = append(b.FindingIDs, f.FindingID)
		b.Findings++
		if f.SLADeadline != nil {
			if b.SLADeadline == nil || f.SLADeadline.Before(*b.SLADeadline) {
				t := *f.SLADeadline
				b.SLADeadline = &t
			}
			if earliest == nil || f.SLADeadline.Before(*earliest) {
				t := *f.SLADeadline
				earliest = &t
			}
		}
	}
	for _, b := range buckets {
		b.Title = taskTitle(d.Alert.VulnID, b.OwnerKind, b.OwnerName)
		p.Tasks = append(p.Tasks, *b)
	}
	sort.SliceStable(p.Tasks, func(i, j int) bool {
		a, b := p.Tasks[i], p.Tasks[j]
		if (a.OwnerKind == OwnerNone) != (b.OwnerKind == OwnerNone) {
			return b.OwnerKind == OwnerNone
		}
		if a.Findings != b.Findings {
			return a.Findings > b.Findings
		}
		return a.OwnerName < b.OwnerName
	})
	p.Mode = threatalert.ResponseModeTask
	if len(p.Tasks) >= 2 || p.HasP0 {
		p.Mode = threatalert.ResponseModeCampaign
		p.CampaignName = campaignName(d.Alert.VulnID)
	}
	p.DueDate = defaultDue(d.Alert.InKEV, earliest, now).Format(time.DateOnly)
	return p
}

// ownerOf is the bucket of a finding: its asset's owner team, else owner
// person, else no owner.
func ownerOf(f threatalert.ResponseFinding) (key, kind string, id *shared.ID, name string) {
	switch {
	case f.OwnerGroupID != nil:
		return "g/" + f.OwnerGroupID.String(), OwnerGroup, f.OwnerGroupID, f.OwnerGroupName
	case f.OwnerUserID != nil:
		return "u/" + f.OwnerUserID.String(), OwnerUser, f.OwnerUserID, f.OwnerUserName
	default:
		return "none", OwnerNone, nil, ""
	}
}

func ownerKey(user, group *shared.ID) string {
	switch {
	case group != nil:
		return "g/" + group.String()
	case user != nil:
		return "u/" + user.String()
	default:
		return "none"
	}
}

// taskTitle names a task after the vulnerability and its owner. Stored
// text, so English.
func taskTitle(vulnID, kind, owner string) string {
	if kind == OwnerNone || strings.TrimSpace(owner) == "" {
		owner = "No owner"
	}
	t := vulnID + ": " + owner
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200])
	}
	return t
}

func campaignName(vulnID string) string { return vulnID + " response" }

// defaultDue is the earliest finding deadline (never before today), else
// 14 days for a known exploited vulnerability, 30 otherwise.
func defaultDue(kev bool, earliest *time.Time, now time.Time) time.Time {
	today := now.UTC().Truncate(24 * time.Hour)
	if earliest != nil {
		d := earliest.UTC().Truncate(24 * time.Hour)
		if d.Before(today) {
			return today
		}
		return d
	}
	if kev {
		return today.AddDate(0, 0, DefaultDueDaysKEV)
	}
	return today.AddDate(0, 0, DefaultDueDays)
}

// parseDue reads a YYYY-MM-DD due date: today or later.
func parseDue(raw string, now time.Time) (time.Time, error) {
	d, err := time.Parse(time.DateOnly, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: due_date must be a date (YYYY-MM-DD)", shared.ErrValidation)
	}
	if d.Before(now.UTC().Truncate(24 * time.Hour)) {
		return time.Time{}, threatalert.ErrResponseDueInPast
	}
	return d, nil
}

// StartInput starts a response.
type StartInput struct {
	TenantID shared.ID
	Scope    *shared.DataScope
	AlertID  shared.ID
	ActorID  shared.ID
	// DueDate (YYYY-MM-DD) replaces the suggested due date.
	DueDate string
	// CanExtendOwnerAccess: the caller holds findings:assign, so an owner
	// who cannot see a finding of their task may be given it (the person
	// confirmed the owners by confirming the preview).
	CanExtendOwnerAccess bool
}

// Start creates the response: a campaign with one task per owner, or one
// task. A second start returns the existing response.
func (s *Service) Start(ctx context.Context, in StartInput, actx auditapp.AuditContext) (*Result, error) {
	if s.moduleOff(ctx, in.TenantID) {
		return nil, ErrRemediationOff
	}
	d, err := s.alerts.Get(ctx, in.TenantID, in.Scope, in.AlertID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var due *time.Time
	if strings.TrimSpace(in.DueDate) != "" {
		v, err := parseDue(in.DueDate, now)
		if err != nil {
			return nil, err
		}
		due = &v
	}
	if ex, err := s.existing(ctx, in.TenantID, in.AlertID); err != nil {
		return nil, err
	} else if ex != nil {
		return existingResult(ex), nil
	}
	actor := in.ActorID
	ok, err := s.store.ClaimResponse(ctx, in.TenantID, in.AlertID, &actor, now.Add(-threatalert.ResponseClaimTTL))
	if err != nil {
		return nil, err
	}
	if !ok {
		if ex, err := s.existing(ctx, in.TenantID, in.AlertID); err == nil && ex != nil {
			return existingResult(ex), nil
		}
		return nil, threatalert.ErrResponseStarting
	}
	res, resp, err := s.create(ctx, in, d, due, actx)
	if err != nil {
		if rerr := s.store.ReleaseResponse(ctx, in.TenantID, in.AlertID); rerr != nil {
			s.logger.Warn("release response claim", "error", logger.SanitizeError(rerr))
		}
		return nil, err
	}
	if err := s.store.CompleteResponse(ctx, *resp); err != nil {
		return nil, err
	}
	s.auditStart(ctx, actx, d, res)
	return res, nil
}

func existingResult(ex *Existing) *Result {
	return &Result{Mode: ex.Mode, CampaignID: ex.CampaignID, CampaignName: ex.CampaignName, AlreadyExisted: true,
		Existing: ex, Tasks: []CreatedTask{}, Failed: []TaskFailure{}, Skipped: []SkippedFinding{}}
}

// create makes the campaign (when the plan asks for one) and the tasks.
func (s *Service) create(ctx context.Context, in StartInput, d *threatalert.Detail, due *time.Time, actx auditapp.AuditContext) (*Result, *threatalert.Response, error) {
	p, err := s.plan(ctx, in.TenantID, in.Scope, d)
	if err != nil {
		return nil, nil, err
	}
	if len(p.Tasks) == 0 {
		return nil, nil, threatalert.ErrResponseNothingToPlan
	}
	if due == nil {
		v, _ := time.Parse(time.DateOnly, p.DueDate)
		due = &v
	}
	autoJoin := !in.Scope.Restricted()
	res := &Result{Mode: p.Mode, Tasks: []CreatedTask{}, Failed: []TaskFailure{}, Skipped: p.Skipped, AutoJoin: autoJoin}
	resp := &threatalert.Response{TenantID: in.TenantID, AlertID: in.AlertID, Mode: p.Mode, AutoJoin: autoJoin}
	// The last second of the due day, the cap a campaign's due date puts
	// on its tasks.
	dueEnd := remediationdom.DueDayEnd(*due).Add(-time.Second)
	resp.DueAt = &dueEnd

	if p.Mode == threatalert.ResponseModeCampaign {
		v, err := s.campaigns.CreateCampaign(ctx, exposure.CreateRemediationCampaignInput{
			TenantID: in.TenantID.String(), Name: p.CampaignName,
			Description: campaignDescription(d),
			Priority:    string(campaignPriority(d, p)),
			DueDate:     due.Format(time.DateOnly),
			Tags:        []string{"emergency", "threat-alert"},
			ActorID:     in.ActorID.String(),
		}, actx)
		if err != nil {
			return nil, nil, err
		}
		id := v.Campaign.ID()
		res.CampaignID, res.CampaignName, resp.CampaignID = &id, v.Campaign.Name(), &id
		ver := v.Campaign.Version()
		if _, err := s.campaigns.UpdateCampaignStatus(ctx, in.TenantID.String(), id.String(),
			string(remediationdom.CampaignStatusActive), &ver, actx); err != nil {
			s.logger.Warn("activate response campaign", "error", logger.SanitizeError(err))
		}
	}

	var firstErr error
	for _, t := range p.Tasks {
		ti := remediationapp.CreateTaskInput{
			TenantID: in.TenantID, ActorID: &in.ActorID, Title: t.Title,
			Description: taskDescription(d), FindingIDs: t.FindingIDs,
			ActionID: resp.ActionID, CampaignID: resp.CampaignID,
			Conflicts:            remediationdom.ConflictResolution{Skip: true},
			CanExtendOwnerAccess: in.CanExtendOwnerAccess, ConfirmOwnerAccess: true,
		}
		setOwner(&ti, t)
		if p.Mode == threatalert.ResponseModeTask {
			ti.Deadline = &dueEnd
		}
		task, err := s.tasks.CreateTask(ctx, ti, actx)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			res.Failed = append(res.Failed, TaskFailure{OwnerName: displayOwner(t), Findings: t.Findings, Reason: publicReason(err)})
			continue
		}
		if resp.ActionID == nil {
			aid, tid := task.ActionID, task.ID
			resp.ActionID, resp.FirstTaskID = &aid, &tid
		}
		res.Tasks = append(res.Tasks, CreatedTask{ID: task.ID, Title: task.Title, OwnerName: displayOwner(t), Findings: t.Findings})
	}
	if len(res.Tasks) == 0 {
		if resp.CampaignID != nil {
			if err := s.campaigns.DeleteCampaign(ctx, in.TenantID.String(), resp.CampaignID.String(), actx); err != nil {
				s.logger.Warn("remove empty response campaign", "error", logger.SanitizeError(err))
			}
		}
		return nil, nil, firstErr
	}
	return res, resp, nil
}

func setOwner(ti *remediationapp.CreateTaskInput, t PlannedTask) {
	switch t.OwnerKind {
	case OwnerGroup:
		ti.AssigneeGroupID = t.OwnerID
	case OwnerUser:
		ti.AssigneeUserID = t.OwnerID
	}
}

func displayOwner(t PlannedTask) string {
	if t.OwnerKind == OwnerNone {
		return ""
	}
	return t.OwnerName
}

// publicReason is the message of a domain error, without internals.
func publicReason(err error) string {
	var oa *remediationapp.OwnerAccessError
	if errors.As(err, &oa) {
		return "the owner cannot see some of these findings"
	}
	for _, e := range []error{shared.ErrValidation, shared.ErrConflict, shared.ErrForbidden, shared.ErrNotFound} {
		if errors.Is(err, e) {
			return err.Error()
		}
	}
	return "internal error"
}

func campaignPriority(d *threatalert.Detail, p *Plan) remediationdom.CampaignPriority {
	if p.HasP0 || d.Alert.InKEV {
		return remediationdom.CampaignPriorityCritical
	}
	return remediationdom.CampaignPriorityHigh
}

func campaignDescription(d *threatalert.Detail) string {
	desc := "Response to the threat alert for " + d.Alert.VulnID + "."
	if d.Alert.InKEV {
		desc += " Known exploited."
	}
	return desc
}

func taskDescription(d *threatalert.Detail) string {
	return "Fix " + d.Alert.VulnID + " on the listed assets. Made from its threat alert."
}

func (s *Service) auditStart(ctx context.Context, actx auditapp.AuditContext, d *threatalert.Detail, res *Result) {
	if s.audit == nil {
		return
	}
	actx.TenantID = d.Alert.TenantID.String()
	findings := 0
	for _, t := range res.Tasks {
		findings += t.Findings
	}
	cve := d.Alert.VulnID // a public CVE name, not an internal id
	ev := auditapp.NewSuccessEvent(auditdom.ActionEmergingThreatResponseStarted, auditdom.ResourceTypeEmergingThreat, d.Alert.ID.String()).
		WithResourceName(d.Alert.VulnID).
		WithMessage(fmt.Sprintf("Response started for %s: %d task(s), %d finding(s)", cve, len(res.Tasks), findings)).
		WithMetadata("mode", string(res.Mode)).
		WithMetadata("tasks", len(res.Tasks)).
		WithMetadata("findings", findings).
		WithMetadata("failed", len(res.Failed)).
		WithMetadata("skipped", len(res.Skipped)).
		WithMetadata("auto_join", res.AutoJoin)
	if res.CampaignID != nil {
		ev = ev.WithMetadata("campaign_id", res.CampaignID.String())
	}
	if err := s.audit.LogEvent(ctx, actx, ev); err != nil {
		s.logger.Warn("response audit not written", "error", logger.SanitizeError(err))
	}
}

func (s *Service) moduleOff(ctx context.Context, tenantID shared.ID) bool {
	return s.modules != nil && s.modules.TenantDisabledModules(ctx, tenantID.String())[moduledom.ModuleRemediation]
}

// autoJoinBatch bounds the responses one pass visits.
const autoJoinBatch = 50

// AutoJoin adds the later matches of each response with auto-join on to
// their owner's task, as the platform: a new owner gets a new task in the
// response's campaign (or under its action, for a task response). Returns
// how many findings joined.
func (s *Service) AutoJoin(ctx context.Context) (int, error) {
	if s.joiner == nil {
		return 0, nil
	}
	due, err := s.store.DueAutoJoins(ctx, autoJoinBatch)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, r := range due {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		n, err := s.autoJoinOne(ctx, r)
		if err != nil {
			s.logger.Warn("response auto-join", "tenant_id", r.TenantID.String(), "alert_id", r.AlertID.String(), "error", logger.SanitizeError(err))
		}
		total += n
		if err := s.store.MarkJoined(ctx, r.TenantID, r.AlertID, s.now()); err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *Service) autoJoinOne(ctx context.Context, r threatalert.Response) (int, error) {
	if r.ActionID == nil || s.moduleOff(ctx, r.TenantID) {
		return 0, nil
	}
	if s.modules != nil && s.modules.TenantDisabledModules(ctx, r.TenantID.String())[moduledom.ModuleThreatIntel] {
		return 0, nil
	}
	ids, err := s.store.UnclaimedAlertFindings(ctx, r.TenantID, r.AlertID, threatalert.MaxResponseFindings)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	facts, err := s.store.ResponseFindings(ctx, r.TenantID, nil, ids) // system work
	if err != nil {
		return 0, err
	}
	tasks, err := s.store.LiveResponseTasks(ctx, r.TenantID, *r.ActionID)
	if err != nil {
		return 0, err
	}
	byOwner := map[string]shared.ID{}
	for _, t := range tasks {
		k := ownerKey(t.AssigneeUserID, t.AssigneeGroupID)
		if _, ok := byOwner[k]; !ok {
			byOwner[k] = t.ID
		}
	}
	d := &threatalert.Detail{Alert: threatalert.Alert{ID: r.AlertID, TenantID: r.TenantID, VulnID: s.vulnID(ctx, r)}}
	p := BuildPlan(d, facts, s.now())
	joined := 0
	for _, t := range p.Tasks {
		if taskID, ok := byOwner[ownerKey(ownerUser(t), ownerGroup(t))]; ok {
			n, err := s.joiner.JoinResponseTask(ctx, r.TenantID, *r.ActionID, taskID, t.FindingIDs)
			if err != nil {
				return joined, err
			}
			joined += n
			continue
		}
		if d.Alert.VulnID == "" {
			continue // no title without the alert
		}
		ti := remediationapp.CreateTaskInput{
			TenantID: r.TenantID, Title: t.Title, Description: taskDescription(d), FindingIDs: t.FindingIDs,
			ActionID: r.ActionID, Conflicts: remediationdom.ConflictResolution{Skip: true},
		}
		if r.Mode == threatalert.ResponseModeCampaign {
			ti.CampaignID = r.CampaignID
		} else {
			ti.Deadline = r.DueAt
		}
		setOwner(&ti, t)
		// The platform acts: no owner access is extended without a person.
		if _, err := s.tasks.CreateTask(ctx, ti, auditapp.AuditContext{TenantID: r.TenantID.String()}); err != nil {
			s.logger.Info("response auto-join: new owner task not created", "alert_id", r.AlertID.String(), "error", logger.SanitizeError(err))
			continue
		}
		joined += t.Findings
	}
	return joined, nil
}

// vulnID reads the alert's vulnerability id, unscoped (the platform acts).
func (s *Service) vulnID(ctx context.Context, r threatalert.Response) string {
	d, err := s.alerts.Get(ctx, r.TenantID, nil, r.AlertID)
	if err != nil || d == nil {
		return ""
	}
	return d.Alert.VulnID
}

func ownerUser(t PlannedTask) *shared.ID {
	if t.OwnerKind == OwnerUser {
		return t.OwnerID
	}
	return nil
}

func ownerGroup(t PlannedTask) *shared.ID {
	if t.OwnerKind == OwnerGroup {
		return t.OwnerID
	}
	return nil
}
