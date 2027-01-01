package tenant

// The "second person" settings: one read and one save over every matter a
// second person can be asked for (server/docs/specs/second-person-settings.md).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/contentcatalog"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Errors of the second person settings.
var (
	ErrSecondPersonOwnerOnly   = fmt.Errorf("%w: only an organization owner can turn a second person rule off or lower it", shared.ErrForbidden)
	ErrSecondPersonNotEnforced = fmt.Errorf("%w: this rule is not enforced yet and cannot be changed", shared.ErrValidation)
	ErrSecondPersonStale       = fmt.Errorf("%w: these settings were changed by someone else; reload and try again", shared.ErrConflict)
)

// SecondPersonItem is one matter as the settings show it. Value, Saved and
// PendingValue are a bool for a switch and a level for a level; nil when
// there is nothing to claim.
type SecondPersonItem struct {
	Key            string     `json:"key"`
	Value          any        `json:"value"`
	Saved          any        `json:"saved"`
	PendingValue   any        `json:"pending_value,omitempty"`
	PendingAt      *time.Time `json:"pending_at,omitempty"`
	EligibleOthers *int       `json:"eligible_others,omitempty"`
	OpenRequests   *int       `json:"open_requests,omitempty"`
	CanRaise       bool       `json:"can_raise"`
	CanLower       bool       `json:"can_lower"`
	// Wired: the platform enforces the choice. When false the matter cannot
	// be changed and Value is null.
	Wired    bool `json:"wired"`
	ReadOnly bool `json:"read_only"`
}

// SecondPersonView is every matter with the version a save is checked
// against.
type SecondPersonView struct {
	Version string             `json:"version"`
	Items   []SecondPersonItem `json:"items"`
}

// SecondPersonPatch is one save.
type SecondPersonPatch struct {
	Version       string                     `json:"version"`
	Changes       map[string]json.RawMessage `json:"changes"`
	CancelPending []string                   `json:"cancel_pending"`
}

// SecondPersonResult is the settings after a save. ApprovalsBefore and
// ApprovalsAfter are set when the save changed the finding approval levels.
type SecondPersonResult struct {
	View            SecondPersonView
	ApprovalsBefore *tenantdom.FindingApprovalSettings
	ApprovalsAfter  *tenantdom.FindingApprovalSettings
}

// SecondPersonStore is what the second person settings read and write beside
// the organization's settings document.
type SecondPersonStore interface {
	ContentApproval(ctx context.Context, tenantID shared.ID) (contentcatalog.Settings, error)
	// Apply writes everything in one transaction, or nothing
	// (shared.ErrConflict when a value moved since it was read).
	Apply(ctx context.Context, tenantID shared.ID, sections []tenantdom.SettingsSectionWrite, content *tenantdom.ContentApprovalWrite) error
	// Holders counts the people, other than except, holding the permission.
	Holders(ctx context.Context, tenantID shared.ID, permission string, except shared.ID) (int, error)
	OpenRequests(ctx context.Context, tenantID shared.ID) (map[string]int, error)
	// Approvers lists the members who approve finding decisions.
	Approvers(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
	// PendingDue lists the organizations with a turn-off whose time has come.
	PendingDue(ctx context.Context, now time.Time) ([]shared.ID, error)
}

// SetSecondPersonStore wires the store.
func (s *TenantService) SetSecondPersonStore(store SecondPersonStore) { s.secondPerson = store }

// SetSecondPersonWired overrides which matters are enforced (tests).
func (s *TenantService) SetSecondPersonWired(wired func(key string) bool) {
	s.secondPersonWired = wired
}

func (s *TenantService) isSecondPersonWired(key string) bool {
	if s.secondPersonWired != nil {
		return s.secondPersonWired(key)
	}
	return tenantdom.SecondPersonWired(key)
}

// secondPersonSections are the settings sections the matters are stored in.
// Any of them unreadable is an error: an unreadable rule is never shown, or
// saved over, as off.
var secondPersonSections = []string{
	tenantdom.SectionSecondPerson, tenantdom.SectionFindingApprovals, tenantdom.SectionSecurity,
	tenantdom.SectionClosure, tenantdom.SectionScanGovernance,
}

// secondPersonState is what one read of the matters saw.
type secondPersonState struct {
	tenant   *tenantdom.Tenant
	settings tenantdom.Settings
	content  contentcatalog.Settings
}

func (s *TenantService) secondPersonState(ctx context.Context, tenantID shared.ID) (secondPersonState, error) {
	var st secondPersonState
	if s.secondPerson == nil {
		return st, errors.New("second person settings are not configured")
	}
	t, err := s.repo.GetByID(ctx, tenantID)
	if err != nil {
		return st, err
	}
	for _, section := range secondPersonSections {
		if err := t.SettingsSectionError(section); err != nil {
			return st, err
		}
	}
	content, err := s.secondPerson.ContentApproval(ctx, tenantID)
	if err != nil {
		return st, err
	}
	return secondPersonState{tenant: t, settings: t.TypedSettings(), content: content}, nil
}

// version is the tag a save is checked against: the stored values of every
// matter, waits included.
func (st secondPersonState) version() string {
	a, sec, cl := st.settings.FindingApprovals, st.settings.Security, st.settings.Closure
	return tenantdom.SectionETag([]any{
		st.settings.SecondPerson,
		a.FPApproval, a.PendingFPApproval, a.PendingFPApprovalAt,
		a.AcceptApproval, a.PendingAcceptApproval, a.PendingAcceptApprovalAt,
		sec.HighRiskSecondApprover, sec.HighRiskSecondApproverOffAt,
		cl.ProofToClose, cl.PendingProofToClose, cl.PendingProofAt,
		st.settings.ScanGovernance.Mode,
		st.content.RequireApproval, st.content.ApprovalOffAt,
	})
}

// secondPersonActor is what the caller may do: an owner or administrator
// raises, only an owner lowers.
func (s *TenantService) secondPersonActor(ctx context.Context, tenantID shared.ID, actorID string) (uid shared.ID, raise, lower bool) {
	uid, err := shared.IDFromString(actorID)
	if err != nil || uid.IsZero() {
		return shared.ID{}, false, false
	}
	m, err := s.repo.GetMembership(ctx, uid, tenantID)
	if err != nil || m == nil || !m.IsActive() {
		return uid, false, false
	}
	return uid, m.IsOwner() || m.IsAdmin(), m.IsOwner()
}

// secondPersonPermission is the permission whose holders can be the second
// person of a matter; empty when that is not one permission.
func secondPersonPermission(key string) string {
	switch key {
	case tenantdom.SecondPersonFPApproval, tenantdom.SecondPersonAcceptApproval,
		tenantdom.SecondPersonAssetOwner, tenantdom.SecondPersonBulkLimit:
		return string(permission.FindingsApprove)
	case tenantdom.SecondPersonVerifyFix:
		return string(permission.FindingsVerify)
	case tenantdom.SecondPersonContentInstall:
		return string(permission.ContentInstall)
	case tenantdom.SecondPersonHighRiskAutomation:
		return string(permission.AutomationsPublish)
	}
	return ""
}

func boolOrNil(v *bool) any {
	if v == nil {
		return nil
	}
	return *v
}

func stringOrNil(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// item fills the value fields of one matter.
func (st secondPersonState) item(key string, wired bool, now time.Time) SecondPersonItem {
	it := SecondPersonItem{Key: key, Wired: wired}
	pending := func(value any, at *time.Time) {
		if at != nil {
			it.PendingValue, it.PendingAt = value, at
		}
	}
	a := st.settings.FindingApprovals
	switch key {
	case tenantdom.SecondPersonFPApproval:
		it.Value, it.Saved = a.EffectiveFPApproval(now), stringOrNil(a.FPApproval)
		if a.PendingFPApproval != "" && a.PendingFPApprovalAt != nil && now.Before(*a.PendingFPApprovalAt) {
			pending(a.PendingFPApproval, a.PendingFPApprovalAt)
		}
	case tenantdom.SecondPersonAcceptApproval:
		it.Value, it.Saved = a.EffectiveAcceptApproval(now), stringOrNil(a.AcceptApproval)
		level, at := a.PendingAcceptApprovalIn(now)
		pending(level, at)
	case tenantdom.SecondPersonProofToClose:
		cl := st.settings.Closure
		it.ReadOnly = true
		it.Value, it.Saved = string(cl.EffectiveAt(now).EffectiveProofToClose()), stringOrNil(string(cl.ProofToClose))
		if cl.PendingProofAt != nil && now.Before(*cl.PendingProofAt) {
			pending(string(cl.PendingProofToClose), cl.PendingProofAt)
		}
	case tenantdom.SecondPersonScanApproval:
		it.ReadOnly = true
		it.Value = string(st.settings.ScanGovernance.EffectiveMode())
		if it.Value == "" {
			it.Value = string(scangov.ModeOff)
		}
		it.Saved = stringOrNil(string(st.settings.ScanGovernance.Mode))
	case tenantdom.SecondPersonHighRiskAutomation:
		sec := st.settings.Security
		it.Value, it.Saved = sec.HighRiskSecondApproverAt(now), sec.HighRiskSecondApprover
		if sec.HighRiskSecondApproverAt(now) && sec.HighRiskSecondApproverOffAt != nil {
			pending(false, sec.HighRiskSecondApproverOffAt)
		}
	case tenantdom.SecondPersonContentInstall:
		c := st.content
		it.Value, it.Saved = c.ApprovalRequired(now), c.RequireApproval
		if c.ApprovalRequired(now) && c.ApprovalOffAt != nil {
			pending(false, c.ApprovalOffAt)
		}
	default:
		sp := st.settings.SecondPerson
		it.Saved = boolOrNil(sp.Saved(key))
		// A switch nothing enforces yet claims neither on nor off.
		if wired {
			it.Value = sp.EffectiveAt(key, now)
			pending(false, sp.PendingOffIn(key, now))
		}
	}
	return it
}

// GetSecondPerson reads every matter for actorID.
func (s *TenantService) GetSecondPerson(ctx context.Context, tenantID, actorID string) (*SecondPersonView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	st, err := s.secondPersonState(ctx, tid)
	if err != nil {
		return nil, err
	}
	uid, raise, lower := s.secondPersonActor(ctx, tid, actorID)
	open, err := s.secondPerson.OpenRequests(ctx, tid)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	view := &SecondPersonView{Version: st.version()}
	holders := map[string]int{}
	for _, key := range tenantdom.SecondPersonKeys() {
		it := st.item(key, s.isSecondPersonWired(key), now)
		it.CanRaise = raise && it.Wired && !it.ReadOnly
		it.CanLower = lower && it.Wired && !it.ReadOnly
		if perm := secondPersonPermission(key); perm != "" {
			n, ok := holders[perm]
			if !ok {
				if n, err = s.secondPerson.Holders(ctx, tid, perm, uid); err != nil {
					return nil, err
				}
				holders[perm] = n
			}
			it.EligibleOthers = &n
		}
		if n, ok := open[key]; ok {
			it.OpenRequests = &n
		}
		view.Items = append(view.Items, it)
	}
	return view, nil
}

// secondPersonChange is one matter a save changes.
type secondPersonChange struct {
	key        string
	on         bool   // switches
	level      string // levels
	cancel     bool
	lowers     bool
	before     any
	after      any
	takesAt    *time.Time
	newlyTimed bool
}

func isSecondPersonLevel(key string) bool {
	return key == tenantdom.SecondPersonFPApproval || key == tenantdom.SecondPersonAcceptApproval
}

// secondPersonChanges validates a save against what is in force and answers
// its changes, in the order the settings show the matters.
func (s *TenantService) secondPersonChanges(st secondPersonState, patch SecondPersonPatch, now time.Time) ([]secondPersonChange, error) {
	known := tenantdom.SecondPersonKeys()
	check := func(key string) error {
		if !slices.Contains(known, key) {
			return fmt.Errorf("%w: unknown second person setting %q", shared.ErrValidation, key)
		}
		if st.item(key, true, now).ReadOnly {
			return fmt.Errorf("%w: %s is changed on its own settings page", shared.ErrValidation, key)
		}
		if !s.isSecondPersonWired(key) {
			return ErrSecondPersonNotEnforced
		}
		return nil
	}
	for key := range patch.Changes {
		if err := check(key); err != nil {
			return nil, err
		}
	}
	for _, key := range patch.CancelPending {
		if err := check(key); err != nil {
			return nil, err
		}
		if _, both := patch.Changes[key]; both {
			return nil, fmt.Errorf("%w: %s is both changed and kept", shared.ErrValidation, key)
		}
	}
	var out []secondPersonChange
	for _, key := range known {
		if slices.Contains(patch.CancelPending, key) {
			out = append(out, secondPersonChange{key: key, cancel: true})
			continue
		}
		raw, ok := patch.Changes[key]
		if !ok {
			continue
		}
		c := secondPersonChange{key: key}
		current := st.item(key, true, now).Value
		if isSecondPersonLevel(key) {
			var level *string
			if err := json.Unmarshal(raw, &level); err != nil || level == nil {
				return nil, fmt.Errorf("%w: %s must be a level", shared.ErrValidation, key)
			}
			parsed, err := tenantdom.ParseFPApprovalLevel(*level)
			if err != nil {
				return nil, fmt.Errorf("%w: %s must be off, high_and_above or all", shared.ErrValidation, key)
			}
			c.level = parsed
			effective, _ := current.(string)
			c.lowers = tenantdom.FPApprovalLevelRank(parsed) < tenantdom.FPApprovalLevelRank(effective)
		} else {
			var on *bool
			if err := json.Unmarshal(raw, &on); err != nil || on == nil {
				return nil, fmt.Errorf("%w: %s must be true or false", shared.ErrValidation, key)
			}
			c.on = *on
			effective, _ := current.(bool)
			c.lowers = effective && !*on
		}
		out = append(out, c)
	}
	return out, nil
}

// apply makes one change on the copies of the settings.
func (c secondPersonChange) apply(settings *tenantdom.Settings, content *contentcatalog.Settings, now time.Time) error {
	a := &settings.FindingApprovals
	switch c.key {
	case tenantdom.SecondPersonFPApproval:
		if c.cancel {
			a.CancelFPApproval(now)
			return nil
		}
		return a.SetFPApproval(c.level, now)
	case tenantdom.SecondPersonAcceptApproval:
		if c.cancel {
			a.CancelAcceptApproval(now)
			return nil
		}
		return a.SetAcceptApproval(c.level, now)
	case tenantdom.SecondPersonHighRiskAutomation:
		if c.cancel {
			if settings.Security.HighRiskSecondApproverAt(now) {
				settings.Security.HighRiskSecondApproverOffAt = nil
			}
			return nil
		}
		settings.Security.SetHighRiskSecondApprover(c.on, now)
	case tenantdom.SecondPersonContentInstall:
		on := c.on
		if c.cancel {
			if !content.ApprovalRequired(now) || content.ApprovalOffAt == nil {
				return nil
			}
			on = true
		}
		next := content.Chosen(on, now)
		next.UpdatedBy, next.UpdatedAt = content.UpdatedBy, content.UpdatedAt
		*content = next
	default:
		if c.cancel {
			settings.SecondPerson.CancelPending(c.key, now)
			return nil
		}
		return settings.SecondPerson.Set(c.key, c.on, now)
	}
	return nil
}

// secondPersonSection is the settings section a matter is stored in, empty
// for the content approval option.
func secondPersonSection(key string) string {
	switch key {
	case tenantdom.SecondPersonFPApproval, tenantdom.SecondPersonAcceptApproval:
		return tenantdom.SectionFindingApprovals
	case tenantdom.SecondPersonHighRiskAutomation:
		return tenantdom.SectionSecurity
	case tenantdom.SecondPersonContentInstall:
		return ""
	}
	return tenantdom.SectionSecondPerson
}

func sectionValue(settings tenantdom.Settings, section string) any {
	switch section {
	case tenantdom.SectionFindingApprovals:
		return settings.FindingApprovals
	case tenantdom.SectionSecurity:
		return settings.Security
	case tenantdom.SectionClosure:
		return settings.Closure
	}
	return settings.SecondPerson
}

func (st secondPersonState) sectionWrite(section string, next tenantdom.Settings) tenantdom.SettingsSectionWrite {
	raw, present := st.tenant.SettingsSectionValue(section)
	return tenantdom.SettingsSectionWrite{Section: section, Expected: raw, ExpectedPresent: present, Next: sectionValue(next, section)}
}

// UpdateSecondPerson applies one save: every change or none. An owner or an
// administrator raises and keeps on; only an owner lowers, and a lowering
// takes effect after tenant.SecondPersonOffDelay. The HTTP route asks for a
// recent re-authentication.
func (s *TenantService) UpdateSecondPerson(ctx context.Context, tenantID string, patch SecondPersonPatch, actx auditapp.AuditContext) (*SecondPersonResult, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	st, err := s.secondPersonState(ctx, tid)
	if err != nil {
		return nil, err
	}
	_, raise, lower := s.secondPersonActor(ctx, tid, actx.ActorID)
	if !raise {
		return nil, fmt.Errorf("%w: only an organization owner or administrator can change these settings", shared.ErrForbidden)
	}
	if patch.Version != st.version() {
		return nil, ErrSecondPersonStale
	}
	now := time.Now()
	changes, err := s.secondPersonChanges(st, patch, now)
	if err != nil {
		return nil, err
	}

	next := secondPersonState{tenant: st.tenant, settings: st.tenant.TypedSettings(), content: st.content}
	var applied []secondPersonChange
	var sections []string
	var content *tenantdom.ContentApprovalWrite
	for _, c := range changes {
		if c.lowers && !lower {
			return nil, ErrSecondPersonOwnerOnly
		}
		before := next.item(c.key, true, now)
		if err := c.apply(&next.settings, &next.content, now); err != nil {
			return nil, err
		}
		after := next.item(c.key, true, now)
		if fmt.Sprint(before.Value, before.Saved, before.PendingValue, before.PendingAt) ==
			fmt.Sprint(after.Value, after.Saved, after.PendingValue, after.PendingAt) {
			continue // saved again: nothing moves and nothing is told
		}
		c.before, c.after = before.Value, after.Value
		if after.PendingAt != nil {
			c.after, c.takesAt = after.PendingValue, after.PendingAt
			c.newlyTimed = before.PendingAt == nil || !before.PendingAt.Equal(*after.PendingAt)
		}
		applied = append(applied, c)
		if section := secondPersonSection(c.key); section == "" {
			content = &tenantdom.ContentApprovalWrite{Expected: st.content, Next: next.content}
		} else if !slices.Contains(sections, section) {
			sections = append(sections, section)
		}
	}

	res := &SecondPersonResult{}
	if len(applied) > 0 {
		var writes []tenantdom.SettingsSectionWrite
		for _, section := range sections {
			if section == tenantdom.SectionFindingApprovals {
				cleaned, err := next.settings.FindingApprovals.Normalized()
				if err != nil {
					return nil, err
				}
				next.settings.FindingApprovals = cleaned
				before, after := st.settings.FindingApprovals, cleaned
				res.ApprovalsBefore, res.ApprovalsAfter = &before, &after
			}
			writes = append(writes, st.sectionWrite(section, next.settings))
		}
		if content != nil {
			uid, _ := shared.IDFromString(actx.ActorID)
			at := now.UTC()
			content.Next.UpdatedBy, content.Next.UpdatedAt = &uid, &at
		}
		if err := s.secondPerson.Apply(ctx, tid, writes, content); err != nil {
			if errors.Is(err, shared.ErrConflict) {
				return nil, ErrSecondPersonStale
			}
			return nil, err
		}
	}

	actx.TenantID = tenantID
	for _, c := range applied {
		s.logAudit(ctx, actx, secondPersonEvent(tenantID, c, res))
		// The finding approval levels are announced by the caller, with the
		// same notice as their own settings page.
		if c.newlyTimed && !isSecondPersonLevel(c.key) {
			who, named := s.actorName(ctx, actx.ActorID)
			at := c.takesAt.UTC()
			s.notifySecondPerson(ctx, tid,
				notificationdom.Msg("approvals.second_person_off_scheduled",
					paramWho, actorParam(named), "setting", secondPersonMatterParam(c.key), "takes_effect_at", at.Format(time.RFC3339)),
				"A second person rule is being turned off",
				fmt.Sprintf("%s turned off the second person for %s. It takes effect on %s unless an owner or administrator keeps it on.",
					who, notifymsg.Words(c.key), at.Format("2 Jan 2006 15:04 UTC")))
		}
	}

	view, err := s.GetSecondPerson(ctx, tenantID, actx.ActorID)
	if err != nil {
		return nil, err
	}
	res.View = *view
	return res, nil
}

// secondPersonMatterParam is the name of a matter as a nested message
// (approvals.second_person_matter.<key>).
func secondPersonMatterParam(key string) *notificationdom.Message {
	return notificationdom.Msg("approvals.second_person_matter." + key)
}

// secondPersonEvent is the audit row of one change. A matter stored in an
// older setting keeps that setting's action.
func secondPersonEvent(tenantID string, c secondPersonChange, res *SecondPersonResult) auditapp.AuditEvent {
	action, resource, resourceID := audit.ActionSecondPersonChanged, audit.ResourceTypeTenant, tenantID
	switch c.key {
	case tenantdom.SecondPersonFPApproval, tenantdom.SecondPersonAcceptApproval:
		action = audit.ActionFindingApprovalSettingsChanged
	case tenantdom.SecondPersonHighRiskAutomation:
		action = audit.ActionTenantSettingsUpdated
	case tenantdom.SecondPersonContentInstall:
		action, resource = audit.ActionContentCatalogSettings, audit.ResourceTypeContentPackage
	}
	severity := audit.SeverityHigh
	if action == audit.ActionFindingApprovalSettingsChanged && res.ApprovalsBefore != nil &&
		tenantdom.ApprovalLoweringScheduled(*res.ApprovalsBefore, *res.ApprovalsAfter) && c.takesAt != nil {
		severity = audit.SeverityCritical
	}
	what := "Second person setting changed: " + notifymsg.Words(c.key)
	if c.cancel {
		what = "Second person setting kept: " + notifymsg.Words(c.key)
	}
	event := auditapp.NewSuccessEvent(action, resource, resourceID).
		WithMessage(what).
		WithSeverity(severity).
		WithMetadata("setting", c.key).
		WithMetadata("from", c.before).
		WithMetadata("to", c.after).
		WithMetadata("kept", c.cancel)
	if c.takesAt != nil {
		event = event.WithMetadata("takes_effect_at", c.takesAt.UTC().Format(time.RFC3339))
	}
	return event
}

// notifySecondPerson tells every owner, administrator and approver, in-app.
// Best effort.
func (s *TenantService) notifySecondPerson(ctx context.Context, tenantID shared.ID, msg *notificationdom.Message, title, body string) {
	if s.lifecycle == nil || s.lifecycleNotifier == nil {
		return
	}
	admins, err := s.lifecycle.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		s.logger.Warn("second person notice: list administrators", "error", err)
	}
	approvers, err := s.secondPerson.Approvers(ctx, tenantID)
	if err != nil {
		s.logger.Warn("second person notice: list approvers", "error", err)
	}
	told := map[shared.ID]bool{}
	for _, id := range append(admins, approvers...) {
		if told[id] {
			continue
		}
		told[id] = true
		uid := id
		if err := s.lifecycleNotifier.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeSystemAlert, Severity: notificationdom.SeverityHigh,
			Title: title, Body: body, Message: msg,
			ResourceType: resourceTenantSettings, URL: "/settings/approvals",
		}); err != nil {
			s.logger.Warn("second person notice", "error", err)
		}
	}
}

// SettleSecondPerson writes down the turn-offs whose time has come at now
// and tells the organization. It returns how many it settled. An
// organization with an unreadable section, or one saved meanwhile, is left
// for the next run.
func (s *TenantService) SettleSecondPerson(ctx context.Context, now time.Time) (int, error) {
	if s.secondPerson == nil {
		return 0, errors.New("second person settings are not configured")
	}
	due, err := s.secondPerson.PendingDue(ctx, now)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, tid := range due {
		keys, err := s.settleSecondPersonOf(ctx, tid, now)
		if err != nil {
			s.logger.Warn("settle second person settings", "tenant_id", tid.String(), "error", err)
			continue
		}
		total += len(keys)
		for _, key := range keys {
			s.notifySecondPerson(ctx, tid,
				notificationdom.Msg("approvals.second_person_off", "setting", secondPersonMatterParam(key)),
				"A second person rule was turned off",
				fmt.Sprintf("The lower second person rule for %s is now in force.", notifymsg.Words(key)))
		}
	}
	return total, nil
}

func (s *TenantService) settleSecondPersonOf(ctx context.Context, tid shared.ID, now time.Time) ([]string, error) {
	st, err := s.secondPersonState(ctx, tid)
	if err != nil {
		return nil, err
	}
	next := st.tenant.TypedSettings()
	var keys, sections []string
	if done := next.SecondPerson.Settle(now); len(done) > 0 {
		keys, sections = append(keys, done...), append(sections, tenantdom.SectionSecondPerson)
	}
	fp, accept := next.FindingApprovals.SettleApprovals(now)
	if fp {
		keys = append(keys, tenantdom.SecondPersonFPApproval)
	}
	if accept {
		keys = append(keys, tenantdom.SecondPersonAcceptApproval)
	}
	if fp || accept {
		sections = append(sections, tenantdom.SectionFindingApprovals)
	}
	if sec := &next.Security; sec.HighRiskSecondApproverOffAt != nil && !now.Before(*sec.HighRiskSecondApproverOffAt) {
		sec.HighRiskSecondApprover, sec.HighRiskSecondApproverOffAt = false, nil
		keys, sections = append(keys, tenantdom.SecondPersonHighRiskAutomation), append(sections, tenantdom.SectionSecurity)
	}
	if next.Closure.SettleProof(now) {
		keys, sections = append(keys, tenantdom.SecondPersonProofToClose), append(sections, tenantdom.SectionClosure)
	}
	var writes []tenantdom.SettingsSectionWrite
	for _, section := range sections {
		writes = append(writes, st.sectionWrite(section, next))
	}
	var content *tenantdom.ContentApprovalWrite
	if st.content.RequireApproval && st.content.ApprovalOffAt != nil && !now.Before(*st.content.ApprovalOffAt) {
		keys = append(keys, tenantdom.SecondPersonContentInstall)
		content = &tenantdom.ContentApprovalWrite{Expected: st.content, Next: st.content}
		content.Next.RequireApproval, content.Next.ApprovalOffAt = false, nil
		at := now.UTC()
		content.Next.UpdatedAt = &at
	}
	if len(keys) == 0 {
		return nil, nil
	}
	if err := s.secondPerson.Apply(ctx, tid, writes, content); err != nil {
		return nil, err
	}
	return keys, nil
}
