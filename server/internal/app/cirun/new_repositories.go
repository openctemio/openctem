package cirun

// New repositories of an all-projects trust configuration (rules
// all_repositories, self-managed GitLab only). A project seen for the first
// time is accepted automatically by default: recorded as approved (decided
// by "automatic") with the verified project id it was seen with, audited
// (ci_trust_config.repository_auto_approved), listed with a Block button, and
// added to scope when the configuration manages scope. An organization that
// wants a person to look first turns on "Hold new projects until an
// administrator approves them" (rules.new_repositories hold): a new project is
// then recorded as pending and refused until an administrator approves the
// project (it joins Repositories) or its whole group (it joins Owners).
// Blocking a project or group refuses it at once, in both modes, and takes it
// out of scope. An automatic acceptance is bounded (cirun.MaxAcceptedPerGroup,
// cirun.MaxAcceptedRepositories): past that, new projects wait too. Design: docs/architecture/ci-runner-identity.md ("Every
// project on this GitLab").

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// SetNewRepositoryStore wires the new repositories. Without it an
// all-projects configuration admits approved repositories only.
func (s *Service) SetNewRepositoryStore(st cirun.NewRepositoryStore) { s.newRepos = st }

// pendingRefusal is the refusal of a project the configuration has not
// approved by hand (its owners and repositories), or nil when it has. The
// preview and the exchange share it; under accept the exchange accepts the
// project instead of refusing it.
func pendingRefusal(cfg *cirun.TrustConfig, c cirun.Claims) *cirun.Refusal {
	if cfg.Rules.ApprovedRepository(c) {
		return nil
	}
	return pendingRepository(strings.ToLower(c.Repository))
}

func pendingRepository(project string) *cirun.Refusal {
	return &cirun.Refusal{Code: cirun.RefuseRepositoryPending,
		Detail: fmt.Sprintf("project %q is new and waits for an administrator's approval", project)}
}

// bindingRefusal refuses a token whose project id differs from the id the
// project was approved or accepted with: a project that took the path over.
func bindingRefusal(project, boundID string, c cirun.Claims) *cirun.Refusal {
	if boundID == "" || boundID == strings.TrimSpace(c.RepositoryID) {
		return nil
	}
	return &cirun.Refusal{Code: RefuseRepositoryBinding,
		Detail: fmt.Sprintf("project %q was approved with project id %s; the token names id %s", project, boundID, c.RepositoryID)}
}

// checkNewRepository decides a job's repository under an all-projects
// configuration: blocked (refused), approved by an administrator or
// accepted automatically before (admitted when it carries the project id it
// was approved with), or new: accepted automatically now (the default) or,
// when the configuration holds new projects, recorded as pending with its
// verified ids and refused until approved.
func (s *Service) checkNewRepository(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims) (*cirun.Refusal, error) {
	group, project := strings.ToLower(c.Owner()), strings.ToLower(c.Repository)
	sighting := cirun.Sighting{Group: group, Project: project, ProjectID: clip(c.RepositoryID, 64),
		NamespacePath: clip(c.OwnerName, 500), NamespaceID: clip(c.OwnerID, 64)}
	if s.newRepos != nil {
		if refusal, err := s.blockedRefusal(ctx, tenantID, cfg, sighting); refusal != nil || err != nil {
			return refusal, err
		}
	}
	pending := pendingRefusal(cfg, c)
	if pending == nil {
		if s.newRepos == nil {
			return nil, nil
		}
		// An approved project is bound to the project id it was seen and
		// approved with: a project that took the path over since is refused.
		approvedID, ok, err := s.newRepos.ApprovedProjectID(ctx, tenantID, cfg.ID, project)
		if err != nil {
			return nil, fmt.Errorf("check approved repository: %w", err)
		}
		if ok {
			return bindingRefusal(project, approvedID, c), nil
		}
		return nil, nil
	}
	if s.newRepos == nil {
		if cfg.Rules.AcceptsNewRepositories() {
			return nil, nil
		}
		return pending, nil
	}
	if cfg.Rules.HoldsNewRepositories() {
		// A project accepted automatically before the configuration started
		// holding new projects is not new: it stays accepted, bound to its id.
		accepted, err := s.newRepos.RepositoryAccepted(ctx, tenantID, cfg.ID, project)
		if err != nil {
			return nil, fmt.Errorf("check accepted repository: %w", err)
		}
		if accepted {
			return s.acceptRepository(ctx, tenantID, cfg, c, sighting)
		}
		return s.holdRepository(ctx, tenantID, cfg, sighting)
	}
	return s.acceptRepository(ctx, tenantID, cfg, c, sighting)
}

// blockedRefusal refuses a blocked project or a project of a blocked group.
// A block follows the ids the host gives the project and its namespace, so
// renaming or moving either does not lift it; what the refused run tells
// about the block (an id it did not have, the path it is under now) is kept.
func (s *Service) blockedRefusal(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, sg cirun.Sighting) (*cirun.Refusal, error) {
	b, err := s.newRepos.NewRepositoryBlocked(ctx, tenantID, cfg.ID, sg, slices.Contains(cfg.Rules.Repositories, sg.Project))
	if err != nil {
		return nil, fmt.Errorf("check blocked repository: %w", err)
	}
	if !b.Blocked() {
		return nil, nil
	}
	if b.Learn {
		// The refusal stands without it; the next refused run tries again.
		if err := s.newRepos.LearnBlocked(ctx, tenantID, cfg.ID, b, sg); err != nil {
			s.log.Warn("ids of a blocked ci repository not recorded", "trust_config_id", cfg.ID.String(), "error", logger.SanitizeError(err))
		} else {
			// A path accepted before the block had the id leaves scope.
			s.syncScopeAutomatic(ctx, tenantID, cfg)
		}
	}
	detail := fmt.Sprintf("project %q or its group %q is blocked", sg.Project, sg.Group)
	if b.Name != sg.Project && b.Name != sg.Group {
		detail = fmt.Sprintf("project %q is blocked: it is, or was part of, the %s %q an administrator blocked", sg.Project, b.Kind, b.Name)
	}
	return &cirun.Refusal{Code: cirun.RefuseRepositoryBlocked, Detail: detail}, nil
}

// holdRepository records a new project as waiting for an administrator and
// refuses its job until then.
func (s *Service) holdRepository(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, sg cirun.Sighting) (*cirun.Refusal, error) {
	outcome, firstOfGroup, err := s.newRepos.RecordPendingRepository(ctx, tenantID, cfg.ID, sg, s.now())
	if err != nil {
		return nil, fmt.Errorf("record new repository: %w", err)
	}
	if outcome != cirun.SightingRecorded {
		s.log.Warn("ci new repository not recorded: pending list full", "trust_config_id", cfg.ID.String(), "outcome", outcome)
	}
	if outcome == cirun.SightingRecorded && firstOfGroup && cfg.Rules.NotifyNewGroups {
		s.noticeNewGroup(ctx, tenantID, cfg, sg.Group, sg.Project, false)
	}
	return pendingRepository(sg.Project), nil
}

// acceptRepository accepts a new project automatically (or confirms one
// accepted before): recorded as approved with the ids of its first sighting,
// so a project that takes the path over later is refused; audited when it is
// accepted now, and added to scope when the configuration manages scope.
// Past the bounds of the accepted list a new project waits for an
// administrator; one whose jobs ran before is admitted as before.
func (s *Service) acceptRepository(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, c cirun.Claims, sg cirun.Sighting) (*cirun.Refusal, error) {
	acc, err := s.newRepos.AcceptRepository(ctx, tenantID, cfg.ID, sg, s.now())
	if err != nil {
		return nil, fmt.Errorf("accept new repository: %w", err)
	}
	switch acc.Outcome {
	case cirun.SightingBlocked:
		return &cirun.Refusal{Code: cirun.RefuseRepositoryBlocked,
			Detail: fmt.Sprintf("project %q or its group %q is blocked", sg.Project, sg.Group)}, nil
	case cirun.SightingGroupFull, cirun.SightingListFull:
		if acc.RanBefore {
			return nil, nil
		}
		r, err := s.holdRepository(ctx, tenantID, cfg, sg)
		if r != nil {
			r.Detail = fmt.Sprintf("project %q waits for an administrator's approval: this connection accepted as many projects by itself as it may (%s)", sg.Project, acc.Outcome)
		}
		return r, err
	}
	if r := bindingRefusal(sg.Project, acc.ProjectID, c); r != nil {
		return r, nil
	}
	if acc.Outcome == cirun.SightingIDMismatch {
		// The store saw another id than the claims carry: never admitted.
		return &cirun.Refusal{Code: RefuseRepositoryBinding,
			Detail: fmt.Sprintf("project %q was approved with another project id", sg.Project)}, nil
	}
	if acc.Outcome != cirun.SightingAccepted {
		return nil, nil
	}
	s.logAudit(ctx, tenantID, Actor{}, auditapp.NewSuccessEvent(auditdom.ActionCIRepositoryAutoApproved, auditdom.ResourceTypeCITrustConfig, cfg.ID.String()).
		WithResourceName(cfg.Name).
		WithMessage(fmt.Sprintf("CI trust configuration %q accepted the new project %s automatically (policy: accept new projects)",
			cfg.Name, logger.SanitizeValue(sg.Project))).
		WithMetadata("project", sg.Project).
		WithMetadata("group", sg.Group).
		WithMetadata("project_id", sg.ProjectID).
		WithMetadata("bound_project_id", acc.ProjectID).
		WithMetadata("namespace_path", sg.NamespacePath).
		WithMetadata("namespace_id", sg.NamespaceID).
		WithMetadata("policy", cirun.NewRepositoriesAccept))
	if acc.FirstOfGroup && cfg.Rules.NotifyNewGroups {
		s.noticeNewGroup(ctx, tenantID, cfg, sg.Group, sg.Project, true)
	}
	s.syncScopeAutomatic(ctx, tenantID, cfg)
	return nil, nil
}

// clip trims v; a value longer than n bytes is not a real id and is dropped.
func clip(v string, n int) string {
	v = strings.TrimSpace(v)
	if len(v) > n {
		return ""
	}
	return v
}

// Notices of new groups: at most newGroupNoticesPerHour per configuration
// and hour (any user of the instance can create namespaces); the rest are
// counted and the next notice after the hour says how many were held back.
const (
	newGroupNoticesPerHour = 10
	newGroupNoticeWindow   = time.Hour
	newGroupNoticeConfigs  = 1000
)

// groupNoticeBudget is one configuration's notices in the current window.
type groupNoticeBudget struct {
	start time.Time
	sent  int
	held  int
}

// groupNotices throttles the new-group notices per configuration, in memory
// (per server), with bounded memory: past newGroupNoticeConfigs tracked
// configurations it stays quiet rather than grow.
type groupNotices struct {
	mu  sync.Mutex
	cfg map[string]*groupNoticeBudget
}

// take reports whether a notice may go out now and how many were held back
// since the last one that went out.
func (g *groupNotices) take(cfgID string, now time.Time) (send bool, held int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cfg == nil {
		g.cfg = map[string]*groupNoticeBudget{}
	}
	b := g.cfg[cfgID]
	if b == nil {
		if len(g.cfg) >= newGroupNoticeConfigs {
			for k, v := range g.cfg {
				if now.Sub(v.start) >= newGroupNoticeWindow && v.held == 0 {
					delete(g.cfg, k)
				}
			}
			if len(g.cfg) >= newGroupNoticeConfigs {
				return false, 0
			}
		}
		b = &groupNoticeBudget{start: now}
		g.cfg[cfgID] = b
	}
	if now.Sub(b.start) >= newGroupNoticeWindow {
		b.start, b.sent = now, 0
	}
	if b.sent >= newGroupNoticesPerHour {
		b.held++
		return false, 0
	}
	b.sent++
	held, b.held = b.held, 0
	return true, held
}

// noticeNewGroup tells the administrators that a project of a group not seen
// before asks (held for approval) or was accepted automatically (accepted),
// within the per-configuration budget.
func (s *Service) noticeNewGroup(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, group, project string, accepted bool) {
	send, held := s.groupNotices.take(cfg.ID.String(), s.now())
	if !send {
		return
	}
	body := fmt.Sprintf("Project %s of group %s ran a CI job under the trust configuration %q, which admits every project "+
		"on its GitLab. Approve the project or its whole group, or block it, under Discovery > CI/CD > Connections, in the connection's New repositories tab.",
		project, group, cfg.Name)
	if accepted {
		body = fmt.Sprintf("Project %s of group %s ran a CI job under the trust configuration %q, which accepts every project "+
			"on its GitLab, and was accepted automatically. To refuse it, block the project or its whole group under Discovery > CI/CD > Connections, in the connection's New repositories tab.",
			project, group, cfg.Name)
	}
	if held > 0 {
		body += " " + notifymsg.Counted(held, "more new group asked", "more new groups asked") + " since the last notice; they are in the same list."
	}
	code, title := "ci.new_group_asks", fmt.Sprintf("A new GitLab group asks to send CI results: %s", group)
	if accepted {
		code, title = "ci.new_group_accepted", fmt.Sprintf("A new GitLab group sends CI results: %s", group)
	}
	msg := notificationdom.Msg(code, "group", group, "project", project, "trust", cfg.Name)
	if held > 0 {
		msg = notificationdom.Msg(code+"_more", "group", group, "project", project, "trust", cfg.Name, "held", held)
	}
	s.alertAdmins(ctx, tenantID, newGroupAlert(AdminAlert{
		Message: msg,
		Title:   title,
		Body:    body,
		URL:     weblink.CIConnection(cfg.ID.String()), Metadata: map[string]any{"trust_config_id": cfg.ID.String(),
			"group": group, "project": project, "held_back": held},
	}))
}

// NewRepositoryList is the configuration's new repositories.
type NewRepositoryList struct {
	Config *cirun.TrustConfig
	Rows   []cirun.NewRepository
	// ListFull: the configuration holds cirun.MaxPendingRepositories pending
	// projects; a new project is refused without being listed.
	ListFull bool
	// FullGroups hold cirun.MaxPendingPerGroup pending projects each; a new
	// project of such a group is refused without being listed.
	FullGroups []string
	// AcceptedFullGroups have a project waiting although the configuration
	// accepts new ones, because as many as may be were accepted already.
	AcceptedFullGroups []string
}

// ListNewRepositories lists an all-projects configuration's pending and
// blocked projects and groups.
func (s *Service) ListNewRepositories(ctx context.Context, tenantID, configID shared.ID) (*NewRepositoryList, error) {
	cfg, err := s.repo.GetTrustConfig(ctx, tenantID, configID)
	if err != nil {
		return nil, err
	}
	out := &NewRepositoryList{Config: cfg, Rows: []cirun.NewRepository{}}
	if s.newRepos == nil || !cfg.Rules.AllRepositories {
		return out, nil
	}
	if out.Rows, err = s.newRepos.ListNewRepositories(ctx, tenantID, configID); err != nil {
		return nil, err
	}
	perGroup, total := map[string]int{}, 0
	accepted, acceptedTotal := map[string]int{}, 0
	for _, r := range out.Rows {
		if r.Automatic() {
			accepted[r.Group]++
			acceptedTotal++
		}
		if r.State == cirun.NewRepoPending && r.Kind == cirun.NewRepoProject {
			perGroup[r.Group]++
			total++
		}
	}
	out.ListFull = total >= cirun.MaxPendingRepositories
	out.FullGroups = []string{}
	for g, n := range perGroup {
		if n >= cirun.MaxPendingPerGroup {
			out.FullGroups = append(out.FullGroups, g)
		}
		if !cfg.Rules.HoldsNewRepositories() && (acceptedTotal >= cirun.MaxAcceptedRepositories || accepted[g] >= cirun.MaxAcceptedPerGroup) {
			out.AcceptedFullGroups = append(out.AcceptedFullGroups, g)
		}
	}
	slices.Sort(out.AcceptedFullGroups)
	slices.Sort(out.FullGroups)
	return out, nil
}

// ErrNotAllRepositories refuses a decision on a configuration that names
// its owners and repositories.
var ErrNotAllRepositories = fmt.Errorf("%w: the trust configuration does not admit every project", shared.ErrValidation)

// cleanDecision checks and normalizes a decision.
func cleanDecision(d cirun.NewRepositoryDecision) (cirun.NewRepositoryDecision, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", shared.ErrValidation, fmt.Sprintf(format, a...))
	}
	switch d.Action {
	case cirun.DecisionApprove, cirun.DecisionBlock, cirun.DecisionUnblock:
	default:
		return d, bad("decision must be approve, block or unblock")
	}
	if len(d.Items) == 0 || len(d.Items) > cirun.MaxDecisionItems {
		return d, bad("items: 1 to %d", cirun.MaxDecisionItems)
	}
	out := cirun.NewRepositoryDecision{Action: d.Action, Items: make([]cirun.NewRepositoryItem, 0, len(d.Items))}
	for _, it := range d.Items {
		name := strings.ToLower(strings.Trim(strings.TrimSpace(it.Name), "/"))
		switch {
		case name == "" || len(name) > 500 || strings.ContainsAny(name, " \t\r\n*?[\\"):
			return d, bad("items: %q is not a project path or group", it.Name)
		case it.Kind == cirun.NewRepoGroup && strings.Contains(name, "/"):
			return d, bad("items: a group is one top-level group name, %q is a path", it.Name)
		case it.Kind == cirun.NewRepoProject && !strings.Contains(name, "/"):
			return d, bad("items: a project is a full path such as group/project, %q is not", it.Name)
		case it.Kind != cirun.NewRepoGroup && it.Kind != cirun.NewRepoProject:
			return d, bad("items: kind must be project or group")
		}
		item := cirun.NewRepositoryItem{Kind: it.Kind, Name: name}
		if !slices.Contains(out.Items, item) {
			out.Items = append(out.Items, item)
		}
	}
	return out, nil
}

// ErrApprovalIDConflict refuses an approval whose sightings disagree with
// each other, or with a pin, on a namespace id: the name changed hands.
var ErrApprovalIDConflict = fmt.Errorf("%w: the namespace was seen with another id", shared.ErrValidation)

// pinApprovedNamespaces pins each namespace an approval covers to the id its
// pending projects were seen with, so the first admitted run of the approved
// project or group must come from that namespace. Sightings that disagree on
// an id, or an existing pin to another id, refuse the approval: an
// administrator blocks the item and looks at the instance first.
func (s *Service) pinApprovedNamespaces(ctx context.Context, tenantID, configID shared.ID, d cirun.NewRepositoryDecision) error {
	rows, err := s.newRepos.ListNewRepositories(ctx, tenantID, configID)
	if err != nil {
		return err
	}
	want := map[string]string{}
	for _, r := range rows {
		if r.State != cirun.NewRepoPending || r.Kind != cirun.NewRepoProject || r.NamespacePath == "" || r.NamespaceID == "" {
			continue
		}
		covered := slices.ContainsFunc(d.Items, func(it cirun.NewRepositoryItem) bool {
			return (it.Kind == cirun.NewRepoProject && it.Name == r.Name) || (it.Kind == cirun.NewRepoGroup && it.Name == r.Group)
		})
		if !covered {
			continue
		}
		if prev, ok := want[r.NamespacePath]; ok && prev != r.NamespaceID {
			return fmt.Errorf("%w: %s", ErrApprovalIDConflict, r.NamespacePath)
		}
		want[r.NamespacePath] = r.NamespaceID
	}
	if len(want) == 0 {
		return nil
	}
	pins, err := s.repo.OwnerPins(ctx, tenantID, configID)
	if err != nil {
		return err
	}
	for _, p := range pins {
		if id, ok := want[p.OwnerName]; ok && id != p.OwnerID {
			return fmt.Errorf("%w: %s", ErrApprovalIDConflict, p.OwnerName)
		}
	}
	for name, id := range want {
		if _, _, err := s.repo.PinOwner(ctx, tenantID, configID, name, id); err != nil {
			return fmt.Errorf("pin approved namespace: %w", err)
		}
	}
	return nil
}

// DecideNewRepositories approves, blocks or unblocks projects and groups of
// an all-projects configuration. Approving adds them to the configuration
// (a group to Owners: every current and future project of the group is
// admitted; a project to Repositories) and clears their pending rows;
// blocking refuses them at once (and takes them out of the configuration and
// out of scope, a project accepted automatically included); unblocking makes
// them new again. The configuration change is the ordinary
// audited change, and the decision is audited with its items.
func (s *Service) DecideNewRepositories(ctx context.Context, tenantID, configID shared.ID, d cirun.NewRepositoryDecision, a Actor) (*cirun.TrustConfig, error) {
	d, err := cleanDecision(d)
	if err != nil {
		return nil, err
	}
	cur, err := s.repo.GetTrustConfig(ctx, tenantID, configID)
	if err != nil {
		return nil, err
	}
	if !cur.Rules.AllRepositories {
		return nil, ErrNotAllRepositories
	}
	if s.newRepos == nil {
		return nil, fmt.Errorf("new repositories are not available")
	}
	rules := cur.Rules
	rules.Owners, rules.Repositories = slices.Clone(rules.Owners), slices.Clone(rules.Repositories)
	for _, it := range d.Items {
		list := &rules.Repositories
		if it.Kind == cirun.NewRepoGroup {
			list = &rules.Owners
		}
		switch d.Action {
		case cirun.DecisionApprove:
			if !slices.Contains(*list, it.Name) {
				*list = append(*list, it.Name)
			}
		case cirun.DecisionBlock:
			*list = slices.DeleteFunc(*list, func(v string) bool { return v == it.Name })
		}
	}
	by := nonEmpty(a.Email, a.UserID)
	updateConfig := func() (*cirun.TrustConfig, error) {
		if slices.Equal(rules.Owners, cur.Rules.Owners) && slices.Equal(rules.Repositories, cur.Rules.Repositories) {
			return cur, nil
		}
		enabled, manage := cur.Enabled, cur.ManageScope
		return s.UpdateTrustConfig(ctx, tenantID, configID, TrustConfigInput{Name: cur.Name, Provider: string(cur.Provider),
			Issuer: cur.Issuer, Audience: cur.Audience, DefaultBranch: cur.DefaultBranch, Rules: rules,
			Enabled: &enabled, ManageScope: &manage,
			// Rules were computed from cur: refuse rather than undo a change made since.
			ExpectedUpdatedAt: &cur.UpdatedAt}, a)
	}
	if d.Action == cirun.DecisionApprove {
		if err := s.pinApprovedNamespaces(ctx, tenantID, configID, d); err != nil {
			return nil, err
		}
	}
	var next *cirun.TrustConfig
	if d.Action == cirun.DecisionBlock {
		after := *cur
		after.Rules = rules
		if err := s.mayRetireScope(ctx, tenantID, &after, d.Items); err != nil {
			return nil, err
		}
		// The block is what refuses: record it before the configuration
		// stops listing the item.
		if err := s.newRepos.ApplyNewRepositoryDecision(ctx, tenantID, configID, d, by, s.now()); err != nil {
			return nil, fmt.Errorf("record decision: %w", err)
		}
		if next, err = updateConfig(); err != nil {
			return nil, err
		}
		if next == cur {
			// A project accepted automatically is not in the configuration:
			// the block alone takes it out of scope.
			s.syncScope(ctx, tenantID, cur, false, a)
		}
	} else {
		if next, err = updateConfig(); err != nil {
			return nil, err
		}
		if err := s.newRepos.ApplyNewRepositoryDecision(ctx, tenantID, configID, d, by, s.now()); err != nil {
			return nil, fmt.Errorf("record decision: %w", err)
		}
	}
	names := make([]string, 0, len(d.Items))
	for _, it := range d.Items {
		names = append(names, it.Kind+":"+it.Name)
	}
	s.logAudit(ctx, tenantID, a, auditapp.NewSuccessEvent(auditdom.ActionCINewRepositoriesDecided, auditdom.ResourceTypeCITrustConfig, configID.String()).
		WithResourceName(cur.Name).
		WithMessage(fmt.Sprintf("CI trust configuration %q: %s %s", cur.Name, d.Action, logger.SanitizeValue(strings.Join(names, ", ")))).
		WithMetadata("decision", d.Action).
		WithMetadata("items", names))
	return next, nil
}
