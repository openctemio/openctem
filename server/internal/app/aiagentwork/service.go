// Package aiagentwork lets a person give findings to an AI agent they connected
// themselves, and ends that work when a right it stands on ends
// (docs/specs/agent-work.md).
package aiagentwork

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Connections are the applications people connected (*mcpoauth.Service).
type Connections interface {
	WorkAIAgents(ctx context.Context, tenantID, userID shared.ID) ([]mcpoauth.WorkAIAgent, error)
	WorkOff(ctx context.Context, tenantID shared.ID, c mcpoauthdom.Client) (string, error)
	MayHaveWorkTaken(ctx context.Context, tenantID, userID shared.ID) (bool, error)
}

// Scope decides which findings a person, and a connection of theirs, may open
// (*datascope.Enforcer).
type Scope interface {
	ResolveStrict(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error)
	ResolveForStrict(ctx context.Context, tenantID shared.ID, c datascope.Caller) (*shared.DataScope, error)
	FilterFindings(ctx context.Context, scope *shared.DataScope, findingIDs []shared.ID) (func(shared.ID) bool, error)
	StoredCaller(ctx context.Context, tenantID, userID shared.ID) (datascope.Caller, error)
	AssertFindingCampaign(ctx context.Context, tenantID, findingID shared.ID) error
}

// Service is the work people give to their own agents.
type Service struct {
	repo        aiagentwork.Repository
	connections Connections
	scope       Scope
	notifier    mcpoauth.InAppNotifier
	audit       mcpoauth.AuditLogger
	log         *logger.Logger
	now         func() time.Time
	// checkedLast is whom the sweep of this server checked last.
	checkedLast atomic.Pointer[string]
}

// NewService returns the service. notifier and audit may be nil.
func NewService(repo aiagentwork.Repository, connections Connections, scope Scope, notifier mcpoauth.InAppNotifier, audit mcpoauth.AuditLogger, log *logger.Logger) (*Service, error) {
	if repo == nil || connections == nil || scope == nil {
		return nil, errors.New("agent work: repository, connections and data scope are required")
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: repo, connections: connections, scope: scope, notifier: notifier, audit: audit,
		log: log.With("service", "agent-work"), now: time.Now}, nil
}

var _ mcpoauth.WorkAgreements = (*Service)(nil)

// AIAgent is an application the caller connected, with the work it may be given.
type AIAgent struct {
	mcpoauth.WorkAIAgent
	Work aiagentwork.Connection
}

// May reports whether the person can give k to the agent now.
func (a AIAgent) May(k aiagentwork.Kind) bool { return a.Off == "" && a.Work.May(k) }

// AIAgents lists the caller's own agents.
func (s *Service) AIAgents(ctx context.Context, tenant, person shared.ID) ([]AIAgent, error) {
	apps, err := s.connections.WorkAIAgents(ctx, tenant, person)
	if err != nil {
		return nil, err
	}
	work, err := s.repo.Connections(ctx, tenant, person)
	if err != nil {
		return nil, err
	}
	out := make([]AIAgent, len(apps))
	for i, a := range apps {
		w := work[a.Client.ID]
		w.Client = a.Client.ID
		out[i] = AIAgent{WorkAIAgent: a, Work: w}
	}
	return out, nil
}

func (s *Service) aiAgent(ctx context.Context, tenant, person, client shared.ID) (AIAgent, error) {
	list, err := s.AIAgents(ctx, tenant, person)
	if err != nil {
		return AIAgent{}, err
	}
	for _, a := range list {
		if a.Client.ID == client {
			return a, nil
		}
	}
	return AIAgent{}, aiagentwork.ErrNotConnected
}

// Agreement implements mcpoauth.WorkAgreements.
func (s *Service) Agreement(ctx context.Context, tenant, person, client shared.ID) (aiagentwork.Connection, error) {
	work, err := s.repo.Connections(ctx, tenant, person)
	if err != nil {
		return aiagentwork.Connection{}, err
	}
	w := work[client]
	w.Client = client
	return w, nil
}

// Agree implements mcpoauth.WorkAgreements: the ticks of the consent page. The
// sign-in it belongs to does not exist yet.
func (s *Service) Agree(ctx context.Context, tenant, person, client shared.ID, name string, kinds []aiagentwork.Kind, actor mcpoauth.Actor) error {
	return s.agree(ctx, tenant, person, client, name, kinds, false, actor)
}

// ChooseKinds stores which kinds of work the caller agrees to give to an agent of
// theirs. Agreeing to none is always possible.
func (s *Service) ChooseKinds(ctx context.Context, tenant, person, client shared.ID, kinds []aiagentwork.Kind, actor mcpoauth.Actor) (AIAgent, error) {
	a, err := s.aiAgent(ctx, tenant, person, client)
	if err != nil {
		return AIAgent{}, err
	}
	if a.Off != "" && len(kinds) > 0 {
		return AIAgent{}, aiagentwork.ErrOff
	}
	if err := s.agree(ctx, tenant, person, client, a.Client.Name, kinds, true, actor); err != nil {
		return AIAgent{}, err
	}
	return s.aiAgent(ctx, tenant, person, client)
}

func (s *Service) agree(ctx context.Context, tenant, person, client shared.ID, name string, kinds []aiagentwork.Kind, live bool, actor mcpoauth.Actor) error {
	changed, err := s.repo.Agree(ctx, tenant, person, client, kinds, live)
	if err != nil || !changed {
		return err
	}
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = string(k)
	}
	s.logAudit(ctx, tenant, person, actor, auditapp.NewSuccessEvent(auditdom.ActionMCPAIAgentKindsAgreed, auditdom.ResourceTypeMCPAIAgent, client.String()).
		WithResourceName(name).
		WithMessage("Kinds of work for the AI agent "+name+" changed").
		WithMetadata("kinds", names))
	return nil
}

// Described is the answer to an application that describes itself.
type Described struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
}

// What the server answers for a skill.
const (
	SkillOn           = "on"
	SkillNeedsConsent = "needs_consent"
	SkillUnknown      = "unknown_kind"
)

// Describe stores what the calling connection says it can do. It gives nothing:
// a kind is on only when the person agreed to it.
func (s *Service) Describe(ctx context.Context, p *mcpoauth.Principal, version string, skills []aiagentwork.DeclaredSkill, actor mcpoauth.Actor) ([]Described, error) {
	tenant, err1 := shared.IDFromString(p.TenantID)
	person, err2 := shared.IDFromString(p.UserID)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	declared, err := aiagentwork.ParseSkills(version, skills)
	if err != nil {
		return nil, err
	}
	c, changed, err := s.repo.Describe(ctx, tenant, person, p.ClientRef, version, declared)
	if err != nil {
		return nil, err
	}
	out := make([]Described, len(skills))
	for i, d := range skills {
		out[i] = Described{Kind: d.Kind, State: SkillNeedsConsent}
		switch k := aiagentwork.Kind(d.Kind); {
		case !k.Valid():
			out[i].State = SkillUnknown
		case c.May(k):
			out[i].State = SkillOn
		}
	}
	if changed {
		names := make([]string, 0, len(declared))
		for _, k := range aiagentwork.Kinds() {
			if _, ok := declared[k]; ok {
				names = append(names, string(k))
			}
		}
		s.logAudit(ctx, tenant, person, actor, auditapp.NewSuccessEvent(auditdom.ActionMCPAIAgentDescribed, auditdom.ResourceTypeMCPAIAgent, p.ClientRef.String()).
			WithResourceName(p.ClientName).
			WithMessage("The AI agent "+p.ClientName+" says what it can do").
			WithMetadata("kinds", names).WithMetadata("client_id", p.ClientID).WithMetadata("grant_id", p.GrantID))
	}
	return out, nil
}

// GiveInput is what a person gives to an agent of theirs.
type GiveInput struct {
	Tenant, Person, Client shared.ID
	Kind                   aiagentwork.Kind
	Findings               []shared.ID
	Note                   string
	DueOn                  *time.Time
	Independent            bool
	Actor                  mcpoauth.Actor
}

func (s *Service) checkGive(in *GiveInput) error {
	in.Note = strings.TrimSpace(in.Note)
	in.Findings = slices.Clone(in.Findings)
	seen := map[shared.ID]bool{}
	in.Findings = slices.DeleteFunc(in.Findings, func(id shared.ID) bool {
		again := seen[id]
		seen[id] = true
		return again
	})
	switch {
	case !in.Kind.Valid():
		return fmt.Errorf("%w: unknown kind of work", shared.ErrValidation)
	case len(in.Findings) == 0 || len(in.Findings) > aiagentwork.MaxFindings:
		return fmt.Errorf("%w: give between 1 and %d findings", shared.ErrValidation, aiagentwork.MaxFindings)
	case in.DueOn != nil && in.DueOn.Before(s.now().UTC().Truncate(24*time.Hour)):
		return fmt.Errorf("%w: the day it is due has passed", shared.ErrValidation)
	}
	return aiagentwork.CheckNote(in.Note)
}

// Give gives findings to an agent of the caller. The finding is asked about
// first: who cannot open it hears nothing else about it. It returns the batch
// and what became of each finding, in the order of the request.
func (s *Service) Give(ctx context.Context, in GiveInput) (batch shared.ID, out []aiagentwork.Given, err error) {
	if err := s.checkGive(&in); err != nil {
		return batch, nil, err
	}
	a, err := s.aiAgent(ctx, in.Tenant, in.Person, in.Client)
	if err != nil {
		return batch, nil, err
	}
	if a.Off != "" {
		return batch, nil, aiagentwork.ErrOff
	}
	if !a.Work.May(in.Kind) {
		return batch, nil, aiagentwork.ErrKindNotAgreed
	}
	refused, err := s.refused(ctx, in, a)
	if err != nil {
		return batch, nil, err
	}
	free := make([]shared.ID, 0, len(in.Findings))
	for _, f := range in.Findings {
		if refused[f] == "" {
			free = append(free, f)
		}
	}
	batch = shared.NewID()
	given, err := s.repo.Give(ctx, aiagentwork.Gift{Tenant: in.Tenant, Person: in.Person, Client: in.Client, AIAgentName: a.Client.Name,
		Kind: in.Kind, Batch: batch, Note: in.Note, DueOn: in.DueOn, Independent: in.Independent, Findings: free})
	if err != nil {
		return batch, nil, err
	}
	byID := make(map[shared.ID]aiagentwork.Given, len(given))
	made := 0
	for _, g := range given {
		byID[g.Finding] = g
		if g.Outcome == aiagentwork.OutcomeMade {
			made++
		}
	}
	out = make([]aiagentwork.Given, len(in.Findings))
	for i, f := range in.Findings {
		if code := refused[f]; code != "" {
			out[i] = aiagentwork.Given{Finding: f, Outcome: aiagentwork.OutcomeRefused, Code: code}
			continue
		}
		out[i] = byID[f]
	}
	if made > 0 {
		s.auditGiven(ctx, in, a, batch, made, out)
	}
	return batch, out, nil
}

// auditFindings is how many findings the entry about one giving names.
const auditFindings = 20

func (s *Service) auditGiven(ctx context.Context, in GiveInput, a AIAgent, batch shared.ID, made int, out []aiagentwork.Given) {
	e := auditapp.NewSuccessEvent(auditdom.ActionAIWorkGiven, auditdom.ResourceTypeAIWork, batch.String()).
		WithResourceName(a.Client.Name).
		WithMessage(fmt.Sprintf("Work given to the AI agent %s: %d", a.Client.Name, made)).
		WithMetadata("kind", string(in.Kind)).WithMetadata("findings", made).
		WithMetadata("independent", in.Independent).WithMetadata("client_id", a.Client.ClientID)
	var findings, works []string
	for _, g := range out {
		if g.Outcome == aiagentwork.OutcomeMade && len(findings) < auditFindings {
			findings, works = append(findings, g.Finding.String()), append(works, g.Work.String())
		}
	}
	if made == 1 {
		e = e.WithMetadata("finding_id", findings[0]).WithMetadata("work_id", works[0])
	} else {
		e = e.WithMetadata("finding_ids", findings)
	}
	s.logAudit(ctx, in.Tenant, in.Person, in.Actor, e)
}

// refused says which findings are not given, and why.
func (s *Service) refused(ctx context.Context, in GiveInput, a AIAgent) (map[shared.ID]string, error) {
	facts, err := s.repo.Facts(ctx, in.Tenant, in.Findings)
	if err != nil {
		return nil, err
	}
	mine, err := s.scope.ResolveStrict(ctx, in.Tenant)
	if err != nil {
		return nil, err
	}
	may, err := s.scope.FilterFindings(ctx, mine, in.Findings)
	if err != nil {
		return nil, err
	}
	aiAgentMay, err := s.aiAgentSees(ctx, in.Tenant, in.Person, a, in.Findings)
	if err != nil {
		return nil, err
	}
	out := map[shared.ID]string{}
	for _, id := range in.Findings {
		f, there := facts[id]
		switch {
		case !there || !may(id) || f.StaysWithPeople() && s.scope.AssertFindingCampaign(ctx, in.Tenant, id) != nil:
			out[id] = aiagentwork.RefusedNotFound
		case f.Refused() != "":
			out[id] = f.Refused()
		case !aiAgentMay(id):
			out[id] = aiagentwork.RefusedAIAgentCannot
		}
	}
	return out, nil
}

// aiAgentSees tells which findings the connection may read: what its person's own
// assets allow, also when the person reads everything, unless they opened all
// their data to it.
func (s *Service) aiAgentSees(ctx context.Context, tenant, person shared.ID, a AIAgent, findings []shared.ID) (func(shared.ID) bool, error) {
	its, err := s.scope.ResolveForStrict(ctx, tenant, datascope.Caller{UserID: person.String(), APIKey: !a.FullData})
	if err != nil {
		return nil, err
	}
	return s.scope.FilterFindings(ctx, its, findings)
}

// OfFinding lists the work on a finding. The caller has to have checked that the
// person may open it. The note is for its giver, and what a reason says about
// another person is left out.
func (s *Service) OfFinding(ctx context.Context, tenant, person, finding shared.ID) ([]aiagentwork.Work, error) {
	// Somebody who sees every asset passes the data scope for any id, so the
	// finding itself is looked up in the organization.
	facts, err := s.repo.Facts(ctx, tenant, []shared.ID{finding})
	if err != nil {
		return nil, err
	}
	if _, ok := facts[finding]; !ok {
		return nil, aiagentwork.ErrNotFound
	}
	list, err := s.repo.OfFinding(ctx, tenant, finding)
	for i := range list {
		if w := &list[i]; w.GivenBy.IsZero() || w.GivenBy != person {
			w.Note = ""
			if w.StopReason.AboutAPerson() {
				w.StopReason = ""
			}
		}
	}
	return list, err
}

// Stop ends a piece of work: the caller's own, or anybody's in the organization
// for an administrator. Ending it again changes nothing.
func (s *Service) Stop(ctx context.Context, tenant, person, work shared.ID, admin bool, actor mcpoauth.Actor) error {
	stopped, err := s.repo.Stop(ctx, tenant, work, person, admin)
	if err != nil || !stopped {
		return err
	}
	// The work is stopped whatever happens now, and its entry does not depend on
	// a caller who waits.
	own, cancel := context.WithTimeout(context.WithoutCancel(ctx), entryTime)
	err = s.writeAudit(own, tenant, person, actor, auditapp.NewSuccessEvent(auditdom.ActionAIWorkStopped, auditdom.ResourceTypeAIWork, work.String()).
		WithMessage("Work of an AI agent stopped").
		WithMetadata("reason", string(aiagentwork.StoppedByPerson)))
	cancel()
	if err == nil {
		own, cancel = context.WithTimeout(context.WithoutCancel(ctx), markTime)
		err = s.repo.StopRecorded(own, tenant, work)
		cancel()
	}
	if err != nil {
		s.log.Warn("agent work: audit", "error", logger.SanitizeError(err))
	}
	return nil
}

// Writing the entry about a stop and marking it take less together than the
// minute the sweep leaves for them.
const (
	entryTime = 30 * time.Second
	markTime  = 10 * time.Second
)

// EnforcePolicy ends the open work of applications the organization gives none
// any more. It runs after a change of the policy and in the sweep.
func (s *Service) EnforcePolicy(ctx context.Context, tenant shared.ID) error {
	open, err := s.repo.OpenClients(ctx)
	if err != nil {
		return err
	}
	_, err = s.endRefused(ctx, tenant, open[tenant])
	return err
}

func (s *Service) endRefused(ctx context.Context, tenant shared.ID, clients []mcpoauthdom.Client) (ended int, err error) {
	for _, c := range clients {
		off, werr := s.connections.WorkOff(ctx, tenant, c)
		if werr != nil {
			err = errors.Join(err, werr)
			continue
		}
		if off == "" {
			continue
		}
		n, eerr := s.repo.EndOfClient(ctx, tenant, c.ID, aiagentwork.StoppedNotAllowed)
		ended += n
		err = errors.Join(err, eerr)
	}
	return ended, err
}

// endUnseen ends the work of one person and application that the person, or the
// application, has no right to any more. What cannot be read ends nothing.
//
// SECURITY: the sweep has no signed-in caller, and a context without one reads
// everything. So the person is always named here, never taken from the context.
func (s *Service) endUnseen(ctx context.Context, o aiagentwork.OpenWork) (int, error) {
	may, err := s.connections.MayHaveWorkTaken(ctx, o.Tenant, o.Person)
	if err != nil {
		return 0, err
	}
	if !may {
		return s.repo.EndWork(ctx, o.Tenant, o.Person, o.Client, o.Works, aiagentwork.StoppedNoAccess)
	}
	caller, err := s.scope.StoredCaller(ctx, o.Tenant, o.Person)
	if errors.Is(err, datascope.ErrInactivePrincipal) {
		return 0, nil // EndOverdue ends it when they have left
	}
	if err != nil {
		return 0, err
	}
	mine, err := s.scope.ResolveForStrict(ctx, o.Tenant, caller)
	if err != nil {
		return 0, err
	}
	sees, err := s.scope.FilterFindings(ctx, mine, o.Findings)
	if err != nil {
		return 0, err
	}
	aiAgentSees := sees
	// Without a live sign-in nobody reads for the agent, and the person may sign
	// in again.
	if a, err := s.aiAgent(ctx, o.Tenant, o.Person, o.Client); err == nil {
		if aiAgentSees, err = s.aiAgentSees(ctx, o.Tenant, o.Person, a, o.Findings); err != nil {
			return 0, err
		}
	} else if !errors.Is(err, aiagentwork.ErrNotConnected) {
		return 0, err
	}
	var gone []shared.ID
	for i, f := range o.Findings {
		if !sees(f) || !aiAgentSees(f) {
			gone = append(gone, o.Works[i])
		}
	}
	return s.repo.EndWork(ctx, o.Tenant, o.Person, o.Client, gone, aiagentwork.StoppedNoAccess)
}

// The sweep is four steps. Each has its own time, so a long one takes none from
// the next. SweepTime is enough for all of them.
const (
	checkTime = time.Minute
	writeTime = 30 * time.Second
	SweepTime = 5 * time.Minute
)

// within runs one step of the sweep with a time of its own.
func within(ctx context.Context, d time.Duration, step func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	return step(ctx)
}

// Sweep ends open work nobody can do any more, puts every end into the audit
// log, and tells givers what became of their work. One failing part does not hold
// back the others.
func (s *Service) Sweep(ctx context.Context) (n int, err error) {
	for _, step := range []func(context.Context) (int, error){s.endHopeless, s.endRightsLost} {
		err = errors.Join(err, within(ctx, checkTime, func(ctx context.Context) error {
			m, err := step(ctx)
			n += m
			return err
		}))
	}
	err = errors.Join(err, within(ctx, writeTime, s.auditEnds))
	s.tellGivers(ctx)
	return n, err
}

// endHopeless ends open work nobody can do any more, whoever gave it.
func (s *Service) endHopeless(ctx context.Context) (int, error) {
	n, err := s.repo.EndOverdue(ctx)
	open, oerr := s.repo.OpenClients(ctx)
	err = errors.Join(err, oerr)
	for tenant, clients := range open {
		m, perr := s.endRefused(ctx, tenant, clients)
		n += m
		err = errors.Join(err, perr)
	}
	return n, err
}

// endRightsLost ends the work of people who, or whose application, lost a right
// it stands on. When the time does not reach for everybody, the next sweep goes
// on after the last one checked. A server that just started begins anywhere, so
// one that starts often does not always check the same people.
func (s *Service) endRightsLost(ctx context.Context) (n int, err error) {
	open, err := s.repo.OpenWork(ctx)
	if err != nil || len(open) == 0 {
		return 0, err
	}
	who := func(o aiagentwork.OpenWork) string { return o.Tenant.String() + o.Person.String() + o.Client.String() }
	slices.SortFunc(open, func(a, b aiagentwork.OpenWork) int { return strings.Compare(who(a), who(b)) })
	start := rand.IntN(len(open)) //nolint:gosec // any place will do
	if last := s.checkedLast.Load(); last != nil {
		start = 0
		if i := slices.IndexFunc(open, func(o aiagentwork.OpenWork) bool { return who(o) > *last }); i > 0 {
			start = i
		}
	}
	for i := range open {
		o := open[(start+i)%len(open)]
		m, uerr := s.endUnseen(ctx, o)
		n += m
		err = errors.Join(err, uerr)
		over := ctx.Err() != nil
		// A check the time ran out on is the first of the next sweep, unless it
		// had all of the time.
		if !over || i == 0 {
			key := who(o)
			s.checkedLast.Store(&key)
		}
		if over {
			return n, errors.Join(err, ctx.Err())
		}
	}
	return n, err
}

// auditEnds puts work that ended into the audit log. It runs in the sweep only:
// what ends work is often a request about something else, or no request at all,
// and an entry carries whose request it was written in. An entry that cannot be
// written holds back no other; the next sweep tries it again.
func (s *Service) auditEnds(ctx context.Context) error {
	if s.audit == nil {
		return nil
	}
	var (
		failed int
		first  error
	)
	err := s.repo.WriteEnded(ctx, func(e aiagentwork.Ended) error {
		ev := auditapp.NewSuccessEvent(auditdom.ActionAIWorkStopped, auditdom.ResourceTypeAIWork, e.Work.String()).
			WithResourceName(e.AIAgentName).
			WithMessage("Work of an AI agent ended").
			WithMetadata("reason", string(e.Reason)).WithMetadata("kind", string(e.Kind)).
			WithMetadata("finding_id", e.Finding.String()).WithMetadata("ended_at", e.At.UTC().Format(time.RFC3339))
		if !e.ReplacedBy.IsZero() {
			ev = ev.WithMetadata("replaced_by", e.ReplacedBy.String())
		}
		about := auditapp.AuditContext{TenantID: e.Tenant.String()}
		if !e.StoppedBy.IsZero() {
			about.ActorID = e.StoppedBy.String()
		}
		err := s.audit.LogEvent(ctx, about, ev)
		if err != nil {
			if failed++; first == nil {
				first = fmt.Errorf("work %s: %w", e.Work, err)
			}
		}
		return err
	})
	if failed > 0 {
		err = errors.Join(err, fmt.Errorf("%d ends of agent work are not in the audit log yet, the first: %w", failed, first))
	}
	return err
}

// tellGivers sends one notice to each person whose silent work was given to
// another AI agent. It runs in the sweep only: the request that took the work over
// is of somebody else.
func (s *Service) tellGivers(ctx context.Context) {
	if s.notifier == nil {
		return
	}
	err := within(ctx, writeTime, func(ctx context.Context) error {
		return s.repo.TellGivers(ctx, func(t aiagentwork.Told) error { return s.tellGiver(ctx, t) })
	})
	if err != nil {
		s.log.Warn("work given to another AI agent: givers not read", "error", logger.SanitizeError(err))
	}
}

func (s *Service) tellGiver(ctx context.Context, t aiagentwork.Told) error {
	link := "/findings/" + t.Finding.String()
	if t.Findings > 1 {
		link = "/findings"
	}
	body := fmt.Sprintf("%s did not take the findings you gave it (%d) for over an hour, so another AI agent is on it now.", t.AIAgentName, t.Findings)
	msg := notificationdom.Msg("agent_work.given_to_other", "agent", t.AIAgentName, "count", t.Findings)
	to := t.Person
	// A notice that was begun is finished: who marks it has to know.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), markTime)
	defer cancel()
	err := s.notifier.Notify(ctx, notificationdom.NotificationParams{
		TenantID: t.Tenant, Audience: notificationdom.AudienceUser, AudienceID: &to, NotificationType: notificationdom.TypeAIAgentWork,
		Title: "Given to another AI agent", Body: body, Message: msg, Severity: notificationdom.SeverityLow, URL: link,
	})
	if err != nil {
		s.log.Warn("work given to another AI agent: giver not told", "error", logger.SanitizeError(err))
	}
	return err
}

// writeAudit writes an entry about what a person did.
func (s *Service) writeAudit(ctx context.Context, tenant, person shared.ID, actor mcpoauth.Actor, e auditapp.AuditEvent) error {
	if s.audit == nil {
		return nil
	}
	return s.audit.LogEvent(ctx, auditapp.AuditContext{TenantID: tenant.String(), ActorID: person.String(), ActorIP: actor.IP,
		UserAgent: actor.UserAgent, RequestID: actor.RequestID}, e)
}

func (s *Service) logAudit(ctx context.Context, tenant, person shared.ID, actor mcpoauth.Actor, e auditapp.AuditEvent) {
	if err := s.writeAudit(ctx, tenant, person, actor, e); err != nil {
		s.log.Warn("agent work: audit", "error", logger.SanitizeError(err))
	}
}
