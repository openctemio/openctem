package aicheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Caller is the person who reads or decides, with what their request may do.
type Caller struct {
	Tenant, Person shared.ID
	// Admin: an owner or administrator, who sees the checks of everybody.
	Admin bool
	// Scope is their data scope; nil: every finding of the organization.
	Scope *shared.DataScope
	// What the dismissal and the status change ask of the request.
	CanApprove, ByAutomation              bool
	StatusAllowed, Verifies, AppliesFixes bool
	// MayAsk and MayDecide: the permissions of the routes, for Actions.
	MayAsk, MayDecide bool
	// Audit is who asked, as the audit log names them.
	Audit audit.AuditContext
}

// Order is what the person wants done.
type Order struct {
	Choice aicheckdom.Choice
	// Reason decides one reason of the group only, Finding one finding only.
	Reason        string
	Finding       shared.ID
	Note          string
	ClosureReason string

	// Check, Findings and Key are filled in for the Decider. Key is the same when
	// the same decision is carried out again.
	Check    shared.ID
	Findings []shared.ID
	Key      string
	// Model gave the answers.
	Model string
}

// Came is what came of an order, or would.
type Came struct {
	Done     []shared.ID
	Approval int
	Skipped  map[shared.ID]string
	Bulk     shared.ID
	// StepUp: the person has to sign in again first. NoteMin is the shortest note.
	StepUp  bool
	NoteMin int
	// Dismissal is what the existing dismissal said.
	Dismissal *finding.BulkDismissResult
}

// Decided is a decision that was carried out now, or earlier with this token.
type Decided struct {
	aicheckdom.Decision
	// Now: this call carried it out.
	Now   bool
	Model string
}

// Decider carries out what people decide: the existing dismissal and status
// change of several findings, with their rights, limits and approvals.
type Decider interface {
	Try(ctx context.Context, c Caller, o Order) (Came, error)
	Carry(ctx context.Context, c Caller, o Order) (Came, error)
}

// Results shows the answers of a check in groups and takes people's decisions.
type Results struct {
	checks   aicheckdom.Store
	groups   aicheckdom.Groups
	describe Describer
	decider  Decider
}

// NewResults returns the service.
func NewResults(checks aicheckdom.Store, groups aicheckdom.Groups, describe Describer, decider Decider) *Results {
	return &Results{checks: checks, groups: groups, describe: describe, decider: decider}
}

// View is a group with its findings, the dangerous ones first.
type View struct {
	Group    aicheckdom.Group
	Findings []aicheckdom.GroupFinding
	// Sample is what the person has to open before the group can be decided.
	Sample []aicheckdom.GroupFinding
	// Reasons of the whole group, the most frequent first.
	Reasons []ReasonCount
	// PerReason: the group is decided for one reason at a time.
	PerReason bool
}

// ReasonCount is one reason of a group, with a quote of one of its findings.
type ReasonCount struct {
	Key, Quote        string
	Findings, Waiting int
}

// Preview is what a decision would do, for exactly the findings of its token.
type Preview struct {
	Token string
	// Done at once, Approval by a second person, NotAllowed refused by the rules.
	Done, Approval, NotAllowed int
	// Changed since their answer, OneByOne too dangerous to dismiss together,
	// Remaining for the next decision.
	Changed, OneByOne, Remaining int
	StepUpRequired               bool
	NoteMinLength                int
}

// Groups lists the groups with what the caller may open of them, of one answer
// and one reason for Cannot tell when they are given.
func (r *Results) Groups(ctx context.Context, c Caller, check shared.ID, v aicheckdom.Verdict, why aicheckdom.Why, limit, offset int) ([]aicheckdom.Group, error) {
	if _, err := readable(ctx, r.checks, c, check); err != nil {
		return nil, err
	}
	return r.groups.Groups(ctx, c.Tenant, check, c.Person, c.Scope, v, why, limit, offset)
}

// OneByOne lists what the caller has to dismiss one by one, across the groups.
func (r *Results) OneByOne(ctx context.Context, c Caller, check shared.ID, limit, offset int) ([]aicheckdom.Single, int, error) {
	if _, err := readable(ctx, r.checks, c, check); err != nil {
		return nil, 0, err
	}
	return r.groups.OneByOne(ctx, c.Tenant, check, c.Person, c.Scope, limit, offset)
}

// Part chooses findings of a group. Empty: all of them.
type Part struct {
	Reason string
	// OneByOne: only those that wait and are too serious to dismiss together.
	OneByOne bool
}

func (p Part) of(rows []aicheckdom.GroupFinding) (out []aicheckdom.GroupFinding) {
	for _, x := range rows {
		if (p.Reason == "" || x.Reason == p.Reason) && (!p.OneByOne || x.Waiting && x.Dangerous()) {
			out = append(out, x)
		}
	}
	return out
}

// Group shows one group, or a part of it.
func (r *Results) Group(ctx context.Context, c Caller, check shared.ID, key string, part Part) (*View, error) {
	if _, err := readable(ctx, r.checks, c, check); err != nil {
		return nil, err
	}
	g, rows, err := r.groups.Group(ctx, c.Tenant, check, c.Person, c.Scope, key)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(rows, aicheckdom.MoreDangerous)
	v := &View{Group: *g, Reasons: reasonsOf(rows)}
	if len(Part{Reason: part.Reason}.of(rows)) == 0 {
		return nil, shared.ErrNotFound
	}
	v.Findings = part.of(rows)
	sample, perReason := aicheckdom.Sample(itemsOf(rows, part.Reason))
	v.PerReason = perReason
	for _, s := range sample {
		i := slices.IndexFunc(rows, func(x aicheckdom.GroupFinding) bool { return x.Finding == s.Finding })
		v.Sample = append(v.Sample, rows[i])
	}
	return v, nil
}

func reasonsOf(rows []aicheckdom.GroupFinding) (out []ReasonCount) {
	at := map[string]int{}
	for _, x := range rows {
		i, ok := at[x.Reason]
		if !ok {
			i = len(out)
			at[x.Reason] = i
			out = append(out, ReasonCount{Key: x.Reason, Quote: x.Quote})
		}
		out[i].Findings++
		if x.Waiting {
			out[i].Waiting++
		}
	}
	slices.SortStableFunc(out, func(a, b ReasonCount) int { return b.Findings - a.Findings })
	return out
}

// Open shows the answer of a finding; the finding counts as opened then.
func (r *Results) Open(ctx context.Context, c Caller, check, finding shared.ID) (*aicheckdom.Opened, error) {
	if _, err := readable(ctx, r.checks, c, check); err != nil {
		return nil, err
	}
	o, err := r.groups.Open(ctx, c.Tenant, check, finding, c.Person, c.Scope)
	if err != nil {
		return nil, err
	}
	now, err := r.describe.Describe(ctx, c.Tenant, []shared.ID{finding})
	if err != nil {
		return nil, fmt.Errorf("describe finding: %w", err)
	}
	// One that is closed meanwhile is not described, and not changed for that.
	o.Changed = len(now) == 1 && now[0].LeftOut == "" && now[0].Input != o.Input
	return o, nil
}

func itemsOf(rows []aicheckdom.GroupFinding, reason string) []aicheckdom.GroupItem {
	out := make([]aicheckdom.GroupItem, 0, len(rows))
	for _, x := range rows {
		if reason == "" || x.Reason == reason {
			out = append(out, aicheckdom.GroupItem{Finding: x.Finding, Reason: x.Reason})
		}
	}
	return out
}

// Preview says what a decision would do. It changes nothing.
func (r *Results) Preview(ctx context.Context, c Caller, check shared.ID, key string, o Order) (Preview, error) {
	p, _, take, err := r.selection(ctx, c, check, key, o)
	if err != nil || len(take) == 0 {
		return p, err
	}
	o.Check, o.Findings = check, take
	came, err := r.decider.Try(ctx, c, o)
	if err != nil {
		return p, err
	}
	p.Done, p.Approval, p.NotAllowed = len(came.Done), came.Approval, len(came.Skipped)
	p.StepUpRequired, p.NoteMinLength = came.StepUp, came.NoteMin
	p.Token = strings.Join([]string{shared.NewID().String(), orderHash(c, check, key, o), setHash(take)}, ".")
	return p, nil
}

// selection picks the findings of a decision: those that still wait, whose
// content is what the answer was about, at most as many as one decision takes.
func (r *Results) selection(ctx context.Context, c Caller, check shared.ID, key string, o Order) (p Preview, g *aicheckdom.Group, take []shared.ID, err error) {
	s, err := readable(ctx, r.checks, c, check)
	if err != nil {
		return p, nil, nil, err
	}
	g, rows, err := r.groups.Group(ctx, c.Tenant, check, c.Person, c.Scope, key)
	if err != nil {
		return p, nil, nil, err
	}
	if !s.Prepare {
		return p, nil, nil, aicheckdom.ErrAdviseOnly
	}
	// SECURITY: a dismissal rests on evidence. "Real" and "Cannot tell" are no
	// ground for one.
	switch {
	case o.Choice == aicheckdom.ChoiceFalsePositive && g.Verdict == aicheckdom.LikelyFalsePositive:
	case o.Choice == aicheckdom.ChoiceReal && g.Verdict != aicheckdom.CannotTell:
	default:
		return p, nil, nil, aicheckdom.ErrNotFromThis
	}
	opened := map[shared.ID]bool{}
	for _, x := range rows {
		opened[x.Finding] = x.Opened
	}
	single := !o.Finding.IsZero()
	if single {
		if seen, ok := opened[o.Finding]; !ok {
			return p, nil, nil, shared.ErrNotFound
		} else if !seen {
			return p, nil, nil, aicheckdom.ErrNotOpened
		}
	} else if err := aicheckdom.MayDecide(itemsOf(rows, o.Reason), opened); err != nil {
		return p, nil, nil, err
	}
	var left []aicheckdom.GroupFinding
	for _, x := range rows {
		switch {
		case !x.Waiting || o.Reason != "" && x.Reason != o.Reason || single && x.Finding != o.Finding:
		case !single && o.Choice == aicheckdom.ChoiceFalsePositive && x.Dangerous():
			p.OneByOne++
		default:
			left = append(left, x)
		}
	}
	for len(left) > 0 && len(take) < aicheckdom.MostDecided {
		n := min(len(left), aicheckdom.MostDecided-len(take))
		same, err := r.unchanged(ctx, c.Tenant, left[:n])
		if err != nil {
			return p, nil, nil, err
		}
		take, left = append(take, same...), left[n:]
		p.Changed += n - len(same)
	}
	p.Remaining = len(left)
	return p, g, take, nil
}

// unchanged keeps the findings that are what they were when they got the answer.
func (r *Results) unchanged(ctx context.Context, tenant shared.ID, rows []aicheckdom.GroupFinding) ([]shared.ID, error) {
	ids := make([]shared.ID, len(rows))
	was := make(map[shared.ID]string, len(rows))
	for i, x := range rows {
		ids[i], was[x.Finding] = x.Finding, x.Input
	}
	now, err := r.describe.Describe(ctx, tenant, ids)
	if err != nil {
		return nil, fmt.Errorf("describe findings: %w", err)
	}
	is := make(map[shared.ID]bool, len(now))
	for _, it := range now {
		is[it.Finding] = it.LeftOut == "" && it.Input != "" && it.Input == was[it.Finding]
	}
	return slices.DeleteFunc(ids, func(id shared.ID) bool { return !is[id] }), nil
}

// Decide carries out what the person saw in the preview, for exactly that set.
// The same token again gives the same reply. With an error and a decision, the
// findings are decided and only its record is not written: the same token writes
// it. Now says that this call decided them.
func (r *Results) Decide(ctx context.Context, c Caller, check shared.ID, key string, o Order, token string) (*Decided, error) {
	// Before the token: whoever may not read the check learns nothing of it.
	if _, err := readable(ctx, r.checks, c, check); err != nil {
		return nil, err
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] != orderHash(c, check, key, o) {
		return nil, aicheckdom.ErrSetChanged
	}
	id, err := shared.IDFromString(parts[0])
	if err != nil {
		return nil, aicheckdom.ErrSetChanged
	}
	d, err := r.groups.Decision(ctx, c.Tenant, id)
	if err == nil {
		switch {
		case d.Token != token, !d.Finished && len(d.Findings) == 0: // others decided them meanwhile
			return nil, aicheckdom.ErrSetChanged
		case d.Finished:
			return &Decided{Decision: *d}, nil
		}
		return r.finish(ctx, c, *d, o)
	}
	if !errors.Is(err, shared.ErrNotFound) {
		return nil, err
	}
	_, g, take, err := r.selection(ctx, c, check, key, o)
	if err != nil {
		return nil, err
	}
	if len(take) == 0 || setHash(take) != parts[2] {
		return nil, aicheckdom.ErrSetChanged
	}
	next := aicheckdom.Decision{ID: id, Check: check, Person: c.Person, Group: *g, Reason: o.Reason, Choice: o.Choice, Token: token, Findings: take}
	if err := r.groups.Claim(ctx, c.Tenant, next); err != nil {
		return nil, err
	}
	done, err := r.carry(ctx, c, next, o, true)
	if err != nil && done == nil {
		// Refused, or it cannot be done now: the findings wait again.
		return nil, errors.Join(err, r.groups.Drop(context.WithoutCancel(ctx), c.Tenant, id))
	}
	return done, err
}

// finish goes on with a decision that was cut off, or whose record failed. The
// dismissal knows its key and gives its first result again. A change of status
// has none, so what moved already is not asked for again.
func (r *Results) finish(ctx context.Context, c Caller, d aicheckdom.Decision, o Order) (*Decided, error) {
	if o.Choice != aicheckdom.ChoiceReal || len(d.Moved) == 0 {
		return r.carry(ctx, c, d, o, false)
	}
	rest := slices.DeleteFunc(slices.Clone(d.Findings), func(f shared.ID) bool { return slices.Contains(d.Moved, f) })
	if len(rest) > 0 {
		d.Findings = rest
		return r.carry(ctx, c, d, o, false)
	}
	return r.record(ctx, c, d, Came{})
}

func (r *Results) carry(ctx context.Context, c Caller, d aicheckdom.Decision, o Order, first bool) (*Decided, error) {
	s, err := r.checks.Get(ctx, c.Tenant, d.Check)
	if err != nil {
		return nil, err
	}
	o.Model = s.Model
	o.Findings, o.Check, o.Key = d.Findings, d.Check, "ai-check:"+d.ID.String()
	came, err := r.decider.Carry(ctx, c, o)
	if err != nil {
		return nil, err
	}
	out, err := r.record(ctx, c, d, came)
	out.Model = o.Model
	// A later call that decided nothing itself: the one that did has said so.
	out.Now = first || len(came.Done)+came.Approval > 0 && (came.Dismissal == nil || !came.Dismissal.Replay)
	return out, err
}

// record writes what came of a decision. The findings are decided by now, so an
// error comes with the decision, and nothing is given back.
func (r *Results) record(ctx context.Context, c Caller, d aicheckdom.Decision, came Came) (*Decided, error) {
	d.Finished, d.Bulk, d.Counts = true, came.Bulk, map[string]int{}
	notDone := make([]shared.ID, 0, len(came.Skipped))
	for f, why := range came.Skipped {
		notDone = append(notDone, f)
		d.Counts[why]++
	}
	if n := len(came.Done) + len(d.Moved); n > 0 {
		d.Counts["done"] = n
	}
	if came.Approval > 0 {
		d.Counts["approval"] = came.Approval
	}
	return &Decided{Decision: d}, r.groups.FinishDecision(context.WithoutCancel(ctx), c.Tenant, d, notDone)
}

func orderHash(c Caller, check shared.ID, key string, o Order) string {
	return hashText(c.Tenant.String(), c.Person.String(), check.String(), key, string(o.Choice), o.Reason, o.Finding.String(), o.Note, o.ClosureReason)
}

func setHash(ids []shared.ID) string {
	all := make([]string, len(ids))
	for i, id := range ids {
		all[i] = id.String()
	}
	slices.Sort(all)
	return hashText(all...)
}

func hashText(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}
