// Package accessreview runs the periodic review of who has access to an
// organization. It records what a reviewer saw and decided. It never changes
// anyone's access: a row nobody answers keeps it.
package accessreview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	dom "github.com/openctemio/openctem/server/pkg/domain/accessreview"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// PageSize is the number of rows of one page.
const PageSize = 50

// seesChunk is how many accounts are counted in one query when a review is
// finished.
const seesChunk = 200

// nobody is the viewer of a stored copy: it counts no private program assets,
// so a frozen result reveals none to whoever reads it later.
var nobody = shared.ID{}

// Auditor records audit events.
type Auditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Service is the access review.
type Service struct {
	repo  dom.Repository
	audit Auditor
	now   func() time.Time
}

// NewService returns the service. audit may be nil.
func NewService(repo dom.Repository, audit Auditor) *Service {
	return &Service{repo: repo, audit: audit, now: func() time.Time { return time.Now().UTC() }}
}

func (s *Service) record(ctx context.Context, rv Reviewer, action auditdom.Action, reviewID shared.ID, meta map[string]any) {
	if s.audit == nil {
		return
	}
	ev := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeAccessReview, reviewID.String())
	for k, v := range meta {
		ev = ev.WithMetadata(k, v)
	}
	// A nil logger is the one on the context.
	auditapp.RecordOrWarn(ctx, nil, s.audit, rv.Audit, ev)
}

// Reviewer is who reads or decides.
type Reviewer struct {
	TenantID shared.ID
	UserID   shared.ID
	// Owner reads assets of every bug bounty program.
	Owner bool
	Audit auditapp.AuditContext
}

func (rv Reviewer) viewer() *shared.ID {
	if rv.Owner {
		return nil
	}
	return &rv.UserID
}

// Row is one line of the open review, with the access as it is now.
type Row struct {
	Item dom.Item
	Sees dom.Sees
	// IsSelf marks the reviewer's own row, which they cannot decide.
	IsSelf bool
	// Removed: the subject no longer has a membership or key.
	Removed bool
}

// Page is a page of the open review. Review is nil when none is open.
type Page struct {
	Review *dom.Review
	Last   *dom.Review
	Rows   []Row
	Counts dom.Counts
	// Next is the cursor of the following page; zero at the end.
	Next shared.ID
}

// Start opens a review with one row for everyone who has access.
func (s *Service) Start(ctx context.Context, rv Reviewer) (*dom.Review, error) {
	uid := rv.UserID
	rev := &dom.Review{
		ID: shared.NewID(), TenantID: rv.TenantID, Status: dom.StatusOpen,
		StartedBy: &uid, StartedAt: s.now(),
	}
	err := s.repo.InTx(ctx, func(tx dom.Repository) error {
		if err := tx.Create(ctx, rev); err != nil {
			return err
		}
		return s.sync(ctx, tx, rev)
	})
	if err != nil {
		return nil, err
	}
	s.record(ctx, rv, auditdom.ActionAccessReviewStarted, rev.ID, nil)
	return rev, nil
}

// sync adds a row for every subject the review does not have yet.
func (s *Service) sync(ctx context.Context, repo dom.Repository, rev *dom.Review) error {
	subjects, err := repo.Subjects(ctx, rev.TenantID, dom.SubjectQuery{NotIn: &rev.ID})
	if err != nil || len(subjects) == 0 {
		return err
	}
	ids := make([]shared.ID, len(subjects))
	for i, sub := range subjects {
		ids[i] = sub.SubjectID
	}
	prev, reviewed, err := s.previous(ctx, repo, rev.TenantID, ids)
	if err != nil {
		return err
	}
	items := make([]dom.Item, len(subjects))
	for i, sub := range subjects {
		items[i] = dom.Item{
			ReviewID: rev.ID, SubjectID: sub.SubjectID, MemberID: sub.MemberID, Kind: sub.Access.Kind,
			UserID: sub.UserID, APIKeyID: sub.APIKeyID, Name: sub.Name, Email: sub.Email,
			Decision: dom.DecisionPending,
		}
		s.observe(&items[i], sub.Access, prev, reviewed)
	}
	return repo.AddItems(ctx, rev.TenantID, items)
}

// observe puts the access as it is now on a row.
func (s *Service) observe(it *dom.Item, now dom.Snapshot, prev map[shared.ID]dom.Snapshot, reviewed bool) {
	var before *dom.Snapshot
	if p, ok := prev[it.SubjectID]; ok {
		before = &p
	}
	it.Snapshot = now
	it.Version = now.Version()
	it.Flags = dom.Flags(now, before, reviewed, s.now())
	it.ToCheck = len(it.Flags) > 0
}

// previous is the access the last finished review recorded for these
// subjects, and whether there is such a review.
func (s *Service) previous(ctx context.Context, repo dom.Repository, tenantID shared.ID, ids []shared.ID) (map[shared.ID]dom.Snapshot, bool, error) {
	last, err := repo.LastFinished(ctx, tenantID)
	if err != nil || last == nil {
		return nil, false, err
	}
	items, err := repo.Items(ctx, tenantID, last.ID, dom.ItemQuery{SubjectIDs: ids})
	if err != nil {
		return nil, false, err
	}
	out := make(map[shared.ID]dom.Snapshot, len(items))
	for _, it := range items {
		if it.Decision != dom.DecisionRemoved {
			out[it.SubjectID] = it.Snapshot
		}
	}
	return out, true, nil
}

// Current returns a page of the open review.
func (s *Service) Current(ctx context.Context, rv Reviewer, toCheck bool, after shared.ID) (*Page, error) {
	rev, err := s.repo.Open(ctx, rv.TenantID, false)
	if err != nil {
		return nil, err
	}
	last, err := s.repo.LastFinished(ctx, rv.TenantID)
	if err != nil {
		return nil, err
	}
	page := &Page{Review: rev, Last: last, Rows: []Row{}}
	if rev == nil {
		return page, nil
	}
	// People who joined since the start are part of it too.
	if err := s.sync(ctx, s.repo, rev); err != nil {
		return nil, err
	}
	items, err := s.repo.Items(ctx, rv.TenantID, rev.ID, dom.ItemQuery{ToCheck: &toCheck, After: after, Limit: PageSize + 1})
	if err != nil {
		return nil, err
	}
	if len(items) > PageSize {
		items = items[:PageSize]
		page.Next = items[PageSize-1].SubjectID
	}
	if page.Counts, err = s.repo.Counts(ctx, rv.TenantID, rev.ID); err != nil {
		return nil, err
	}
	live, err := s.live(ctx, s.repo, rv.TenantID, items)
	if err != nil {
		return nil, err
	}
	sees, err := s.repo.Sees(ctx, rv.TenantID, userIDs(items), rv.viewer())
	if err != nil {
		return nil, err
	}
	prev, reviewed, err := s.previous(ctx, s.repo, rv.TenantID, subjectIDs(items))
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		row := Row{Item: it, IsSelf: it.UserID != nil && *it.UserID == rv.UserID}
		if sub, ok := live[it.SubjectID]; ok {
			s.observe(&row.Item, sub.Access, prev, reviewed)
			// The group of a row does not move while it is being paged.
			row.Item.ToCheck = it.ToCheck
			row.Item.Name, row.Item.Email = sub.Name, sub.Email
		} else {
			row.Removed = true
		}
		row.Item.Can = row.Item.Snapshot.RoleNames()
		if it.UserID != nil && !row.Removed {
			row.Sees = sees[*it.UserID]
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (s *Service) live(ctx context.Context, repo dom.Repository, tenantID shared.ID, items []dom.Item) (map[shared.ID]dom.Subject, error) {
	subjects, err := repo.Subjects(ctx, tenantID, dom.SubjectQuery{IDs: subjectIDs(items)})
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]dom.Subject, len(subjects))
	for _, sub := range subjects {
		out[sub.SubjectID] = sub
	}
	return out, nil
}

func subjectIDs(items []dom.Item) []shared.ID {
	out := make([]shared.ID, len(items))
	for i, it := range items {
		out[i] = it.SubjectID
	}
	return out
}

func userIDs(items []dom.Item) []shared.ID {
	out := make([]shared.ID, 0, len(items))
	for _, it := range items {
		if it.UserID != nil {
			out = append(out, *it.UserID)
		}
	}
	return out
}

// Decision is what the reviewer answered for one row.
type Decision struct {
	MemberID      shared.ID
	Decision      dom.Decision
	AccessVersion string
}

// Result of one decision.
type Result struct {
	MemberID shared.ID
	Outcome  dom.Outcome
}

// Decide records "keep" for rows of the open review. A row whose access
// changed since it was read, or that must be looked at on its own, is left
// undecided and said so; the others are kept.
func (s *Service) Decide(ctx context.Context, rv Reviewer, decisions []Decision) ([]Result, error) {
	if len(decisions) == 0 || len(decisions) > dom.MaxDecisions {
		return nil, dom.ErrDecisions
	}
	ids := make([]shared.ID, 0, len(decisions))
	versions := make(map[shared.ID]string, len(decisions))
	for _, d := range decisions {
		if d.Decision != dom.DecisionKeep {
			return nil, dom.ErrDecisions
		}
		if _, seen := versions[d.MemberID]; !seen {
			ids = append(ids, d.MemberID)
		}
		versions[d.MemberID] = d.AccessVersion
	}

	var (
		results  []Result
		reviewID shared.ID
		kept     []string
	)
	err := s.repo.InTx(ctx, func(tx dom.Repository) error {
		results, kept = results[:0], kept[:0]
		rev, err := tx.Open(ctx, rv.TenantID, true)
		if err != nil {
			return err
		}
		if rev == nil {
			return dom.ErrNoneOpen
		}
		reviewID = rev.ID
		items, err := tx.Items(ctx, rv.TenantID, rev.ID, dom.ItemQuery{MemberIDs: ids})
		if err != nil {
			return err
		}
		byMember := make(map[shared.ID]dom.Item, len(items))
		for _, it := range items {
			if it.UserID != nil && *it.UserID == rv.UserID {
				return dom.ErrSelfReview
			}
			byMember[it.MemberID] = it
		}
		live, err := s.live(ctx, tx, rv.TenantID, items)
		if err != nil {
			return err
		}
		sees, err := tx.Sees(ctx, rv.TenantID, userIDs(items), &nobody)
		if err != nil {
			return err
		}
		prev, reviewed, err := s.previous(ctx, tx, rv.TenantID, subjectIDs(items))
		if err != nil {
			return err
		}
		for _, id := range ids {
			outcome, err := s.keep(ctx, tx, rv, byMember, live, sees, prev, reviewed, id, versions[id], len(ids) > 1)
			if err != nil {
				return err
			}
			results = append(results, Result{MemberID: id, Outcome: outcome})
			if outcome == dom.OutcomeKept {
				kept = append(kept, id.String())
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(kept) > 0 {
		s.record(ctx, rv, auditdom.ActionAccessReviewDecided, reviewID,
			map[string]any{"decision": string(dom.DecisionKeep), "member_ids": kept})
	}
	return results, nil
}

func (s *Service) keep(ctx context.Context, tx dom.Repository, rv Reviewer, items map[shared.ID]dom.Item,
	live map[shared.ID]dom.Subject, sees map[shared.ID]dom.Sees, prev map[shared.ID]dom.Snapshot, reviewed bool,
	memberID shared.ID, version string, bulk bool,
) (dom.Outcome, error) {
	it, ok := items[memberID]
	if !ok {
		return dom.OutcomeNotFound, nil
	}
	sub, ok := live[it.SubjectID]
	if !ok {
		return dom.OutcomeChanged, nil
	}
	s.observe(&it, sub.Access, prev, reviewed)
	switch {
	case it.Version != version:
		return dom.OutcomeChanged, nil
	case bulk && it.ToCheck:
		return dom.OutcomeNeedsSingleCheck, nil
	}
	uid, now := rv.UserID, s.now()
	it.Decision, it.DecidedBy, it.DecidedAt = dom.DecisionKeep, &uid, &now
	it.Can = it.Snapshot.RoleNames()
	it.Sees = stored(it, sees)
	return dom.OutcomeKept, tx.SaveItem(ctx, rv.TenantID, it)
}

// stored is the copy of "sees" a row keeps.
func stored(it dom.Item, sees map[shared.ID]dom.Sees) *dom.Sees {
	var v dom.Sees
	if it.UserID != nil {
		v = sees[*it.UserID]
	}
	return &v
}

// Finish freezes the open review and returns it with the rows nobody
// checked. They keep their access.
func (s *Service) Finish(ctx context.Context, rv Reviewer) (*dom.Review, []dom.Item, error) {
	var (
		rev       *dom.Review
		unchecked []dom.Item
	)
	err := s.repo.InTx(ctx, func(tx dom.Repository) error {
		var err error
		unchecked = []dom.Item{}
		if rev, err = tx.Open(ctx, rv.TenantID, true); err != nil {
			return err
		}
		if rev == nil {
			return dom.ErrNoneOpen
		}
		if err := s.sync(ctx, tx, rev); err != nil {
			return err
		}
		items, err := tx.Items(ctx, rv.TenantID, rev.ID, dom.ItemQuery{})
		if err != nil {
			return err
		}
		if err := s.close(ctx, tx, rv.TenantID, items); err != nil {
			return err
		}
		for _, it := range items {
			if it.Decision == dom.DecisionNotChecked || it.Decision == dom.DecisionChanged {
				unchecked = append(unchecked, it)
			}
		}
		uid, now := rv.UserID, s.now()
		rev.Status, rev.FinishedBy, rev.FinishedAt = dom.StatusFinished, &uid, &now
		rev.ResultHash = ResultHash(items)
		return tx.Finish(ctx, rev)
	})
	if err != nil {
		return nil, nil, err
	}
	s.record(ctx, rv, auditdom.ActionAccessReviewFinished, rev.ID,
		map[string]any{"result_hash": rev.ResultHash, "not_checked": len(unchecked)})
	return rev, unchecked, nil
}

// close settles every undecided row: gone, changed since it was listed, or
// not checked.
func (s *Service) close(ctx context.Context, tx dom.Repository, tenantID shared.ID, items []dom.Item) error {
	var pending []int
	for i := range items {
		if items[i].Decision == dom.DecisionPending {
			pending = append(pending, i)
		}
	}
	for chunk := range slices.Chunk(pending, seesChunk) {
		rows := make([]dom.Item, len(chunk))
		for j, i := range chunk {
			rows[j] = items[i]
		}
		live, err := s.live(ctx, tx, tenantID, rows)
		if err != nil {
			return err
		}
		sees, err := tx.Sees(ctx, tenantID, userIDs(rows), &nobody)
		if err != nil {
			return err
		}
		for _, i := range chunk {
			it := &items[i]
			sub, ok := live[it.SubjectID]
			switch {
			case !ok:
				it.Decision = dom.DecisionRemoved
			case sub.Access.Version() != it.Version:
				it.Decision = dom.DecisionChanged
				it.Snapshot, it.Version = sub.Access, sub.Access.Version()
			default:
				it.Decision = dom.DecisionNotChecked
			}
			it.Can = it.Snapshot.RoleNames()
			if ok {
				it.Sees = stored(*it, sees)
			}
			if err := tx.SaveItem(ctx, tenantID, *it); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResultHash identifies a finished result. Names and addresses are not part
// of it, so erasing a person's data later does not break it. items are
// ordered by subject.
func ResultHash(items []dom.Item) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, it := range items {
		_ = enc.Encode([]any{it.SubjectID.String(), it.Kind, it.Decision, it.Version, it.Can, it.Sees, idText(it.DecidedBy)})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func idText(id *shared.ID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

// Export returns a finished review with its rows and records who took it.
func (s *Service) Export(ctx context.Context, rv Reviewer, reviewID shared.ID) (*dom.Review, []dom.Item, error) {
	rev, err := s.repo.Get(ctx, rv.TenantID, reviewID)
	if err != nil {
		return nil, nil, err
	}
	if rev.Status != dom.StatusFinished {
		return nil, nil, dom.ErrNotFinished
	}
	items, err := s.repo.Items(ctx, rv.TenantID, rev.ID, dom.ItemQuery{})
	if err != nil {
		return nil, nil, fmt.Errorf("access review result: %w", err)
	}
	s.record(ctx, rv, auditdom.ActionAccessReviewExported, rev.ID, map[string]any{"rows": len(items)})
	return rev, items, nil
}
