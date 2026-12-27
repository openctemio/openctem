package jira

// Asking Jira for changes (docs/specs/jira-changes-without-webhook.md).

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// How often a connection is read: ReadEvery without a working webhook,
// ReadEveryWithWebhook as a safety net while signed messages arrive
// (WebhookSilence after the last one it no longer counts as working).
const (
	ReadEvery            = 2 * time.Minute
	ReadEveryWithWebhook = 15 * time.Minute
	WebhookSilence       = 24 * time.Hour
)

// Problems of a read (jira_change_reads.problem); the console words them.
const (
	ReadProblemConnection  = "not_connected"
	ReadProblemNoToken     = "no_token"
	ReadProblemLogin       = "login_refused"
	ReadProblemNoAccess    = "no_access"
	ReadProblemProject     = "project_not_visible"
	ReadProblemNoProject   = "no_project"
	ReadProblemUnsupported = "not_supported"
	ReadProblemRateLimit   = "too_many_requests"
	ReadProblemUnreachable = "unreachable"
	ReadProblemApply       = "not_applied"
	ReadProblemLate        = "late"
)

// errNoReadClient: the connection could not be opened, so nothing was asked
// (not connected, a wrong address, an unknown host).
var errNoReadClient = errors.New("jira: the connection cannot be opened")

// ChangedIssue is a ticket the search found: nothing but who and when.
type ChangedIssue struct {
	ID, Key string
	Updated time.Time
}

// HistoryEntry is one entry of a ticket's history.
type HistoryEntry struct {
	ID     string
	At     time.Time
	Author WebhookUser
	Items  []ChangeItem
}

// IssueHistory is a linked ticket as it is now, with its status, resolution
// and assignee history, oldest first.
type IssueHistory struct {
	ID, Key, TypeID string
	Status          ticketmap.WorkflowStatus
	Resolution      string
	Entries         []HistoryEntry
}

// ChangeClient is what reading changes needs from a tracker client.
type ChangeClient interface {
	// OwnAccount is the account of the connection; a refused login is an error.
	OwnAccount(ctx context.Context) (string, error)
	// ServerTime is the tracker's clock.
	ServerTime(ctx context.Context) (time.Time, error)
	// ChangedIssues lists tickets of the projects updated in the last
	// minutes, oldest change first, at most max.
	ChangedIssues(ctx context.Context, projects []string, minutes, max int) ([]ChangedIssue, error)
	// IssueHistories reads the tickets; one that cannot be seen is left out.
	IssueHistories(ctx context.Context, ids []string) ([]IssueHistory, error)
	// StatusCategories maps each status id to its category.
	StatusCategories(ctx context.Context) (map[string]string, error)
	// IssueComments lists a ticket's newest comments, at most max.
	IssueComments(ctx context.Context, issueID string, max int) ([]WebhookComment, error)
}

// ChangeRead is one leased read of a connection.
type ChangeRead struct {
	TenantID, IntegrationID shared.ID
	Lease                   shared.ID
	// StartedAt is when the switch was turned on (our clock).
	StartedAt time.Time
	// ReadFrom is the place per project (the tracker's clock).
	ReadFrom map[string]time.Time
	Failures int
	// WebhookWorks: a signed message arrived within WebhookSilence.
	WebhookWorks bool
}

// ReadResult is what a round leaves behind.
type ReadResult struct {
	ReadFrom   map[string]time.Time
	OwnAccount string
	// Read: Jira answered and everything it told is stored.
	Read bool
	// Problem is "" when every project was read.
	Problem, ProblemProject string
	// NextIn is the time to the next round; with Wait nothing starts it earlier.
	NextIn time.Duration
	Wait   bool
}

// ReadState is a connection's stored reading state.
type ReadState struct {
	FollowsTicket bool
	// Disabled: the connection itself is switched off.
	Disabled     bool
	HasLinks     bool
	WebhookWorks bool

	StartedAt            time.Time
	LastSuccessAt        *time.Time
	LastMessageAt        *time.Time
	LastIgnoredMessageAt *time.Time
	Failures             int
	Problem              string
	ProblemProject       string
}

// Bounds of one round.
const (
	// readOverlap is read again each round: the search shows a change
	// seconds to minutes late.
	readOverlap = 15 * time.Minute
	// readStuckSpan is the least time a full list must cover to go on from its
	// end; readSearchGrowth is how much longer than usual a list may get.
	readStuckSpan    = 3 * time.Minute
	readSearchGrowth = 8
	// readChunk tickets are read and held in memory at a time.
	readChunk = 100
	// readCommentTickets is how many tickets' comments one round reads.
	readCommentTickets = 100
	readCommentsMax    = 100
	// readBudget is when a round stops and leaves the rest to the next one,
	// which then starts after readAgain.
	readBudget = 60 * time.Second
	readAgain  = 30 * time.Second
	readMaxGap = time.Hour
	// readLinkSlack covers the seconds by which the two clocks are compared.
	readLinkSlack = 2 * time.Second
)

// readSearchSize is the most tickets one search lists (id, key, time).
var readSearchSize = 5000 //nolint:gochecknoglobals // lowered in tests

// readRound is the state of one round.
type readRound struct {
	s       *SyncService
	r       ChangeRead
	client  ChangeClient
	in      inboundRef
	began   time.Time
	jiraNow time.Time     // the tracker's clock when the round began
	clock   time.Duration // the tracker's clock minus ours
	started time.Time     // when the switch was turned on, tracker's clock

	categories map[string]string
	comments   int   // tickets whose comments were read
	notApplied error // the last change that could not be stored
}

// trackerError marks a failed request to the tracker, so it is told apart
// from a change that could not be stored.
type trackerError struct {
	err error
	// search: the search itself was refused, not a later request.
	search bool
}

// projectRefused reports a search that names a project the account does not
// know.
func projectRefused(err error) bool {
	var te *trackerError
	return errors.As(err, &te) && te.search && trackerStatus(err) == http.StatusBadRequest
}

func (e *trackerError) Error() string { return e.err.Error() }
func (e *trackerError) Unwrap() error { return e.err }

// ReadChanges reads what changed on a connection's linked tickets since the
// last round and applies it. The place of a project moves only when all of
// its changes up to there are stored.
func (s *SyncService) ReadChanges(ctx context.Context, r ChangeRead) ReadResult {
	res := ReadResult{ReadFrom: maps.Clone(r.ReadFrom), NextIn: ReadEvery}
	if res.ReadFrom == nil {
		res.ReadFrom = map[string]time.Time{}
	}
	if r.WebhookWorks {
		res.NextIn = ReadEveryWithWebhook
	}
	res.NextIn = nextTurn(r.IntegrationID, s.clockNow(), res.NextIn)

	rd, projects, err := s.beginRound(ctx, r, &res)
	if err != nil {
		return failedRead(res, r, err)
	}
	if len(projects) == 0 {
		res.Problem = ReadProblemNoProject
		return res
	}
	places := map[time.Time][]string{}
	for _, p := range projects {
		from, ok := r.ReadFrom[p]
		if !ok {
			from = rd.firstPlace()
		}
		places[from] = append(places[from], p)
	}
	unfinished := false
	for _, from := range slices.SortedFunc(maps.Keys(places), time.Time.Compare) {
		next, more, err := rd.readPlace(ctx, places[from], from)
		var refused []string
		if projectRefused(err) {
			// One unknown project refuses the whole search: ask one by one.
			err = nil
			for _, p := range places[from] {
				pn, pm, perr := rd.readPlace(ctx, []string{p}, from)
				if projectRefused(perr) {
					refused = append(refused, p)
					res.ReadFrom[p] = from
					continue
				}
				if perr != nil {
					err = perr
					break
				}
				res.ReadFrom[p], unfinished = pn, unfinished || pm
			}
		} else if err == nil {
			unfinished = unfinished || more
			for _, p := range places[from] {
				res.ReadFrom[p] = next
			}
		}
		if err != nil {
			return failedRead(res, r, err)
		}
		if len(refused) > 0 {
			res.Problem, res.ProblemProject = ReadProblemProject, refused[0]
		}
	}
	// A project no longer used for tickets has no place to keep.
	maps.DeleteFunc(res.ReadFrom, func(p string, _ time.Time) bool { return !slices.Contains(projects, p) })
	switch {
	case rd.notApplied != nil:
		s.logger.Warn("jira: a change could not be stored, it is read again", "integration_id", r.IntegrationID.String(), "error", rd.notApplied)
		res.Problem, res.NextIn = ReadProblemApply, backOff(r.Failures)
		return res
	case unfinished:
		res.NextIn = readAgain
	}
	res.Read = true
	return res
}

// beginRound asks who we are and what time it is there, and lists the
// projects used for tickets.
func (s *SyncService) beginRound(ctx context.Context, r ChangeRead, res *ReadResult) (*readRound, []string, error) {
	client, err := s.clientFor(ctx, r.TenantID, r.IntegrationID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errNoReadClient, err)
	}
	cc, ok := client.(ChangeClient)
	if !ok {
		return nil, nil, &trackerError{err: &httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusNotFound}}
	}
	// The account first: a refused login must not look like an empty list.
	if res.OwnAccount, err = cc.OwnAccount(ctx); err != nil {
		return nil, nil, &trackerError{err: err}
	}
	rd := &readRound{s: s, r: r, client: cc, began: s.clockNow()}
	if rd.jiraNow, err = cc.ServerTime(ctx); err != nil {
		return nil, nil, &trackerError{err: err}
	}
	rd.clock = rd.jiraNow.Sub(s.clockNow())
	rd.started = r.StartedAt.Add(rd.clock)
	mapping, err := s.mappingFor(ctx, r.TenantID, r.IntegrationID)
	if err != nil {
		return nil, nil, fmt.Errorf("load the connection's mapping: %w", err)
	}
	rd.in = inboundRef{tenantID: r.TenantID, integrationID: r.IntegrationID, mapping: mapping}
	allowed, err := s.allowedProjectsOf(ctx, r.TenantID, r.IntegrationID, mapping)
	if err != nil {
		return nil, nil, fmt.Errorf("list the projects used for tickets: %w", err)
	}
	return rd, slices.Sorted(maps.Keys(allowed)), nil
}

func (s *SyncService) clockNow() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// firstPlace is where a project without a place starts: with the
// connection's oldest place, else when the switch was turned on.
func (rd *readRound) firstPlace() time.Time {
	first := time.Time{}
	for _, at := range rd.r.ReadFrom {
		if first.IsZero() || at.Before(first) {
			first = at
		}
	}
	if first.IsZero() {
		return rd.started
	}
	return first
}

// readPlace reads the projects from their place on. next is the new place;
// more says that the round stopped before the end.
func (rd *readRound) readPlace(ctx context.Context, projects []string, from time.Time) (next time.Time, more bool, err error) {
	if rd.s.clockNow().Sub(rd.began) > readBudget {
		return from, true, nil
	}
	// Relative minutes on the tracker's clock: a date in the query would be
	// read in the time zone of the connection's account.
	ago := rd.jiraNow.Add(rd.s.clockNow().Sub(rd.began)).Sub(from)
	minutes, size := max(int(ago/time.Minute)+2, 1), readSearchSize
	var found []ChangedIssue
	for {
		if found, err = rd.client.ChangedIssues(ctx, projects, minutes, size); err != nil {
			return from, false, &trackerError{err: err, search: true}
		}
		// A search starts at a whole minute. When a full list ends within the
		// first minutes, the next round would get the same list again: ask for
		// a longer one now.
		if len(found) < size || found[len(found)-1].Updated.Sub(from) >= readStuckSpan {
			break
		}
		if size >= readSearchSize*readSearchGrowth {
			rd.notApplied = errors.New("more tickets changed at once than can be listed")
			break
		}
		size *= 2
	}
	ok, stopped, err := rd.readTickets(ctx, found, from)
	if err != nil {
		return from, false, err
	}
	if !ok || stopped {
		return from, stopped, nil
	}
	next = rd.jiraNow.Add(-readOverlap)
	if len(found) >= size {
		// The oldest changes came first: go on from the last one.
		more = true
		if last := found[len(found)-1].Updated; last.Before(next) {
			next = last
		}
	}
	if next.Before(from) {
		next = from
	}
	return next, more, nil
}

// readTickets handles the changes of those tickets that this connection
// links. ok is false when a change could not be stored; stopped when the
// round's budget ran out.
func (rd *readRound) readTickets(ctx context.Context, found []ChangedIssue, from time.Time) (ok, stopped bool, err error) {
	ok = true
	if len(found) == 0 {
		return ok, false, nil
	}
	linked, err := rd.s.changes.LinkedIssues(ctx, rd.r.TenantID, rd.r.IntegrationID, rd.in.mapping.SiteURL, found)
	if err != nil {
		return false, false, fmt.Errorf("find the linked tickets: %w", err)
	}
	updated := make(map[string]time.Time, len(found))
	for _, is := range found {
		updated[is.ID] = is.Updated
	}
	for chunk := range slices.Chunk(linked, readChunk) {
		if rd.s.clockNow().Sub(rd.began) > readBudget {
			return ok, true, nil
		}
		ids := make([]string, len(chunk))
		byID := make(map[string]LinkedIssue, len(chunk))
		for i, l := range chunk {
			ids[i], byID[l.ID] = l.ID, l
		}
		histories, err := rd.client.IssueHistories(ctx, ids)
		if err != nil {
			return false, false, &trackerError{err: err}
		}
		for _, h := range histories {
			l, known := byID[h.ID]
			if !known {
				continue // not asked for
			}
			floor := rd.floor(l, from)
			err := rd.handleTicket(ctx, h, floor)
			if err == nil {
				var full bool
				if full, err = rd.readComments(ctx, h, updated[h.ID], floor); full {
					stopped = true
				}
			}
			var te *trackerError
			if errors.As(err, &te) {
				return false, false, err
			}
			if cerr := ctx.Err(); cerr != nil {
				return false, false, &trackerError{err: cerr}
			}
			if err != nil {
				ok, rd.notApplied = false, err
			}
		}
	}
	return ok, stopped, nil
}

// floor is the oldest change of a ticket that may be applied: not from
// before the switch was turned on, nor from before a person linked the
// ticket, nor so old that its handled record may be gone.
func (rd *readRound) floor(l LinkedIssue, from time.Time) time.Time {
	floor := rd.started
	recent := rd.jiraNow.Add(-7 * 24 * time.Hour)
	if from.Before(recent) {
		recent = from
	}
	if kept := rd.jiraNow.Add(24*time.Hour - ChangeRetention); recent.Before(kept) {
		recent = kept
	}
	if recent.After(floor) {
		floor = recent
	}
	if linked := l.LinkedAt.Add(rd.clock - readLinkSlack); !l.ByPlatform && linked.After(floor) {
		floor = linked
	}
	return floor
}

// handleTicket applies the ticket's entries not handled yet, oldest first.
func (rd *readRound) handleTicket(ctx context.Context, h IssueHistory, floor time.Time) error {
	entries := make([]HistoryEntry, 0, len(h.Entries))
	for _, e := range h.Entries {
		if hasReadField(e.Items) && e.ID != "" {
			entries = append(entries, e)
		}
	}
	slices.SortStableFunc(entries, func(a, b HistoryEntry) int { return a.At.Compare(b.At) })
	first := slices.IndexFunc(entries, func(e HistoryEntry) bool { return !e.At.Before(floor) })
	if first < 0 {
		return nil
	}
	st, t, i := rd.s.changes, rd.r.TenantID, rd.r.IntegrationID
	// Look before locking: most rounds see only what is handled already.
	handled, err := st.Handled(ctx, t, i, h.ID)
	if err != nil {
		return fmt.Errorf("read the handled changes: %w", err)
	}
	if !slices.ContainsFunc(entries[first:], func(e HistoryEntry) bool { return !entryHandled(handled, e.ID) }) {
		return nil
	}
	unlock, err := st.LockIssue(ctx, t, i, h.ID)
	if err != nil {
		return err
	}
	defer unlock()
	// The switch may have been turned off, and the webhook may have handled
	// some entries, since the round began.
	if on, err := st.FollowsTicket(ctx, t, i); err != nil || !on {
		return err
	}
	if handled, err = st.Handled(ctx, t, i, h.ID); err != nil {
		return fmt.Errorf("read the handled changes: %w", err)
	}

	v, err := rd.weigh(ctx, h, entries, first, handled)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(entries[first:], func(e HistoryEntry) bool {
		return hasField(e.Items, issueFieldAssignee) && !entryHandled(handled, e.ID)
	}) {
		// The links ignore an assignee older than their last change, so the
		// latest one in the history is stored as of the newest change.
		if err := rd.recordAssignee(ctx, h, entries, v.newestAt); err != nil {
			return err
		}
	}
	for n := first; n < len(entries); n++ {
		e := entries[n]
		if entryHandled(handled, e.ID) {
			continue
		}
		switch {
		case v.ours[n]:
			v.payloads[n].Outcome = &ChangeOutcome{Own: true}
		case n <= v.newest && hasField(e.Items, issueFieldStatus):
			later, err := rd.laterMove(ctx, entries[v.newest], v.ours[v.newest], v.overtaken)
			if err != nil {
				return err
			}
			v.payloads[n].Outcome = &ChangeOutcome{Later: later}
		}
		if err := rd.s.applyChange(ctx, t, i, v.payloads[n]); err != nil {
			return err
		}
		if err := st.MarkHandled(ctx, t, i, h.ID, handledEntry(e.ID, e.At, e.Items)); err != nil {
			return fmt.Errorf("store the handled change: %w", err)
		}
	}
	return nil
}

// weighed is what a ticket's entries mean together.
type weighed struct {
	payloads []WebhookPayload
	ours     []bool
	// newest: moves up to this entry are older than one that already counts,
	// a handled move or our own latest one (-1: none). Changes of other
	// fields hide no move.
	newest int
	// overtaken is that move when this history does not show it yet: the
	// webhook handled it after the history was read.
	overtaken *HandledChange
	// newestAt is the time of the newest change, handled or not.
	newestAt time.Time
}

// weigh finds our own moves among the entries from first on, and the move
// that makes older ones obsolete.
func (rd *readRound) weigh(ctx context.Context, h IssueHistory, entries []HistoryEntry, first int, handled []HandledChange) (weighed, error) {
	v := weighed{payloads: make([]WebhookPayload, len(entries)), ours: make([]bool, len(entries)), newest: -1, newestAt: entries[len(entries)-1].At}
	known := map[string]bool{}
	for n, e := range entries {
		known[e.ID] = true
		if n < first {
			continue
		}
		var err error
		if v.payloads[n], err = rd.payload(ctx, h, entries, n); err != nil {
			return v, err
		}
		done := entryHandled(handled, e.ID)
		if !done {
			if v.ours[n], err = rd.s.isOwnMove(ctx, rd.r.TenantID, rd.r.IntegrationID, v.payloads[n]); err != nil {
				return v, err
			}
		}
		if (done && hasField(e.Items, issueFieldStatus)) || v.ours[n] {
			v.newest = n
		}
	}
	for _, c := range handled {
		if !c.isEntry() {
			continue
		}
		if c.At.After(v.newestAt) {
			v.newestAt = c.At
		}
		if known[c.ID] || c.Kind != ChangeMove {
			continue
		}
		for n, e := range entries {
			if !e.At.After(c.At) && n >= v.newest {
				v.newest, v.overtaken = n, &c
			}
		}
	}
	return v, nil
}

// laterMove describes the move that counts instead of an older one.
func (rd *readRound) laterMove(ctx context.Context, e HistoryEntry, own bool, overtaken *HandledChange) (*LaterMove, error) {
	later := &LaterMove{At: e.At, By: e.Author.DisplayName, Own: own}
	id := e.ID
	if overtaken != nil {
		later.At, later.By, id = overtaken.At, "", overtaken.ID
	} else if to, ok := fieldAt([]HistoryEntry{e}, 0, issueFieldStatus); ok {
		later.To = to.Name
	}
	if !own {
		var err error
		if later.Own, err = rd.s.changes.WasOwnMove(ctx, rd.r.TenantID, rd.r.IntegrationID, id); err != nil {
			return nil, err
		}
	}
	return later, nil
}

func entryHandled(handled []HandledChange, id string) bool {
	return slices.ContainsFunc(handled, func(h HandledChange) bool { return h.isEntry() && h.ID == id })
}

func isHandled(handled []HandledChange, kind ChangeKind, id string) bool {
	return slices.ContainsFunc(handled, func(h HandledChange) bool { return h.Kind == kind && h.ID == id })
}

func (rd *readRound) recordAssignee(ctx context.Context, h IssueHistory, entries []HistoryEntry, at time.Time) error {
	for n := len(entries) - 1; n >= 0; n-- {
		for _, it := range entries[n].Items {
			if strings.EqualFold(it.Field, issueFieldAssignee) {
				return rd.s.RecordExternalChange(ctx, rd.r.TenantID, rd.r.IntegrationID, WebhookPayload{
					Timestamp: at.UnixMilli(),
					Issue: WebhookIssue{ID: h.ID, Key: h.Key, Fields: map[string]any{
						issueFieldStatus: statusField(h.Status),
					}},
					Changelog: &Changelog{Items: []ChangeItem{it}},
				})
			}
		}
	}
	return nil
}

// statusField is a status as an issue's fields carry it.
func statusField(st ticketmap.WorkflowStatus) map[string]any {
	return map[string]any{"id": st.ID, issueNameKey: st.Name, "statusCategory": map[string]any{"key": st.Category}}
}

// payload is entry n as the webhook would have sent it: the ticket's fields
// as they were at that moment, not as they are now.
func (rd *readRound) payload(ctx context.Context, h IssueHistory, entries []HistoryEntry, n int) (WebhookPayload, error) {
	e := entries[n]
	status, changed := fieldAt(entries, n, issueFieldStatus)
	st := h.Status
	if changed && status.ID != "" && status.ID != h.Status.ID {
		if rd.categories == nil {
			cats, err := rd.client.StatusCategories(ctx)
			if err != nil {
				return WebhookPayload{}, &trackerError{err: err}
			}
			rd.categories = cats
		}
		st = ticketmap.WorkflowStatus{ID: status.ID, Name: status.Name, Category: rd.categories[status.ID]}
	}
	fields := map[string]any{
		issueFieldStatus: statusField(st),
		issueFieldType:   map[string]any{"id": h.TypeID},
	}
	resolution := h.Resolution
	if r, changed := fieldAt(entries, n, issueFieldResolution); changed {
		resolution = r.Name
	}
	if resolution != "" {
		fields[issueFieldResolution] = map[string]any{issueNameKey: resolution}
	}
	return WebhookPayload{
		WebhookEvent: "jira:issue_updated", Timestamp: e.At.UnixMilli(), User: e.Author,
		Issue:     WebhookIssue{ID: h.ID, Key: h.Key, Fields: fields},
		Changelog: &Changelog{ID: e.ID, Items: e.Items},
	}, nil
}

// fieldAt is a field's value after entry n: set by the last change up to n,
// else what the first later change replaced. ok is false when the history
// has no change of the field.
func fieldAt(entries []HistoryEntry, n int, field string) (ticketmap.WorkflowStatus, bool) {
	find := func(e HistoryEntry) (ChangeItem, bool) {
		for _, it := range e.Items {
			if strings.EqualFold(it.Field, field) {
				return it, true
			}
		}
		return ChangeItem{}, false
	}
	for k := n; k >= 0; k-- {
		if it, ok := find(entries[k]); ok {
			return ticketmap.WorkflowStatus{ID: it.To, Name: it.ToString}, true
		}
	}
	for k := n + 1; k < len(entries); k++ {
		if it, ok := find(entries[k]); ok {
			return ticketmap.WorkflowStatus{ID: it.From, Name: it.FromString}, true
		}
	}
	return ticketmap.WorkflowStatus{}, false
}

// readComments copies the ticket's new comments when its mapping imports
// them. full says that this round has read enough tickets' comments.
func (rd *readRound) readComments(ctx context.Context, h IssueHistory, updated, floor time.Time) (full bool, err error) {
	if updated.Before(floor) {
		return false, nil
	}
	issue := WebhookIssue{ID: h.ID, Key: h.Key, Fields: map[string]any{issueFieldType: map[string]any{"id": h.TypeID}}}
	on, err := rd.s.commentsInFor(ctx, rd.in, WebhookPayload{Issue: issue})
	if err != nil || !on {
		return false, err
	}
	st, t, i := rd.s.changes, rd.r.TenantID, rd.r.IntegrationID
	handled, err := st.Handled(ctx, t, i, h.ID)
	if err != nil {
		return false, fmt.Errorf("read the handled changes: %w", err)
	}
	read := HandledChange{Kind: ChangeCommentsRead, ID: strconv.FormatInt(updated.UnixMilli(), 10), At: updated}
	if isHandled(handled, read.Kind, read.ID) {
		return false, nil
	}
	if rd.comments == readCommentTickets {
		return true, nil
	}
	rd.comments++
	comments, err := rd.client.IssueComments(ctx, h.ID, readCommentsMax)
	if err != nil {
		return false, &trackerError{err: err}
	}
	done := []HandledChange{read}
	for _, c := range comments {
		created, cerr := parseJiraTime(c.Created)
		changed, uerr := parseJiraTime(c.Updated)
		if cerr != nil || uerr != nil || changed.Before(floor) {
			continue
		}
		seen := HandledChange{Kind: ChangeComment, ID: safetext.SingleLine(c.ID, 64) + "@" + strconv.FormatInt(changed.UnixMilli(), 10), At: changed}
		if isHandled(handled, seen.Kind, seen.ID) {
			continue
		}
		p := WebhookPayload{WebhookEvent: "comment_created", Issue: issue, Comment: &c}
		res := TrackerHistoryResult{}
		if !created.Before(floor) {
			if res, err = rd.s.RecordTrackerHistory(ctx, t, i, p); err != nil {
				return false, err
			}
		}
		if changed.After(created) && res.Comments == 0 {
			p.WebhookEvent = "comment_updated"
			if _, err := rd.s.RecordTrackerHistory(ctx, t, i, p); err != nil {
				return false, err
			}
		}
		done = append(done, seen)
	}
	if err := st.MarkHandled(ctx, t, i, h.ID, done...); err != nil {
		return false, fmt.Errorf("store the handled comments: %w", err)
	}
	return false, nil
}

// failedRead words a round that could not go on. The places stay.
func failedRead(res ReadResult, r ChangeRead, err error) ReadResult {
	res.NextIn = backOff(r.Failures)
	var wait *RetryAfterError
	var te *trackerError
	switch st := trackerStatus(err); {
	case errors.Is(err, integration.ErrNoCredentials) || errors.Is(err, integration.ErrCredentialsUnreadable):
		res.Problem = ReadProblemNoToken
	case errors.Is(err, errNoReadClient) || errors.Is(err, ErrNoTicketingIntegration):
		res.Problem = ReadProblemConnection
	case errors.As(err, &wait):
		res.Problem, res.Wait = ReadProblemRateLimit, true
		res.NextIn = max(res.NextIn, wait.After+jitter(wait.After/10))
	case st == http.StatusTooManyRequests:
		res.Problem = ReadProblemRateLimit
	case st == http.StatusUnauthorized:
		res.Problem = ReadProblemLogin
	case st == http.StatusForbidden:
		res.Problem = ReadProblemNoAccess
	case st == http.StatusNotFound || st == http.StatusMethodNotAllowed || st == http.StatusGone:
		res.Problem = ReadProblemUnsupported
	case errors.As(err, &te):
		res.Problem = ReadProblemUnreachable
	default:
		res.Problem = ReadProblemApply
	}
	return res
}

// nextTurn is the time to the connection's next turn. Each connection has its
// own fixed moment within the interval, so many of them never start together,
// also after a restart or an outage.
func nextTurn(id shared.ID, now time.Time, every time.Duration) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id.String()))
	phase := time.Duration(h.Sum64() % uint64(every)) //nolint:gosec // every is a positive constant
	wait := phase - time.Duration(now.UnixNano()%int64(every))
	for wait < every/2 {
		wait += every
	}
	return wait
}

// backOff doubles from the normal interval to an hour, spread a little so
// connections do not come back together.
func backOff(failures int) time.Duration {
	d := ReadEvery
	for i := 0; i < failures && d < readMaxGap; i++ {
		d *= 2
	}
	d = min(d, readMaxGap)
	return d + jitter(d/10)
}

// ReadMaxGap is the longest time to a connection's next round, unless the
// tracker asked to wait (backOff with its spread).
const ReadMaxGap = readMaxGap + readMaxGap/10

func jitter(up time.Duration) time.Duration {
	if up <= 0 {
		return 0
	}
	return rand.N(up) //nolint:gosec // spreads load, not a secret
}

// Ways changes arrive (ChangesFromJira.Via).
const (
	ChangesByReading = "reading"
	ChangesByWebhook = "webhook"
)

// ChangesFromJira is how changes of a connection arrive now.
type ChangesFromJira struct {
	// State is off, paused, waiting (no linked ticket yet), starting, on or
	// problem.
	State string `json:"state"`
	// Via is reading or webhook; with webhook, reading goes on as a safety net.
	Via                  string     `json:"via,omitempty"`
	ReadEverySeconds     int        `json:"read_every_seconds,omitempty"`
	LastReadAt           *time.Time `json:"last_read_at"`
	LastMessageAt        *time.Time `json:"last_message_at"`
	LastIgnoredMessageAt *time.Time `json:"last_ignored_message_at"`
	Problem              string     `json:"problem,omitempty"`
	ProblemProject       string     `json:"problem_project,omitempty"`
}

// States of ChangesFromJira.
const (
	ChangesOff      = "off"
	ChangesPaused   = "paused"
	ChangesWaiting  = "waiting"
	ChangesStarting = "starting"
	ChangesOn       = "on"
	ChangesProblem  = "problem"
)

// readLateSlack is how much longer than three rounds a success may be ago.
const readLateSlack = 5 * time.Minute

// DescribeChanges words a reading state for the console. It never says "on"
// while reading fails or does not run.
func DescribeChanges(st ReadState, now time.Time) ChangesFromJira {
	out := ChangesFromJira{State: ChangesOff, LastReadAt: st.LastSuccessAt, LastMessageAt: st.LastMessageAt}
	if !st.FollowsTicket {
		out.LastIgnoredMessageAt = st.LastIgnoredMessageAt
		return out
	}
	if st.Disabled {
		out.State = ChangesPaused
		return out
	}
	every := ReadEvery
	out.Via = ChangesByReading
	if st.WebhookWorks {
		out.Via, every = ChangesByWebhook, ReadEveryWithWebhook
	}
	out.ReadEverySeconds = int(every.Seconds())
	since := st.StartedAt
	if st.LastSuccessAt != nil {
		since = *st.LastSuccessAt
	}
	// One failed answer of a busy site is not yet worth a person's time.
	passing := (st.Problem == ReadProblemUnreachable || st.Problem == ReadProblemRateLimit) && st.Failures < 2
	switch {
	case !st.HasLinks:
		out.State = ChangesWaiting
	case st.Problem != "" && !passing:
		out.State, out.Problem, out.ProblemProject = ChangesProblem, st.Problem, st.ProblemProject
	case now.Sub(since) > 3*every+readLateSlack:
		out.State, out.Problem = ChangesProblem, ReadProblemLate
	case st.LastSuccessAt == nil:
		out.State = ChangesStarting
	default:
		out.State = ChangesOn
	}
	return out
}
