// Package runlog records and reads scan run logs: what each task sent to
// each host and which checks it ran, and where its traffic left from
// (docs/architecture/scan-run-log.md).
package runlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// Lookup input errors (the handler answers 400 with these messages).
var (
	ErrLookupSubject = fmt.Errorf("%w: give one host name or one IP address", shared.ErrValidation)
	ErrLookupWindow  = fmt.Errorf("%w: the time window must end after it starts and span at most 90 days", shared.ErrValidation)
	ErrLookupCount   = fmt.Errorf("%w: ask 1 to %d questions", shared.ErrValidation, MaxLookupQuestions)
	ErrLookupSpan    = fmt.Errorf("%w: the times of all questions together cover more than 90 days: split the list, or give narrower times", shared.ErrValidation)
)

// subjects tells whether a command is about a finding (*commandlog.Service).
type subjects interface {
	CommandSubject(ctx context.Context, tenantID, commandID shared.ID) (*shared.ID, error)
	CommandSubjects(ctx context.Context, tenantID shared.ID, commandIDs []shared.ID) (map[shared.ID]shared.ID, error)
}

// Service records and reads run logs.
type Service struct {
	repo     runlog.Repository
	subjects subjects
	now      func() time.Time

	mu      sync.Mutex
	lookups int               // that run now
	running map[shared.ID]int // of them, by organization
}

// NewService returns a run log service. subjects may be nil (no command is
// then read as about a finding).
func NewService(repo runlog.Repository, s subjects) *Service {
	return &Service{repo: repo, subjects: s, now: time.Now, running: map[shared.ID]int{}}
}

// Bounds of the lookups at one time in this process: each may hold the jobs of
// its time span in memory. One organization has at most half of them, so that it
// cannot keep the others out.
const (
	maxLookups       = 4
	maxTenantLookups = 2
)

// ErrLookupBusy: as many lookups run as may at one time; ask again in
// LookupRetryAfter.
var ErrLookupBusy = errors.New("too many lookups run at once")

// LookupRetryAfter is when to ask again after ErrLookupBusy.
const LookupRetryAfter = 5 * time.Second

// start takes a place for a lookup of the organization, or reports false; it
// never waits. done gives the place back.
func (s *Service) start(tenantID shared.ID) (done func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lookups >= maxLookups || s.running[tenantID] >= maxTenantLookups {
		return nil, false
	}
	s.lookups++
	s.running[tenantID]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.lookups--
		if s.running[tenantID]--; s.running[tenantID] == 0 {
			delete(s.running, tenantID)
		}
	}, true
}

// RecordInput is a completed command and how its sensor reached the
// platform.
type RecordInput struct {
	Command *commanddom.Command
	// ClientIP is the address the platform saw the completing request
	// come from (httpsec, trusted-proxy rule).
	ClientIP string
	// SharedSensor: an instance sensor ran the task.
	SharedSensor bool
}

// Record stores a completed command's run log, when its result carries one.
// It reports whether anything was stored; a result without a run log (an
// older sensor, a tool that reports none) stores nothing.
func (s *Service) Record(ctx context.Context, in RecordInput) (bool, error) {
	cmd := in.Command
	if cmd == nil || len(cmd.Result) == 0 {
		return false, nil
	}
	var result struct {
		Metadata map[string]json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(cmd.Result, &result); err != nil {
		// A result that is not an object carries no run log: nothing to
		// store, and nothing for the completion to fail on.
		return false, nil //nolint:nilerr // an unreadable result is "no run log", not an error
	}
	raw, ok := result.Metadata[runlog.MetaKey]
	if !ok {
		return false, nil
	}
	completed := s.now().UTC()
	if cmd.CompletedAt != nil {
		completed = cmd.CompletedAt.UTC()
	}
	from := completed
	if cmd.StartedAt != nil {
		from = cmd.StartedAt.UTC()
	} else if cmd.AcknowledgedAt != nil {
		from = cmd.AcknowledgedAt.UTC()
	}
	l, ok := runlog.Parse(raw, commanddom.PayloadTargets(cmd.Payload), runlog.Window{From: from, To: completed})
	if !ok {
		return false, nil
	}
	e := runlog.Entry{TenantID: cmd.TenantID, CommandID: cmd.ID, StartedAt: cmd.StartedAt, CompletedAt: completed, Log: l}
	var p scanrundom.StepCommandPayload
	if json.Unmarshal(cmd.Payload, &p) == nil {
		if id, err := shared.IDFromString(p.ScanRunID); err == nil {
			e.ScanRunID = &id
		}
		e.StepKey = strings.TrimSpace(p.StepKey)
	}
	switch {
	case in.SharedSensor:
		// An instance sensor's id and address are never kept per tenant:
		// the console shows the published platform egress instead.
		e.Log.Via, e.Log.Endpoints = runlog.ViaShared, nil
	default:
		e.SensorID = cmd.SensorID
		if e.Log.Via == runlog.ViaDirect {
			if a, err := netip.ParseAddr(in.ClientIP); err == nil {
				e.SeenIP = a.Unmap()
			}
		}
		if e.Log.Via != runlog.ViaProxy {
			e.Log.Endpoints = nil
		}
	}
	e.AboutFinding = s.aboutFinding(ctx, cmd)
	return s.repo.Save(ctx, e)
}

// aboutFinding reports whether cmd is about a finding; an unreadable
// subject counts as one (fail closed: read under the finding's rules).
func (s *Service) aboutFinding(ctx context.Context, cmd *commanddom.Command) bool {
	if s.subjects == nil {
		return false
	}
	fid, err := s.subjects.CommandSubject(ctx, cmd.TenantID, cmd.ID)
	if err != nil {
		return true
	}
	return fid != nil
}

// Default and maximum host rows of one run read.
const (
	DefaultRunHosts = 200
	MaxRunHosts     = 1000
)

// RunLog is a run's run log, with how many of its tasks that contact
// targets have no full one.
type RunLog struct {
	runlog.RunPage
	Unrecorded int
}

// ListForRun reads a run's run log. The caller has checked the run is
// visible to it.
func (s *Service) ListForRun(ctx context.Context, tenantID, runID shared.ID, limit, offset int) (RunLog, error) {
	if limit <= 0 {
		limit = DefaultRunHosts
	}
	limit = min(limit, MaxRunHosts)
	offset = max(offset, 0)
	page, err := s.repo.ListForRun(ctx, tenantID, runID, limit, offset)
	if err != nil {
		return RunLog{}, err
	}
	cov, err := s.repo.Coverage(ctx, tenantID, runID)
	if err != nil {
		return RunLog{}, err
	}
	return RunLog{RunPage: page, Unrecorded: contacting(cov).Unrecorded}, nil
}

// contacting sums the tasks of tools that contact targets: a passive tool
// (a search of certificate logs) sends a target nothing, so it neither needs
// a run log nor makes an answer uncertain. An unknown tool counts.
func contacting(cov []runlog.ToolCoverage) runlog.ToolCoverage {
	var sum runlog.ToolCoverage
	for _, c := range cov {
		if stage.ToolNetwork(c.Tool).TouchesTargets() {
			sum.Tasks += c.Tasks
			sum.Unrecorded += c.Unrecorded
		}
	}
	return sum
}

// LookupInput is a "was this us?" question as the caller asked it.
type LookupInput struct {
	Subject             string
	From, To            time.Time
	IncludeFindingTasks bool
	// CampaignReader is the person whose pentest campaigns limit the tasks
	// about findings; nil when none do.
	CampaignReader *shared.ID
}

// DefaultLookupWindow is the window when the caller gives none.
const DefaultLookupWindow = 7 * 24 * time.Hour

// Answers of a lookup.
const (
	// AnswerYes: at least one task matches.
	AnswerYes = "yes"
	// AnswerLikely: nothing was recorded for the host, but a job for it ran in
	// the window (it may still run, or have failed).
	AnswerLikely = "likely"
	// AnswerNo: no task matches, every task that ran in the window is fully
	// recorded and visible to the caller, and none had the host among its
	// targets.
	AnswerNo = "no"
	// AnswerNotRecorded: no task matches, but one could have: it has no full
	// run log, or the caller may not see every task.
	AnswerNotRecorded = "not_recorded"
)

// MaxLookupQuestions bounds the questions answered together.
const MaxLookupQuestions = 500

// QuestionError is a question that cannot be asked: its place in the list, from
// 0, and why.
type QuestionError struct {
	Index int
	Err   error
}

func (e *QuestionError) Error() string { return fmt.Sprintf("question %d: %v", e.Index+1, e.Err) }
func (e *QuestionError) Unwrap() error { return e.Err }

// LookupResult is the answer to "was this us?" and what it rests on.
type LookupResult struct {
	Answer  string
	Matches []runlog.Match
	// Found counts the tasks that match, also those not among Matches; of the
	// recorded ones at most runlog.MaxLookupRows of each kind are counted.
	Found    int
	From, To time.Time
	// Tasks that contact targets and ran in the window; Unrecorded and
	// UnknownSource as in runlog.ToolCoverage.
	Tasks, Unrecorded, UnknownSource int
	// Unplaced jobs may have had the host among their targets: their list
	// cannot be read, names a parent domain, or nothing links its names and
	// addresses to the host; or a sensor gave the job back, and when it had it
	// is not known. Tasks about findings are not counted for a caller
	// who may not see them: the count depends on the host asked about.
	Unplaced int
	// Incomplete: the window holds more than one lookup reads, or a job was
	// removed while it was read.
	Incomplete bool
	// Limited: tasks about findings the caller may not see are left out of this
	// window, or may be.
	Limited bool
}

// Lookup answers whether the organization's tasks sent requests to one host
// or address, or left from that address, in a window.
func (s *Service) Lookup(ctx context.Context, tenantID shared.ID, in LookupInput) (LookupResult, error) {
	res, err := s.lookup(ctx, tenantID, []LookupInput{in}, runlog.MaxLookupRows)
	if err != nil {
		return LookupResult{}, err
	}
	return res[0], nil
}

// LookupMany answers up to MaxLookupQuestions questions of one caller, in their
// order, each as Lookup does, with the newest match of each kind. Everything is
// read once for all of them, within the limits of one lookup.
func (s *Service) LookupMany(ctx context.Context, tenantID shared.ID, in []LookupInput) ([]LookupResult, error) {
	if len(in) == 0 || len(in) > MaxLookupQuestions {
		return nil, ErrLookupCount
	}
	return s.lookup(ctx, tenantID, in, 1)
}

// query reads one question.
func (s *Service) query(in LookupInput, now time.Time) (runlog.Query, error) {
	q := runlog.Query{IncludeFindingTasks: in.IncludeFindingTasks, From: in.From, To: in.To}
	subject := strings.TrimSpace(in.Subject)
	if a, err := netip.ParseAddr(strings.Trim(subject, "[]")); err == nil && a.Zone() == "" {
		q.Addr = a.Unmap()
	} else if h := runlog.NormalizeHost(subject); h != "" && !strings.Contains(subject, "://") && !strings.Contains(subject, "/") {
		q.Host = h
	} else {
		return q, ErrLookupSubject
	}
	if q.To.IsZero() {
		q.To = now
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-DefaultLookupWindow)
	}
	if !q.To.After(q.From) || q.To.Sub(q.From) > runlog.MaxLookupWindow {
		return q, ErrLookupWindow
	}
	return q, nil
}

func (s *Service) lookup(ctx context.Context, tenantID shared.ID, in []LookupInput, keep int) ([]LookupResult, error) {
	l := lookup{tenant: tenantID, keep: keep, findings: true}
	at, asked := make([]int, len(in)), map[runlog.Query]int{}
	now := s.now()
	for i, one := range in {
		q, err := s.query(one, now)
		if err != nil {
			return nil, &QuestionError{Index: i, Err: err}
		}
		q.Limit = keep
		// One caller asks: what one question may not see, none may.
		l.findings = l.findings && q.IncludeFindingTasks
		if i == 0 {
			l.reader = one.CampaignReader
		} else if !sameReader(l.reader, one.CampaignReader) {
			return nil, errReaders
		}
		n, ok := asked[q]
		if !ok {
			n = len(l.qs)
			asked[q] = n
			l.qs = append(l.qs, q)
		}
		at[i] = n
	}
	l.res = make([]LookupResult, len(l.qs))
	for i, q := range l.qs {
		l.qs[i].IncludeFindingTasks = l.findings
		l.res[i] = LookupResult{From: q.From, To: q.To, Limited: !l.findings}
	}
	if l.spans = runlog.MergeSpans(l.qs); l.spans.Total() > runlog.MaxLookupWindow {
		return nil, ErrLookupSpan
	}
	done, ok := s.start(tenantID)
	if !ok {
		return nil, ErrLookupBusy
	}
	defer done()
	readCtx, cancel := context.WithTimeout(ctx, lookupTime)
	defer cancel()
	err := s.read(readCtx, &l)
	if errors.Is(err, runlog.ErrTooSlow) && ctx.Err() == nil {
		for i := range l.res {
			l.res[i].Incomplete = true
		}
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("run log lookup: %w", err)
	}
	out := make([]LookupResult, len(in))
	for i, n := range at {
		out[i] = l.res[n]
		out[i].Answer = out[i].answer()
	}
	return out, nil
}

// errReaders: the questions of one lookup name different campaign readers.
var errReaders = errors.New("run log lookup: the questions are not one caller's")

func sameReader(a, b *shared.ID) bool { return a == b || a != nil && b != nil && *a == *b }

func (r LookupResult) answer() string {
	switch {
	case len(r.Matches) > 0 && r.Matches[0].Kind == runlog.MatchJob:
		return AnswerLikely
	case len(r.Matches) > 0:
		return AnswerYes
	case r.Incomplete || r.Unplaced > 0 || r.Unrecorded > 0 || r.UnknownSource > 0 || r.Limited:
		return AnswerNotRecorded
	}
	return AnswerNo
}

// lookupTime bounds the reads of one lookup.
const lookupTime = 10 * time.Second

// lookup is one read for the different questions of a caller, with their
// results so far.
type lookup struct {
	tenant   shared.ID
	qs       []runlog.Query
	res      []LookupResult
	spans    runlog.Spans // the times asked about
	keep     int
	findings bool // the caller may read tasks about findings
	// reader is the person whose pentest campaigns limit the tasks about
	// findings; nil when none do.
	reader *shared.ID
}

// windowTime bounds the read of the jobs, so that time is left for the
// recorded matches: they answer yes whatever the jobs say.
const windowTime = lookupTime / 2

// read fills the results: how complete each window's records are, the recorded
// matches, and, without a match, the jobs that had the host among their targets.
//
// The jobs are read before the matches. A run log saved in between is then a match
// of a job that counts as unrecorded; the other way round it would be no match of
// a job that counts as recorded, and the answer no.
func (s *Service) read(ctx context.Context, l *lookup) error {
	windowCtx, cancel := context.WithTimeout(ctx, windowTime)
	defer cancel()
	// Questions may be weeks apart: the read covers the time between them too, and
	// what ran only then is dropped.
	from, to := l.spans[0].From, l.spans[len(l.spans)-1].To
	if err := s.limited(windowCtx, l, from, to); err != nil {
		return err
	}
	jobs, more, err := s.repo.Window(windowCtx, l.tenant, l.reader, from, to)
	if errors.Is(err, runlog.ErrTooSlow) && ctx.Err() == nil {
		jobs, more, err = nil, true, nil
	}
	if err != nil {
		return err
	}
	found, err := s.repo.Lookup(ctx, l.tenant, l.reader, l.qs)
	if err != nil {
		return err
	}
	for i, f := range found {
		l.res[i].Matches, l.res[i].Found, l.res[i].Incomplete = f.Matches, f.Total, more
	}
	jobs = slices.DeleteFunc(jobs, func(j runlog.WindowJob) bool { return !l.spans.TouchedBy(j) })
	contact := contactingJobs(jobs)
	open := []int{} // the questions without a match
	for i, q := range l.qs {
		var sum runlog.ToolCoverage
		for _, j := range contact {
			j.Count(q, &sum)
		}
		l.res[i].Tasks, l.res[i].Unrecorded, l.res[i].UnknownSource = sum.Tasks, sum.Unrecorded, sum.UnknownSource
		if len(l.res[i].Matches) == 0 {
			open = append(open, i)
		}
	}
	return s.planned(ctx, l, open, jobs)
}

// limited marks the questions in whose window a task ran that l.reader may not
// see, whatever its host. When not all of them were read, every question is
// marked: without a match its answer is then never no.
func (s *Service) limited(ctx context.Context, l *lookup, from, to time.Time) error {
	if l.reader == nil || !l.findings {
		return nil // nothing is left out, or every question is marked already
	}
	hidden, more, err := s.repo.Hidden(ctx, l.tenant, *l.reader, from, to)
	if errors.Is(err, runlog.ErrTooSlow) {
		hidden, more, err = nil, true, nil
	}
	if err != nil {
		return err
	}
	for i, q := range l.qs {
		l.res[i].Limited = more || slices.ContainsFunc(hidden, func(j runlog.WindowJob) bool { return j.Touches(q.From, q.To) })
	}
	return nil
}

// planned adds to the open questions the jobs whose own target list holds their
// host. A sensor records the connections that opened, so a host that did not
// respond, or one of a job that has not reported, is known from the job only.
func (s *Service) planned(ctx context.Context, l *lookup, open []int, jobs []runlog.WindowJob) error {
	if len(open) == 0 {
		return nil
	}
	qs := make([]runlog.Query, len(open))
	for i, n := range open {
		qs[i] = l.qs[n]
	}
	jobs = slices.DeleteFunc(jobs, func(j runlog.WindowJob) bool {
		return !slices.ContainsFunc(qs, func(q runlog.Query) bool { return j.Touches(q.From, q.To) })
	})
	runlog.NewestFirst(jobs)
	found, unread, err := s.repo.Jobs(ctx, l.tenant, qs, jobs)
	if err != nil {
		return err
	}
	found = slices.DeleteFunc(found, func(j runlog.JobMatch) bool { return !stage.ToolNetwork(j.Task.Tool).TouchesTargets() })
	if !l.findings {
		found = s.withoutFindingTasks(ctx, l.tenant, found)
	}
	for i, q := range qs {
		res := &l.res[open[i]]
		res.Incomplete = res.Incomplete || slices.ContainsFunc(unread, func(j runlog.WindowJob) bool { return j.Touches(q.From, q.To) })
		host := q.Host
		if q.Addr.IsValid() {
			host = q.Addr.String()
		}
		for _, j := range found {
			switch j.Held[i] {
			case runlog.HeldNo:
			case runlog.HeldUnknown:
				res.Unplaced++
			case runlog.HeldYes:
				if res.Found++; len(res.Matches) < l.keep {
					res.Matches = append(res.Matches, runlog.Match{Kind: runlog.MatchJob, Task: j.Task, Host: host, Hosts: 1,
						FirstAt: j.From, LastAt: j.To, JobStatus: j.Status})
				}
			}
		}
	}
	return nil
}

// contactingJobs are the jobs of tools that contact targets (see contacting).
func contactingJobs(jobs []runlog.WindowJob) []runlog.WindowJob {
	touches := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(jobs), func(j runlog.WindowJob) bool {
		t, ok := touches[j.Tool]
		if !ok {
			t = stage.ToolNetwork(j.Tool).TouchesTargets()
			touches[j.Tool] = t
		}
		return !t
	})
}

// withoutFindingTasks leaves out the jobs about a finding, in one read. When
// that cannot be read, every job is left out (fail closed); Limited already
// says that tasks are left out, so the answer is never no.
func (s *Service) withoutFindingTasks(ctx context.Context, tenantID shared.ID, jobs []runlog.JobMatch) []runlog.JobMatch {
	if s.subjects == nil || len(jobs) == 0 {
		return jobs
	}
	ids := make([]shared.ID, len(jobs))
	for i, j := range jobs {
		ids[i] = j.Task.CommandID
	}
	about, err := s.subjects.CommandSubjects(ctx, tenantID, ids)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(jobs, func(j runlog.JobMatch) bool { _, ok := about[j.Task.CommandID]; return ok })
}

// IsInputError reports whether err is a lookup input error.
func IsInputError(err error) bool {
	return errors.Is(err, ErrLookupSubject) || errors.Is(err, ErrLookupWindow) || errors.Is(err, ErrLookupCount) || errors.Is(err, ErrLookupSpan)
}
