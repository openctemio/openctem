package runlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeRepo struct {
	saved []runlog.Entry
	q     *runlog.Query
	match []runlog.Match
	cov   []runlog.ToolCoverage // the tasks in every window
	span  [2]time.Time          // the window whose jobs were read
	jobs  []runlog.JobMatch
	left  int
	more  bool   // the window holds jobs that were not read
	slow  string // the read that is stopped for time

	hidden      []runlog.WindowJob // what the caller's campaigns leave out
	moreHidden  bool
	hiddenReads int
	readers     []*shared.ID // of the reads of jobs and matches
}

func (f *fakeRepo) stop(read string) error {
	if f.slow == read {
		return fmt.Errorf("read: %w", runlog.ErrTooSlow)
	}
	return nil
}

func (f *fakeRepo) Jobs(_ context.Context, _ shared.ID, qs []runlog.Query, _ []runlog.WindowJob) ([]runlog.JobMatch, []runlog.WindowJob, error) {
	out := slices.Clone(f.jobs)
	for i := range out {
		out[i].Held = slices.Repeat(out[i].Held, len(qs))
	}
	return out, slices.Repeat([]runlog.WindowJob{{Claimed: &time.Time{}, Running: true}}, f.left), f.stop("jobs")
}

func (f *fakeRepo) Coverage(context.Context, shared.ID, shared.ID) ([]runlog.ToolCoverage, error) {
	return f.cov, nil
}

func (f *fakeRepo) Hidden(context.Context, shared.ID, shared.ID, time.Time, time.Time) ([]runlog.WindowJob, bool, error) {
	f.hiddenReads++
	return f.hidden, f.moreHidden, f.stop("hidden")
}

func (f *fakeRepo) Window(_ context.Context, _ shared.ID, reader *shared.ID, from, to time.Time) ([]runlog.WindowJob, bool, error) {
	f.span, f.readers = [2]time.Time{from, to}, append(f.readers, reader)
	out := []runlog.WindowJob{}
	for _, c := range f.cov {
		for i := range c.Tasks {
			out = append(out, runlog.WindowJob{ID: shared.NewID(), Tool: c.Tool, Claimed: &from, Ended: &to,
				Unrecorded: i < c.Unrecorded, UnknownSource: i < c.UnknownSource})
		}
	}
	return out, f.more, f.stop("window")
}

func (f *fakeRepo) Save(_ context.Context, e runlog.Entry) (bool, error) {
	f.saved = append(f.saved, e)
	return true, nil
}

func (f *fakeRepo) ListForRun(context.Context, shared.ID, shared.ID, int, int) (runlog.RunPage, error) {
	return runlog.RunPage{}, nil
}

func (f *fakeRepo) Lookup(_ context.Context, _ shared.ID, reader *shared.ID, qs []runlog.Query) ([]runlog.Found, error) {
	f.q, f.readers = &qs[0], append(f.readers, reader)
	return slices.Repeat([]runlog.Found{{Matches: f.match, Total: len(f.match)}}, len(qs)), f.stop("lookup")
}

type fakeSubjects struct {
	fid  *shared.ID
	only map[shared.ID]bool // nil: every command
	err  error
}

func (f fakeSubjects) CommandSubject(context.Context, shared.ID, shared.ID) (*shared.ID, error) {
	return f.fid, f.err
}

func (f fakeSubjects) CommandSubjects(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]shared.ID, error) {
	out := map[shared.ID]shared.ID{}
	for _, id := range ids {
		if f.fid != nil && (f.only == nil || f.only[id]) {
			out[id] = *f.fid
		}
	}
	return out, f.err
}

func completed(t *testing.T, via string) *commanddom.Command {
	t.Helper()
	sensor := shared.NewID()
	run := shared.NewID()
	now := time.Now().UTC()
	start := now.Add(-time.Hour)
	payload, _ := json.Marshal(map[string]any{"scan_run_id": run.String(), "step_key": "scan", "targets": []string{"app.example.com"}})
	result, _ := json.Marshal(map[string]any{"metadata": map[string]any{"run_log": map[string]any{
		"v": 1, "tool": "nuclei",
		"egress": map[string]any{"via": via, "endpoints": []string{"0b7c3a1e-8f7d-4c1e-9d1a-2f3e4b5c6d7e"}},
		"hosts":  []any{map[string]any{"host": "app.example.com", "requests": 5}},
	}}})
	return &commanddom.Command{ID: shared.NewID(), TenantID: shared.NewID(), SensorID: &sensor, Payload: payload, Result: result,
		StartedAt: &start, CompletedAt: &now}
}

func TestRecord_EgressIsDecidedByThePlatform(t *testing.T) {
	repo := &fakeRepo{}
	s := NewService(repo, nil)

	// Direct from an organization sensor: the address the platform saw.
	cmd := completed(t, "direct")
	if ok, err := s.Record(context.Background(), RecordInput{Command: cmd, ClientIP: "198.51.100.7"}); !ok || err != nil {
		t.Fatalf("record: %v %v", ok, err)
	}
	e := repo.saved[0]
	if e.SeenIP.String() != "198.51.100.7" || e.Log.Endpoints != nil || e.SensorID == nil || e.ScanRunID == nil || e.StepKey != "scan" {
		t.Fatalf("direct: %+v", e)
	}
	if len(e.Log.Hosts) != 1 || e.Log.Hosts[0].OutsideTargets {
		t.Fatalf("hosts: %+v", e.Log.Hosts)
	}

	// Through a proxy: no seen address, the endpoints stay (the store keeps
	// only those handed to the task).
	if _, err := s.Record(context.Background(), RecordInput{Command: completed(t, "proxy"), ClientIP: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	if e := repo.saved[1]; e.SeenIP.IsValid() || len(e.Log.Endpoints) != 1 {
		t.Fatalf("proxy: %+v", e)
	}

	// A shared sensor: neither its id nor its address is kept.
	if _, err := s.Record(context.Background(), RecordInput{Command: completed(t, "direct"), ClientIP: "198.51.100.7", SharedSensor: true}); err != nil {
		t.Fatal(err)
	}
	if e := repo.saved[2]; e.SeenIP.IsValid() || e.SensorID != nil || e.Log.Via != runlog.ViaShared || e.Log.Endpoints != nil {
		t.Fatalf("shared: %+v", e)
	}
}

func TestRecord_NothingWithoutARunLog(t *testing.T) {
	repo := &fakeRepo{}
	s := NewService(repo, nil)
	cmd := completed(t, "direct")
	cmd.Result = json.RawMessage(`{"metadata":{"reach":{"targets":1}}}`)
	if ok, err := s.Record(context.Background(), RecordInput{Command: cmd}); ok || err != nil || len(repo.saved) != 0 {
		t.Fatalf("no run log: %v %v %d", ok, err, len(repo.saved))
	}
}

func TestRecord_AboutFindingFailsClosed(t *testing.T) {
	fid := shared.NewID()
	for name, sub := range map[string]fakeSubjects{"finding": {fid: &fid}, "unreadable": {err: errors.New("db down")}} {
		repo := &fakeRepo{}
		if _, err := NewService(repo, sub).Record(context.Background(), RecordInput{Command: completed(t, "direct")}); err != nil {
			t.Fatal(err)
		}
		if !repo.saved[0].AboutFinding {
			t.Errorf("%s: not marked about a finding", name)
		}
	}
	repo := &fakeRepo{}
	_, _ = NewService(repo, fakeSubjects{}).Record(context.Background(), RecordInput{Command: completed(t, "direct")})
	if repo.saved[0].AboutFinding {
		t.Error("scan task marked about a finding")
	}
}

func TestLookup_Validation(t *testing.T) {
	repo := &fakeRepo{}
	s := NewService(repo, nil)
	ctx := context.Background()
	tenant := shared.NewID()
	for _, bad := range []string{"", "a b", "https://example.com/x", "198.51.100.0/24", "*"} {
		if _, err := s.Lookup(ctx, tenant, LookupInput{Subject: bad}); !errors.Is(err, ErrLookupSubject) {
			t.Errorf("subject %q: %v", bad, err)
		}
	}
	now := time.Now()
	if _, err := s.Lookup(ctx, tenant, LookupInput{Subject: "example.com", From: now.Add(-100 * 24 * time.Hour), To: now}); !errors.Is(err, ErrLookupWindow) {
		t.Errorf("window over 90 days: %v", err)
	}
	if _, err := s.Lookup(ctx, tenant, LookupInput{Subject: "example.com", From: now, To: now.Add(-time.Hour)}); !errors.Is(err, ErrLookupWindow) {
		t.Errorf("reversed window: %v", err)
	}
	if _, err := s.Lookup(ctx, tenant, LookupInput{Subject: " App.Example.com. "}); err != nil || repo.q.Host != "app.example.com" || repo.q.To.Sub(repo.q.From) != DefaultLookupWindow {
		t.Fatalf("host lookup: %+v %v", repo.q, err)
	}
	if _, err := s.Lookup(ctx, tenant, LookupInput{Subject: "198.51.100.7"}); err != nil || repo.q.Addr.String() != "198.51.100.7" || repo.q.Host != "" {
		t.Fatalf("address lookup: %+v %v", repo.q, err)
	}
}

// The answer is "no" only when nothing could have been missed.
func TestLookup_Answer(t *testing.T) {
	full := runlog.ToolCoverage{Tool: "nuclei", Tasks: 3}
	cases := []struct {
		name  string
		match []runlog.Match
		cov   []runlog.ToolCoverage
		all   bool
		want  string
	}{
		{"a match", []runlog.Match{{Kind: runlog.MatchTarget}}, []runlog.ToolCoverage{{Tool: "nuclei", Tasks: 2, Unrecorded: 1}}, true, AnswerYes},
		{"every task recorded", nil, []runlog.ToolCoverage{full}, true, AnswerNo},
		{"nothing ran", nil, nil, true, AnswerNo},
		{"a task without a run log", nil, []runlog.ToolCoverage{{Tool: "nuclei", Tasks: 3, Unrecorded: 1}}, true, AnswerNotRecorded},
		{"a task from an unknown address", nil, []runlog.ToolCoverage{{Tool: "nuclei", Tasks: 3, UnknownSource: 1}}, true, AnswerNotRecorded},
		{"an unknown tool counts", nil, []runlog.ToolCoverage{{Tool: "", Tasks: 1, Unrecorded: 1}}, true, AnswerNotRecorded},
		{"a passive tool sends targets nothing", nil, []runlog.ToolCoverage{full, {Tool: "subfinder", Tasks: 4, Unrecorded: 4}}, true, AnswerNo},
		{"the caller may not see every task", nil, []runlog.ToolCoverage{full}, false, AnswerNotRecorded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := &fakeRepo{match: c.match, cov: c.cov}
			res, err := NewService(repo, nil).Lookup(context.Background(), shared.NewID(),
				LookupInput{Subject: "198.51.100.7", IncludeFindingTasks: c.all})
			if err != nil || res.Answer != c.want || res.Limited == c.all {
				t.Fatalf("answer %+v %v, want %s", res, err, c.want)
			}
			if !repo.span[0].Equal(repo.q.From) || !repo.span[1].Equal(repo.q.To) {
				t.Fatalf("jobs read for %v, lookup for %+v", repo.span, repo.q)
			}
		})
	}
}

// A host that did not respond leaves nothing in the run log: the job's own
// targets decide whether the answer may be no.
func TestLookup_JobTargets(t *testing.T) {
	job := func(tool string, held runlog.Held) runlog.JobMatch {
		return runlog.JobMatch{Task: runlog.Task{CommandID: shared.NewID(), Tool: tool}, Held: []runlog.Held{held}, Status: "completed"}
	}
	fid := shared.NewID()
	for _, c := range []struct {
		name     string
		jobs     []runlog.JobMatch
		match    []runlog.Match
		findings bool
		about    *shared.ID
		unread   int
		want     string
		matches  int
	}{
		{name: "no job had the host", findings: true, want: AnswerNo},
		{name: "a job had the host", jobs: []runlog.JobMatch{job("naabu", runlog.HeldYes)}, findings: true, want: AnswerLikely, matches: 1},
		{name: "too many jobs to read them all", unread: 3, findings: true, want: AnswerNotRecorded},
		{name: "too many jobs, one that was read had the host", jobs: []runlog.JobMatch{job("naabu", runlog.HeldYes)}, unread: 3, findings: true, want: AnswerLikely, matches: 1},
		{name: "a job may have had it", jobs: []runlog.JobMatch{job("naabu", runlog.HeldUnknown)}, findings: true, want: AnswerNotRecorded},
		{name: "a tool that sends targets nothing", jobs: []runlog.JobMatch{job("subfinder", runlog.HeldYes)}, findings: true, want: AnswerNo},
		{name: "a recorded connection", jobs: []runlog.JobMatch{job("naabu", runlog.HeldYes)}, match: []runlog.Match{{Kind: runlog.MatchTarget}}, findings: true, want: AnswerYes, matches: 1},
		{name: "a job about a finding, for a caller who may not see it", jobs: []runlog.JobMatch{job("nuclei", runlog.HeldYes)}, about: &fid, want: AnswerNotRecorded},
	} {
		s := NewService(&fakeRepo{jobs: c.jobs, left: c.unread, match: c.match, cov: []runlog.ToolCoverage{{Tool: "naabu", Tasks: 1}}}, &fakeSubjects{fid: c.about})
		got, err := s.Lookup(context.Background(), shared.NewID(), LookupInput{Subject: "app.example.com", IncludeFindingTasks: c.findings})
		if err != nil || got.Answer != c.want || len(got.Matches) != c.matches {
			t.Errorf("%s: %s with %d matches, %v; want %s with %d", c.name, got.Answer, len(got.Matches), err, c.want, c.matches)
		}
	}
}

// A read stopped for time is "not recorded", never an error and never no.
func TestLookup_TooSlow(t *testing.T) {
	for _, read := range []string{"lookup", "window", "jobs"} {
		got, err := NewService(&fakeRepo{slow: read}, nil).Lookup(context.Background(), shared.NewID(),
			LookupInput{Subject: "app.example.com", IncludeFindingTasks: true})
		if err != nil || got.Answer != AnswerNotRecorded || !got.Incomplete || got.From.IsZero() {
			t.Errorf("%s stopped: %+v %v", read, got, err)
		}
	}
	got, err := NewService(&fakeRepo{slow: "window", match: []runlog.Match{{Kind: runlog.MatchTarget}}}, nil).
		Lookup(context.Background(), shared.NewID(), LookupInput{Subject: "app.example.com", IncludeFindingTasks: true})
	if err != nil || got.Answer != AnswerYes {
		t.Errorf("a recorded match stands: %+v %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewService(&fakeRepo{slow: "jobs"}, nil).Lookup(ctx, shared.NewID(), LookupInput{Subject: "app.example.com"}); err == nil {
		t.Error("a caller that went away is an error, not an answer")
	}
}

// A caller who may not see tasks about findings gets the same result whether
// or not such a task had, or may have had, the host among its targets.
func TestLookup_FindingTasksLeaveNoTrace(t *testing.T) {
	job := func(held runlog.Held) runlog.JobMatch {
		return runlog.JobMatch{Task: runlog.Task{CommandID: shared.NewID(), Tool: "nuclei"}, Held: []runlog.Held{held}}
	}
	plain := job(runlog.HeldUnknown)
	fid := shared.NewID()
	ask := func(sub fakeSubjects, jobs ...runlog.JobMatch) LookupResult {
		t.Helper()
		got, err := NewService(&fakeRepo{jobs: jobs, cov: []runlog.ToolCoverage{{Tool: "nuclei", Tasks: 3}}}, sub).
			Lookup(context.Background(), shared.NewID(), LookupInput{Subject: "app.example.com", To: time.Unix(1_800_000_000, 0)})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := ask(fakeSubjects{fid: &fid, only: map[shared.ID]bool{}}, plain)
	if want.Unplaced != 1 {
		t.Fatalf("the caller's own task: %+v", want)
	}
	for _, held := range []runlog.Held{runlog.HeldYes, runlog.HeldUnknown} {
		about := job(held)
		if got := ask(fakeSubjects{fid: &fid, only: map[shared.ID]bool{about.Task.CommandID: true}}, about, plain); !reflect.DeepEqual(got, want) {
			t.Errorf("held %d: %+v, want %+v", held, got, want)
		}
	}
	if got := ask(fakeSubjects{err: errors.New("db down")}, job(runlog.HeldYes)); len(got.Matches) != 0 || got.Unplaced != 0 || got.Answer != AnswerNotRecorded {
		t.Errorf("subjects that cannot be read: %+v", got)
	}
}

// Many questions keep their order and their own window; equal ones are asked
// once, and one that cannot be asked is named.
func TestLookupMany(t *testing.T) {
	ctx, tenant, to := context.Background(), shared.NewID(), time.Unix(1_800_000_000, 0)
	ask := func(subject string, from, to time.Time) LookupInput {
		return LookupInput{Subject: subject, From: from, To: to, IncludeFindingTasks: true}
	}
	at := func(h int) time.Time { return to.Add(time.Duration(h) * time.Hour) }
	repo := &windowRepo{jobs: []runlog.WindowJob{
		{ID: shared.NewID(), Tool: "naabu", Claimed: ptr(at(-10)), Ended: ptr(at(-9)), Unrecorded: true},
	}}
	got, err := NewService(repo, nil).LookupMany(ctx, tenant, []LookupInput{
		ask("a.example.com", at(-3), at(-2)), ask("b.example.com", at(-10), at(-8)), ask("A.example.com.", at(-3), at(-2)),
	})
	if err != nil || len(got) != 3 || repo.asked != 2 {
		t.Fatalf("%+v %v, %d asked", got, err, repo.asked)
	}
	for i, want := range []string{AnswerNo, AnswerNotRecorded, AnswerNo} {
		if got[i].Answer != want {
			t.Errorf("question %d: %s, want %s", i, got[i].Answer, want)
		}
	}
	if !repo.span[0].Equal(at(-10)) || !repo.span[1].Equal(at(-2)) {
		t.Errorf("jobs read for %v", repo.span)
	}

	var bad *QuestionError
	if _, err := NewService(repo, nil).LookupMany(ctx, tenant, []LookupInput{ask("a.example.com", at(-3), at(-2)), ask("a b", at(-3), at(-2))}); !errors.As(err, &bad) || bad.Index != 1 || !errors.Is(err, ErrLookupSubject) {
		t.Errorf("a question that cannot be read: %v", err)
	}
	many := slices.Repeat([]LookupInput{ask("a.example.com", at(-3), at(-2))}, MaxLookupQuestions+1)
	// The largest list, spread evenly, each row its time plus and minus a margin.
	spread := func(over, margin time.Duration) []LookupInput {
		out := make([]LookupInput, MaxLookupQuestions)
		for i := range out {
			mid := to.Add(-over * time.Duration(i) / time.Duration(len(out)-1))
			out[i] = ask("a.example.com", mid.Add(-margin), mid.Add(margin))
		}
		return out
	}
	for name, c := range map[string]struct {
		in   []LookupInput
		want error
	}{
		"none":              {nil, ErrLookupCount},
		"too many":          {many, ErrLookupCount},
		"as many as may be": {many[1:], nil},
		"months apart":      {[]LookupInput{many[0], ask("a.example.com", at(-9000), at(-8999))}, nil},
		"rows of one day":   {spread(24*time.Hour, 5*time.Minute), nil},
		"rows of 90 days":   {spread(90*24*time.Hour, 5*time.Minute), nil},
		"rows of a year":    {spread(365*24*time.Hour, time.Hour), nil},
		"long times":        {[]LookupInput{ask("a.example.com", at(-1440), at(0)), ask("b.example.com", at(-3000), at(-2000))}, ErrLookupSpan},
	} {
		if _, err := NewService(repo, nil).LookupMany(ctx, tenant, c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// One question that leaves out tasks about findings: all do.
	in := []LookupInput{ask("a.example.com", at(-3), at(-2)), {Subject: "c.example.com", From: at(-3), To: at(-2)}}
	if got, err := NewService(repo, nil).LookupMany(ctx, tenant, in); err != nil || !got[0].Limited || !got[1].Limited {
		t.Errorf("one caller, two rights: %+v %v", got, err)
	}
}

func ptr(t time.Time) *time.Time { return &t }

// windowRepo holds only jobs in a window.
type windowRepo struct {
	fakeRepo
	jobs  []runlog.WindowJob
	asked int
}

func (f *windowRepo) Lookup(ctx context.Context, tenantID shared.ID, reader *shared.ID, qs []runlog.Query) ([]runlog.Found, error) {
	f.asked = len(qs)
	return f.fakeRepo.Lookup(ctx, tenantID, reader, qs)
}

func (f *windowRepo) Window(_ context.Context, _ shared.ID, _ *shared.ID, from, to time.Time) ([]runlog.WindowJob, bool, error) {
	f.span = [2]time.Time{from, to}
	return slices.Clone(f.jobs), false, nil
}

// savingRepo holds one job whose run log is saved after the first read.
type savingRepo struct {
	fakeRepo
	reads int
}

func (f *savingRepo) saved() bool { f.reads++; return f.reads > 1 }

func (f *savingRepo) Lookup(_ context.Context, _ shared.ID, _ *shared.ID, qs []runlog.Query) ([]runlog.Found, error) {
	if f.saved() {
		return slices.Repeat([]runlog.Found{{Matches: []runlog.Match{{Kind: runlog.MatchSource}}, Total: 1}}, len(qs)), nil
	}
	return make([]runlog.Found, len(qs)), nil
}

func (f *savingRepo) Window(_ context.Context, _ shared.ID, _ *shared.ID, from, to time.Time) ([]runlog.WindowJob, bool, error) {
	return []runlog.WindowJob{{ID: shared.NewID(), Tool: "nuclei", Claimed: &from, Ended: &to, Unrecorded: !f.saved()}}, false, nil
}

// A run log saved between two reads of a lookup never makes the answer no.
func TestLookup_RunLogSavedMeanwhile(t *testing.T) {
	got, err := NewService(&savingRepo{}, nil).Lookup(context.Background(), shared.NewID(),
		LookupInput{Subject: "198.51.100.7", IncludeFindingTasks: true})
	if err != nil || got.Answer == AnswerNo {
		t.Fatalf("the scan's own address: %s %v, %d tasks", got.Answer, err, got.Tasks)
	}
}

// More jobs than one lookup reads: no answer is no, and a match stands.
func TestLookup_MoreJobsThanRead(t *testing.T) {
	recorded := []runlog.ToolCoverage{{Tool: "nuclei", Tasks: 1}}
	for want, match := range map[string][]runlog.Match{AnswerNotRecorded: nil, AnswerYes: {{Kind: runlog.MatchTarget}}} {
		got, err := NewService(&fakeRepo{cov: recorded, more: true, match: match}, nil).Lookup(context.Background(), shared.NewID(),
			LookupInput{Subject: "app.example.com", IncludeFindingTasks: true})
		if err != nil || got.Answer != want || !got.Incomplete {
			t.Errorf("%s, incomplete %v, %v; want %s", got.Answer, got.Incomplete, err, want)
		}
	}
}

// heldRepo holds every read of the jobs until it is let go.
type heldRepo struct {
	fakeRepo
	in, out chan struct{}
}

func (f *heldRepo) Window(ctx context.Context, _ shared.ID, _ *shared.ID, _, _ time.Time) ([]runlog.WindowJob, bool, error) {
	f.in <- struct{}{}
	select {
	case <-f.out:
		return nil, false, nil
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (f *heldRepo) Lookup(_ context.Context, _ shared.ID, _ *shared.ID, qs []runlog.Query) ([]runlog.Found, error) {
	return make([]runlog.Found, len(qs)), nil
}

// A lookup past the bound of its organization, or of the process, is refused at
// once, for one question and for many; an ended one gives its place back.
func TestLookup_AtOnce(t *testing.T) {
	repo := &heldRepo{in: make(chan struct{}, 100), out: make(chan struct{})}
	svc := NewService(repo, nil)
	a, b, c := shared.NewID(), shared.NewID(), shared.NewID()
	ended := make(chan error, 100)
	ask := func(tenant shared.ID) {
		go func() {
			_, err := svc.Lookup(context.Background(), tenant, LookupInput{Subject: "app.example.com"})
			ended <- err
		}()
	}
	refused := func(tenant shared.ID, why string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, one := svc.Lookup(ctx, tenant, LookupInput{Subject: "app.example.com"})
		_, many := svc.LookupMany(ctx, tenant, []LookupInput{{Subject: "app.example.com"}, {Subject: "192.0.2.1"}})
		if !errors.Is(one, ErrLookupBusy) || !errors.Is(many, ErrLookupBusy) {
			t.Errorf("%s: %v, %v; want busy", why, one, many)
		}
	}
	running := func(n int) {
		t.Helper()
		for range n {
			select {
			case <-repo.in:
			case err := <-ended:
				t.Fatalf("a lookup ended early: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("a lookup did not start")
			}
		}
	}
	for range 2 {
		ask(a)
	}
	running(2)
	refused(a, "a third of one organization")
	for range 2 {
		ask(b)
	}
	running(2)
	refused(c, "a fifth of all")
	if _, err := svc.Lookup(context.Background(), c, LookupInput{Subject: "not a host"}); !errors.Is(err, ErrLookupSubject) {
		t.Errorf("a wrong question while busy: %v", err)
	}
	for range 4 {
		repo.out <- struct{}{}
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		ask(a)
	}
	running(2)
	close(repo.out)
	for range 2 {
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
	}
	if svc.lookups != 0 || len(svc.running) != 0 {
		t.Errorf("places left behind: %d, %v", svc.lookups, svc.running)
	}
}

// A caller whose campaigns limit the tasks: the hidden ones are read once for all
// questions, only those with one in their window are marked, and what cannot be
// read marks them all.
func TestLookupMany_CampaignReader(t *testing.T) {
	ctx, tenant, to, reader := context.Background(), shared.NewID(), time.Unix(1_800_000_000, 0), shared.NewID()
	at := func(h int) time.Time { return to.Add(time.Duration(h) * time.Hour) }
	same := reader
	in := []LookupInput{
		{Subject: "a.example.com", From: at(-3), To: at(-2), IncludeFindingTasks: true, CampaignReader: &reader},
		{Subject: "b.example.com", From: at(-10), To: at(-8), IncludeFindingTasks: true, CampaignReader: &same},
	}
	ran := []runlog.WindowJob{{Claimed: ptr(at(-9)), Ended: ptr(at(-9))}}
	for name, c := range map[string]struct {
		repo *fakeRepo
		want [2]string
	}{
		"one window":      {&fakeRepo{hidden: ran}, [2]string{AnswerNo, AnswerNotRecorded}},
		"nothing hidden":  {&fakeRepo{}, [2]string{AnswerNo, AnswerNo}},
		"more than read":  {&fakeRepo{moreHidden: true}, [2]string{AnswerNotRecorded, AnswerNotRecorded}},
		"stopped by time": {&fakeRepo{slow: "hidden"}, [2]string{AnswerNotRecorded, AnswerNotRecorded}},
	} {
		got, err := NewService(c.repo, nil).LookupMany(ctx, tenant, in)
		if err != nil {
			t.Fatal(name, err)
		}
		for i, want := range c.want {
			if got[i].Answer != want || got[i].Limited != (want != AnswerNo) {
				t.Errorf("%s, question %d: %s, limited %v, want %s", name, i, got[i].Answer, got[i].Limited, want)
			}
		}
		if c.repo.hiddenReads != 1 || len(c.repo.readers) != 2 {
			t.Errorf("%s: %d reads of hidden tasks, %d of jobs and matches", name, c.repo.hiddenReads, len(c.repo.readers))
		}
		for _, r := range c.repo.readers {
			if r == nil || *r != reader {
				t.Errorf("%s: read for %v", name, r)
			}
		}
	}
	in[1].CampaignReader = nil
	repo := &fakeRepo{}
	if got, err := NewService(repo, nil).LookupMany(ctx, tenant, in); err == nil || len(repo.readers) != 0 {
		t.Errorf("questions of two callers: %+v %v", got, err)
	}
}
