package runlog

import (
	"context"
	"encoding/json"
	"errors"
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
	cov   []runlog.ToolCoverage
	covQ  runlog.CoverageQuery
}

func (f *fakeRepo) HidesTasks(context.Context, shared.ID, runlog.Query) (bool, error) {
	return false, nil
}

func (f *fakeRepo) Coverage(_ context.Context, _ shared.ID, q runlog.CoverageQuery) ([]runlog.ToolCoverage, error) {
	f.covQ = q
	return f.cov, nil
}

func (f *fakeRepo) Save(_ context.Context, e runlog.Entry) (bool, error) {
	f.saved = append(f.saved, e)
	return true, nil
}

func (f *fakeRepo) ListForRun(context.Context, shared.ID, shared.ID, int, int) (runlog.RunPage, error) {
	return runlog.RunPage{}, nil
}

func (f *fakeRepo) Lookup(_ context.Context, _ shared.ID, q runlog.Query) ([]runlog.Match, error) {
	f.q = &q
	return f.match, nil
}

type fakeSubjects struct {
	fid *shared.ID
	err error
}

func (f fakeSubjects) CommandSubject(context.Context, shared.ID, shared.ID) (*shared.ID, error) {
	return f.fid, f.err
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
			if !repo.covQ.Addr || !repo.covQ.From.Equal(repo.q.From) || !repo.covQ.To.Equal(repo.q.To) {
				t.Fatalf("coverage asked for %+v, lookup for %+v", repo.covQ, repo.q)
			}
		})
	}
}
