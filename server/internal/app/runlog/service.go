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
	"strings"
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
)

// subjects tells whether a command is about a finding (*commandlog.Service).
type subjects interface {
	CommandSubject(ctx context.Context, tenantID, commandID shared.ID) (*shared.ID, error)
}

// Service records and reads run logs.
type Service struct {
	repo     runlog.Repository
	subjects subjects
	now      func() time.Time
}

// NewService returns a run log service. subjects may be nil (no command is
// then read as about a finding).
func NewService(repo runlog.Repository, s subjects) *Service {
	return &Service{repo: repo, subjects: s, now: time.Now}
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
	cov, err := s.repo.Coverage(ctx, tenantID, runlog.CoverageQuery{RunID: &runID})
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
			sum.UnknownSource += c.UnknownSource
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
	// AnswerNo: no task matches, and every task that ran in the window is
	// fully recorded and visible to the caller.
	AnswerNo = "no"
	// AnswerNotRecorded: no task matches, but one could have: it has no full
	// run log, or the caller may not see every task.
	AnswerNotRecorded = "not_recorded"
)

// LookupResult is the answer to "was this us?" and what it rests on.
type LookupResult struct {
	Answer   string
	Matches  []runlog.Match
	From, To time.Time
	// Tasks that contact targets and ran in the window; Unrecorded and
	// UnknownSource as in runlog.ToolCoverage.
	Tasks, Unrecorded, UnknownSource int
	// Limited: tasks about findings the caller may not see are left out.
	Limited bool
}

// Lookup answers whether the organization's tasks sent requests to one host
// or address, or left from that address, in a window.
func (s *Service) Lookup(ctx context.Context, tenantID shared.ID, in LookupInput) (LookupResult, error) {
	q := runlog.Query{IncludeFindingTasks: in.IncludeFindingTasks, CampaignReader: in.CampaignReader, Limit: runlog.MaxLookupRows}
	subject := strings.TrimSpace(in.Subject)
	if a, err := netip.ParseAddr(strings.Trim(subject, "[]")); err == nil && a.Zone() == "" {
		q.Addr = a.Unmap()
	} else if h := runlog.NormalizeHost(subject); h != "" && !strings.Contains(subject, "://") && !strings.Contains(subject, "/") {
		q.Host = h
	} else {
		return LookupResult{}, ErrLookupSubject
	}
	q.To = in.To
	if q.To.IsZero() {
		q.To = s.now()
	}
	q.From = in.From
	if q.From.IsZero() {
		q.From = q.To.Add(-DefaultLookupWindow)
	}
	if !q.To.After(q.From) || q.To.Sub(q.From) > runlog.MaxLookupWindow {
		return LookupResult{}, ErrLookupWindow
	}
	out, err := s.repo.Lookup(ctx, tenantID, q)
	if err != nil {
		return LookupResult{}, fmt.Errorf("run log lookup: %w", err)
	}
	cov, err := s.repo.Coverage(ctx, tenantID, runlog.CoverageQuery{From: q.From, To: q.To, Addr: q.Addr.IsValid()})
	if err != nil {
		return LookupResult{}, fmt.Errorf("run log lookup: %w", err)
	}
	limited := !in.IncludeFindingTasks
	if !limited && in.CampaignReader != nil {
		if limited, err = s.repo.HidesTasks(ctx, tenantID, q); err != nil {
			return LookupResult{}, fmt.Errorf("run log lookup: %w", err)
		}
	}
	sum := contacting(cov)
	res := LookupResult{Matches: out, From: q.From, To: q.To, Tasks: sum.Tasks, Unrecorded: sum.Unrecorded,
		UnknownSource: sum.UnknownSource, Limited: limited}
	switch {
	case len(out) > 0:
		res.Answer = AnswerYes
	case res.Unrecorded > 0 || res.UnknownSource > 0 || res.Limited:
		res.Answer = AnswerNotRecorded
	default:
		res.Answer = AnswerNo
	}
	return res, nil
}

// IsInputError reports whether err is a lookup input error.
func IsInputError(err error) bool {
	return errors.Is(err, ErrLookupSubject) || errors.Is(err, ErrLookupWindow)
}
