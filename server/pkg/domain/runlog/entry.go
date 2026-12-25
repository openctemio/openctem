package runlog

import (
	"context"
	"net/netip"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Entry is one task's run log as stored: the sensor's report (Log) and what
// the platform knows about the task itself.
type Entry struct {
	TenantID  shared.ID
	CommandID shared.ID
	ScanRunID *shared.ID
	StepKey   string
	// SensorID is the organization sensor that ran the task; nil for a
	// shared sensor (an instance sensor's id is never kept per tenant).
	SensorID *shared.ID
	// AboutFinding: a retest or validate task, read under the finding's
	// rules (left out for a caller without findings:read or with a
	// restricted data scope).
	AboutFinding bool
	// SeenIP is the address the platform saw the sensor at when it
	// completed the task (direct traffic only; invalid otherwise).
	SeenIP      netip.Addr
	StartedAt   *time.Time
	CompletedAt time.Time
	Log         Log
}

// Task is a stored task header, as read back.
type Task struct {
	CommandID   shared.ID
	ScanRunID   *shared.ID
	StepKey     string
	SensorID    *shared.ID
	SensorName  string
	Tool        string
	ToolVersion string
	Via         string
	SeenIP      string
	// ExitAddrs are the verified exit addresses of the proxy endpoints the
	// task's traffic went through.
	ExitAddrs   []string
	Checks      []string
	ChecksTotal int
	HostsTotal  int
	StartedAt   *time.Time
	CompletedAt time.Time
}

// HostRow is a stored host row, with its task.
type HostRow struct {
	CommandID shared.ID
	Host
}

// RunPage is a run's run log: its tasks and a page of their host rows.
type RunPage struct {
	Tasks      []Task
	Hosts      []HostRow
	HostsTotal int
}

// Match kinds of a lookup.
const (
	// MatchTarget: the host or address was one the task sent requests to.
	MatchTarget = "target"
	// MatchSource: the address is the one the task's traffic left from.
	MatchSource = "source"
	// MatchJob: the host was among the job's targets; no connection to it was
	// recorded.
	MatchJob = "job"
)

// Bounds of a lookup.
const (
	MaxLookupWindow = 90 * 24 * time.Hour
	MaxLookupRows   = 100
)

// Query is a "was this us?" lookup: one host name or one address, and a
// time window. Exactly one of Host and Addr is set.
type Query struct {
	Host string
	Addr netip.Addr
	From time.Time
	To   time.Time
	// IncludeFindingTasks: the caller may read tasks about findings.
	IncludeFindingTasks bool
	Limit               int
}

// Match is one task that matches a lookup.
type Match struct {
	Kind string
	Task Task
	// Host is the matched host (MatchTarget) or "" (MatchSource).
	Host string
	// Requests, Hosts, FirstAt and LastAt: the matched host's figures
	// (MatchTarget), or the task's totals over all its hosts (MatchSource).
	Requests int64
	Hosts    int
	FirstAt  time.Time
	LastAt   time.Time
	// JobStatus is the job's status (MatchJob only).
	JobStatus string
}

// ToolCoverage counts the tasks of one tool that a sensor took.
type ToolCoverage struct {
	Tool  string
	Tasks int
	// Unrecorded tasks have no run log, or one that does not say every host
	// (none, or more than are kept).
	Unrecorded int
	// UnknownSource tasks are recorded, but not the address they left from
	// (counted for a question about an address).
	UnknownSource int
}

// Found are the recorded matches of one question: of each kind the newest,
// at most Query.Limit, and Total of both, each counted to at most MaxLookupRows.
type Found struct {
	Matches []Match
	Total   int
}

// Repository stores and reads run logs. Every method is tenant-scoped.
type Repository interface {
	// Save stores e once per task: a second save of the same task stores
	// nothing and reports false. Proxy endpoint ids the platform did not
	// hand the task are dropped.
	Save(ctx context.Context, e Entry) (bool, error)
	// ListForRun reads a run's tasks and a page of their hosts, most
	// requests first.
	ListForRun(ctx context.Context, tenantID, runID shared.ID, limit, offset int) (RunPage, error)
	// Lookup finds the recorded tasks that match each question, one entry for
	// each, newest first. reader, when set, leaves out the tasks about a pentest
	// finding this person may not see.
	Lookup(ctx context.Context, tenantID shared.ID, reader *shared.ID, qs []Query) ([]Found, error)
	// Window reads the jobs that contact targets and that a sensor had, or may
	// have had, between from and to, without their targets. It reads a bounded
	// number, the newest: more says that there are others. reader, when set, leaves
	// out the jobs about a pentest finding this person may not see: they are
	// neither read nor counted by more.
	Window(ctx context.Context, tenantID shared.ID, reader *shared.ID, from, to time.Time) (jobs []WindowJob, more bool, err error)
	// Hidden reads when the jobs and recorded tasks ran that Window and Lookup
	// leave out for reader between from and to: their times only. It reads a
	// bounded number: more says that there are others.
	Hidden(ctx context.Context, tenantID, reader shared.ID, from, to time.Time) (jobs []WindowJob, more bool, err error)
	// Jobs finds those of jobs, in their order, whose own target list holds or may
	// hold the host or address of a question that ran in its window
	// (WindowJob.Touches). It reads a bounded amount for all questions together:
	// unread are the jobs it did not look at (the last ones, or removed since).
	// A job that a sensor gave back to the queue is HeldUnknown. A read of
	// Lookup, Window, Hidden or Jobs that the database or ctx stopped for time is
	// ErrTooSlow.
	Jobs(ctx context.Context, tenantID shared.ID, qs []Query, jobs []WindowJob) (found []JobMatch, unread []WindowJob, err error)
	// Coverage counts a run's tasks by tool, and those without a full run log.
	Coverage(ctx context.Context, tenantID, runID shared.ID) ([]ToolCoverage, error)
}
