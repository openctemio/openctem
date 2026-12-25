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
	// CampaignReader, when set, leaves out the tasks and jobs about a pentest finding
	// this person may not see.
	CampaignReader *shared.ID
	Limit          int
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

// CoverageQuery asks how completely tasks are recorded: those of one run
// (RunID), or those that ran in a window (From, To).
type CoverageQuery struct {
	RunID    *shared.ID
	From, To time.Time
	// Addr: the question is about an address, so a task whose hosts lack
	// their addresses, or whose own address is unknown, cannot be ruled out.
	Addr bool
}

// ToolCoverage counts the tasks of one tool that a sensor took.
type ToolCoverage struct {
	Tool  string
	Tasks int
	// Unrecorded tasks have no run log, or one that does not say every host
	// (none, or more than are kept).
	Unrecorded int
	// UnknownSource tasks are recorded, but not the address they left from.
	UnknownSource int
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
	// Lookup finds the tasks that match q, newest first.
	Lookup(ctx context.Context, tenantID shared.ID, q Query) ([]Match, error)
	// HidesTasks reports whether q.CampaignReader leaves out a task or a job
	// of q's window, whatever its host or address.
	HidesTasks(ctx context.Context, tenantID shared.ID, q Query) (bool, error)
	// Jobs finds the jobs a sensor took in q's window whose own target list
	// holds the looked up host or address, or may hold it (Held is never
	// HeldNo), newest first. It reads a bounded amount: unread is how many
	// jobs of the window it did not look at (the oldest, or removed since). A
	// job that a sensor gave back to the queue is HeldUnknown. A read of Lookup, Coverage
	// or Jobs that the database or ctx stopped for time is ErrTooSlow.
	Jobs(ctx context.Context, tenantID shared.ID, q Query) (jobs []JobMatch, unread int, err error)
	// Coverage counts tasks by tool, and those without a full run log.
	Coverage(ctx context.Context, tenantID shared.ID, q CoverageQuery) ([]ToolCoverage, error)
}
