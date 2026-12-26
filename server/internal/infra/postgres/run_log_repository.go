package postgres

// Scan run log storage (docs/architecture/scan-run-log.md): one row per
// task in scan_run_logs, one per task and host in scan_run_log_hosts. Every
// query filters on tenant_id.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RunLogRepository is the postgres runlog.Repository.
type RunLogRepository struct {
	db *DB
	// windowJobs is how many jobs one Window reads.
	windowJobs int
}

// NewRunLogRepository returns a run log repository on db.
func NewRunLogRepository(db *DB) *RunLogRepository {
	return &RunLogRepository{db: db, windowJobs: maxWindowJobs}
}

var _ runlog.Repository = (*RunLogRepository)(nil)

func runLogOptID(id *shared.ID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

func runLogOptAddr(a netip.Addr) any {
	if !a.IsValid() {
		return nil
	}
	return a.String()
}

// addrsPartial reports whether a host lacks its full list of addresses: it
// names none, or as many as are kept.
func addrsPartial(hosts []runlog.Host) bool {
	for _, h := range hosts {
		if len(h.Addrs) == 0 || len(h.Addrs) >= runlog.MaxAddrs {
			return true
		}
	}
	return false
}

// Save stores a task's run log once. Proxy endpoint ids are kept only when
// the platform handed them to this task (proxy_command_egress).
func (r *RunLogRepository) Save(ctx context.Context, e runlog.Entry) (bool, error) {
	eps := make([]string, 0, len(e.Log.Endpoints))
	for _, id := range e.Log.Endpoints {
		eps = append(eps, id.String())
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin run log: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var started any
	if e.StartedAt != nil {
		started = *e.StartedAt
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO scan_run_logs (tenant_id, command_id, scan_run_id, step_key, sensor_id, about_finding,
		    tool, tool_version, egress_via, seen_ip, endpoint_ids, checks, checks_total, hosts_total,
		    started_at, completed_at, addrs_partial)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::inet,
		    ARRAY(SELECT DISTINCT x FROM unnest($11::uuid[]) AS x
		           WHERE x IN (SELECT unnest(p.endpoint_ids) FROM proxy_command_egress p
		                        WHERE p.tenant_id = $1 AND p.command_id = $2)),
		    COALESCE($12::text[], '{}'), $13, $14, $15, $16, $17)
		ON CONFLICT (tenant_id, command_id) DO NOTHING`,
		e.TenantID.String(), e.CommandID.String(), runLogOptID(e.ScanRunID), e.StepKey, runLogOptID(e.SensorID), e.AboutFinding,
		e.Log.Tool, e.Log.ToolVersion, e.Log.Via, runLogOptAddr(e.SeenIP), pq.Array(eps), pq.Array(e.Log.Checks),
		e.Log.ChecksTotal, e.Log.HostsTotal, started, e.CompletedAt, addrsPartial(e.Log.Hosts))
	if err != nil {
		return false, fmt.Errorf("insert run log: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if len(e.Log.Hosts) > 0 {
		if err := insertRunLogHosts(ctx, tx, e); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit run log: %w", err)
	}
	return true, nil
}

func insertRunLogHosts(ctx context.Context, tx *sql.Tx, e runlog.Entry) error {
	n := len(e.Log.Hosts)
	hosts, addrs := make([]string, n), make([]string, n)
	reqs, conns := make([]int64, n), make([]int64, n)
	firsts, lasts := make([]time.Time, n), make([]time.Time, n)
	s2, s3, s4, s5, se := make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n), make([]int64, n)
	checks, outside := make([]int64, n), make([]bool, n)
	for i, h := range e.Log.Hosts {
		hosts[i] = h.Host
		parts := make([]string, len(h.Addrs))
		for j, a := range h.Addrs {
			parts[j] = a.String()
		}
		addrs[i] = strings.Join(parts, ",")
		reqs[i], conns[i] = h.Requests, h.Connections
		firsts[i], lasts[i] = h.FirstAt, h.LastAt
		s2[i], s3[i], s4[i], s5[i], se[i] = h.Status.S2xx, h.Status.S3xx, h.Status.S4xx, h.Status.S5xx, h.Status.Error
		checks[i], outside[i] = int64(h.ChecksTotal), h.OutsideTargets
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO scan_run_log_hosts (tenant_id, command_id, host, addrs, requests, connections, first_at, last_at,
		    status_2xx, status_3xx, status_4xx, status_5xx, status_error, checks_total, outside_targets)
		SELECT $1, $2, u.host, COALESCE(string_to_array(NULLIF(u.addrs, ''), ',')::inet[], '{}'),
		       u.reqs, u.conns, u.first_at, u.last_at, u.s2, u.s3, u.s4, u.s5, u.se, u.checks::int, u.outside
		  FROM unnest($3::text[], $4::text[], $5::bigint[], $6::bigint[], $7::timestamptz[], $8::timestamptz[],
		              $9::bigint[], $10::bigint[], $11::bigint[], $12::bigint[], $13::bigint[], $14::bigint[], $15::bool[])
		       AS u(host, addrs, reqs, conns, first_at, last_at, s2, s3, s4, s5, se, checks, outside)
		ON CONFLICT (tenant_id, command_id, host) DO NOTHING`,
		e.TenantID.String(), e.CommandID.String(), pq.Array(hosts), pq.Array(addrs), pq.Array(reqs), pq.Array(conns),
		pq.Array(firsts), pq.Array(lasts), pq.Array(s2), pq.Array(s3), pq.Array(s4), pq.Array(s5), pq.Array(se),
		pq.Array(checks), pq.Array(outside))
	if err != nil {
		return fmt.Errorf("insert run log hosts: %w", err)
	}
	return nil
}

// runLogTaskColumns reads a task header (alias l) with its sensor's name and the
// verified exit addresses of its proxy endpoints.
const runLogTaskColumns = `
	l.command_id, l.scan_run_id, l.step_key, l.sensor_id, COALESCE(s.name, ''),
	l.tool, l.tool_version, l.egress_via, COALESCE(host(l.seen_ip), ''),
	ARRAY(SELECT DISTINCT host(x.address) FROM proxy_endpoint_exits x
	       WHERE x.tenant_id = l.tenant_id AND x.endpoint_id = ANY(l.endpoint_ids) ORDER BY 1),
	l.checks, l.checks_total, l.hosts_total, l.started_at, l.completed_at`

const runLogTaskFrom = `
	scan_run_logs l
	LEFT JOIN sensors s ON s.id = l.sensor_id AND s.tenant_id = l.tenant_id`

// runLogTaskRow receives runLogTaskColumns, in their order.
type runLogTaskRow struct {
	t             runlog.Task
	cmd           string
	run, sensor   sql.NullString
	started       sql.NullTime
	exits, checks pq.StringArray
}

func (r *runLogTaskRow) task() runlog.Task {
	t := r.t
	t.CommandID = shared.MustIDFromString(r.cmd)
	if r.run.Valid {
		id := shared.MustIDFromString(r.run.String)
		t.ScanRunID = &id
	}
	if r.sensor.Valid {
		id := shared.MustIDFromString(r.sensor.String)
		t.SensorID = &id
	}
	if r.started.Valid {
		v := r.started.Time
		t.StartedAt = &v
	}
	t.ExitAddrs, t.Checks = []string(r.exits), []string(r.checks)
	if t.ExitAddrs == nil {
		t.ExitAddrs = []string{}
	}
	if t.Checks == nil {
		t.Checks = []string{}
	}
	return t
}

const runLogHostColumns = `h.host, ARRAY(SELECT host(a) FROM unnest(h.addrs) a), h.requests, h.connections, h.first_at, h.last_at,
	h.status_2xx, h.status_3xx, h.status_4xx, h.status_5xx, h.status_error, h.checks_total, h.outside_targets`

func addrsOf(in pq.StringArray) []netip.Addr {
	out := make([]netip.Addr, 0, len(in))
	for _, s := range in {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// maxRunLogTasks bounds the task headers a run read returns.
const maxRunLogTasks = 1000

// ListForRun reads a run's tasks and a page of their hosts.
func (r *RunLogRepository) ListForRun(ctx context.Context, tenantID, runID shared.ID, limit, offset int) (runlog.RunPage, error) {
	page := runlog.RunPage{Tasks: []runlog.Task{}, Hosts: []runlog.HostRow{}}
	tasks, err := r.runTasks(ctx, tenantID, runID)
	if err != nil {
		return page, err
	}
	page.Tasks = tasks
	if len(page.Tasks) == 0 {
		return page, nil
	}
	hrows, err := r.db.QueryContext(ctx, `
		SELECT h.command_id, `+runLogHostColumns+`, count(*) OVER ()
		  FROM scan_run_log_hosts h
		  JOIN scan_run_logs l ON l.tenant_id = h.tenant_id AND l.command_id = h.command_id
		 WHERE l.tenant_id = $1 AND l.scan_run_id = $2
		 ORDER BY h.requests DESC, h.host, h.command_id
		 LIMIT $3 OFFSET $4`, tenantID.String(), runID.String(), limit, offset)
	if err != nil {
		return page, fmt.Errorf("list run log hosts: %w", err)
	}
	defer func() { _ = hrows.Close() }()
	for hrows.Next() {
		var (
			row   runlog.HostRow
			cmd   string
			addrs pq.StringArray
		)
		if err := hrows.Scan(&cmd, &row.Host.Host, &addrs, &row.Requests, &row.Connections, &row.FirstAt, &row.LastAt,
			&row.Status.S2xx, &row.Status.S3xx, &row.Status.S4xx, &row.Status.S5xx, &row.Status.Error,
			&row.ChecksTotal, &row.OutsideTargets, &page.HostsTotal); err != nil {
			return page, fmt.Errorf("scan run log host: %w", err)
		}
		row.CommandID = shared.MustIDFromString(cmd)
		row.Addrs = addrsOf(addrs)
		page.Hosts = append(page.Hosts, row)
	}
	if err := hrows.Err(); err != nil {
		return page, fmt.Errorf("list run log hosts: %w", err)
	}
	if len(page.Hosts) == 0 && offset > 0 {
		// Past the last page: the total is still told.
		if err := r.db.QueryRowContext(ctx, `
			SELECT count(*) FROM scan_run_log_hosts h
			  JOIN scan_run_logs l ON l.tenant_id = h.tenant_id AND l.command_id = h.command_id
			 WHERE l.tenant_id = $1 AND l.scan_run_id = $2`, tenantID.String(), runID.String()).Scan(&page.HostsTotal); err != nil {
			return page, fmt.Errorf("count run log hosts: %w", err)
		}
	}
	return page, nil
}

// runTasks reads a run's task headers.
func (r *RunLogRepository) runTasks(ctx context.Context, tenantID, runID shared.ID) ([]runlog.Task, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+runLogTaskColumns+` FROM `+runLogTaskFrom+`
		WHERE l.tenant_id = $1 AND l.scan_run_id = $2
		ORDER BY l.completed_at, l.command_id LIMIT $3`, tenantID.String(), runID.String(), maxRunLogTasks)
	if err != nil {
		return nil, fmt.Errorf("list run log tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []runlog.Task{}
	for rows.Next() {
		var r runLogTaskRow
		if err := rows.Scan(&r.cmd, &r.run, &r.t.StepKey, &r.sensor, &r.t.SensorName, &r.t.Tool, &r.t.ToolVersion, &r.t.Via, &r.t.SeenIP,
			&r.exits, &r.checks, &r.t.ChecksTotal, &r.t.HostsTotal, &r.started, &r.t.CompletedAt); err != nil {
			return nil, fmt.Errorf("scan run log task: %w", err)
		}
		out = append(out, r.task())
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list run log tasks: %w", err)
	}
	return out, nil
}

// lookupQuestionsSQL are the questions of a lookup, numbered from 1: names have
// no address ($2 to $5, as questionArgs gives them).
const lookupQuestionsSQL = `unnest($2::text[], $3::inet[], $4::timestamptz[], $5::timestamptz[]) WITH ORDINALITY AS q(host, addr, from_at, to_at, i)`

// lookupFoundSQL counts the rows of x, the newest of one question, and numbers
// them; the caller keeps the first ones. Hosts of one task often share a time, so
// their names decide last: the same question always shows the same host.
const lookupFoundSQL = `SELECT x.*, count(*) OVER () AS total, row_number() OVER (ORDER BY x.last_at DESC, x.command_id, x.host) AS nth FROM`

// lookupHostRowsSQL and lookupSourceRowsSQL read the rows in the window of question
// q. Each way to match is its own read, so each uses its index: with both in one
// condition the database reads all rows of the organization for every question.
const (
	lookupHostRowsSQL = `SELECT h.command_id, h.host, h.requests, h.first_at, h.last_at FROM scan_run_log_hosts h
		WHERE h.tenant_id = $1 AND h.last_at >= q.from_at AND h.first_at <= q.to_at`
	lookupSourceRowsSQL = `SELECT t.command_id, t.completed_at FROM scan_run_logs t
		WHERE t.tenant_id = $1 AND t.completed_at >= q.from_at AND COALESCE(t.started_at, t.completed_at) <= q.to_at
		  AND ($6 OR NOT t.about_finding)`
)

func questionArgs(tenantID shared.ID, qs []runlog.Query) []any {
	hosts, addrs := make([]string, len(qs)), make([]sql.NullString, len(qs))
	from, to := make([]time.Time, len(qs)), make([]time.Time, len(qs))
	for i, q := range qs {
		hosts[i], from[i], to[i] = q.Host, q.From, q.To
		if q.Addr.IsValid() {
			hosts[i] = q.Addr.String()
			addrs[i] = sql.NullString{String: hosts[i], Valid: true}
		}
	}
	return []any{tenantID.String(), pq.Array(hosts), pq.Array(addrs), pq.Array(from), pq.Array(to)}
}

// hiddenCommandsSQL starts a statement with hidden_commands, the commands about
// a pentest finding the reader bound at $n may not see; empty without a reader.
// The organization is $1.
func hiddenCommandsSQL(reader *shared.ID, n int) string {
	if reader == nil {
		return ""
	}
	return fmt.Sprintf("WITH hidden_commands(id) AS MATERIALIZED (%s)", hiddenFindingCommandsSQL("$1::uuid", fmt.Sprintf("$%d::uuid", n)))
}

// Lookup finds the tasks a host or an address matches in a window: as a
// target (the host, or an address of it) and, for an address, as the
// source the traffic left from (the address the platform saw the sensor at,
// or a verified exit address of a proxy endpoint the task used). All questions
// are answered with one read of each kind.
func (r *RunLogRepository) Lookup(ctx context.Context, tenantID shared.ID, reader *shared.ID, qs []runlog.Query) ([]runlog.Found, error) {
	out := make([]runlog.Found, len(qs))
	for i := range out {
		out[i].Matches = []runlog.Match{}
	}
	if len(qs) == 0 {
		return out, nil
	}
	keep, findings, addrs := runlog.MaxLookupRows, qs[0].IncludeFindingTasks, false
	if l := qs[0].Limit; l > 0 {
		keep = min(l, keep)
	}
	for _, q := range qs {
		addrs = addrs || q.Addr.IsValid()
		findings = findings && q.IncludeFindingTasks
	}
	args, hidden, visible := append(questionArgs(tenantID, qs), findings, runlog.MaxLookupRows, keep), hiddenCommandsSQL(reader, 9), ""
	if reader != nil {
		args, visible = append(args, reader.String()), ` AND NOT (t.about_finding AND t.command_id IN (SELECT id FROM hidden_commands))`
	}
	rows, err := r.db.QueryContext(ctx, hidden+`
		SELECT q.i, f.total, `+runLogTaskColumns+`, f.host, f.requests, 1, f.first_at, f.last_at
		  FROM `+lookupQuestionsSQL+`
		 CROSS JOIN LATERAL (`+lookupFoundSQL+` (
		       SELECT h.*
		         FROM (`+lookupHostRowsSQL+` AND h.host = q.host
		               UNION ALL `+lookupHostRowsSQL+` AND q.addr IS NOT NULL AND h.addrs @> ARRAY[q.addr] AND h.host <> q.host) h
		         JOIN scan_run_logs t ON t.tenant_id = $1 AND t.command_id = h.command_id
		        WHERE ($6 OR NOT t.about_finding)`+visible+`
		        ORDER BY h.last_at DESC, h.command_id, h.host
		        LIMIT $7) x) f
		  JOIN `+runLogTaskFrom+` ON l.tenant_id = $1 AND l.command_id = f.command_id
		 WHERE f.nth <= $8
		 ORDER BY q.i, f.nth`, args...)
	if err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log lookup by target: %w", err))
	}
	if err = appendMatches(ctx, out, rows, runlog.MatchTarget); err != nil || !addrs {
		return out, err
	}
	rows, err = r.db.QueryContext(ctx, hidden+`
		SELECT q.i, f.total, `+runLogTaskColumns+`, '', COALESCE(agg.requests, 0), COALESCE(agg.hosts, 0),
		       COALESCE(agg.first_at, COALESCE(l.started_at, l.completed_at)), COALESCE(agg.last_at, l.completed_at)
		  FROM `+lookupQuestionsSQL+`
		 CROSS JOIN LATERAL (`+lookupFoundSQL+` (
		       SELECT t.command_id, t.completed_at AS last_at, '' AS host
		         FROM (`+lookupSourceRowsSQL+visible+` AND t.seen_ip = q.addr
		               UNION `+lookupSourceRowsSQL+visible+` AND cardinality(t.endpoint_ids) > 0 AND t.endpoint_ids && ARRAY(
		                   SELECT x.endpoint_id FROM proxy_endpoint_exits x WHERE x.tenant_id = $1 AND x.address = q.addr)) t
		        ORDER BY t.completed_at DESC, t.command_id
		        LIMIT $7) x) f
		  JOIN `+runLogTaskFrom+` ON l.tenant_id = $1 AND l.command_id = f.command_id
		  LEFT JOIN LATERAL (
		       SELECT sum(h.requests)::bigint AS requests, count(*)::int AS hosts,
		              min(h.first_at) AS first_at, max(h.last_at) AS last_at
		         FROM scan_run_log_hosts h
		        WHERE h.tenant_id = l.tenant_id AND h.command_id = l.command_id) agg ON true
		 WHERE q.addr IS NOT NULL AND f.nth <= $8
		 ORDER BY q.i, f.nth`, args...)
	if err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log lookup by source: %w", err))
	}
	return out, appendMatches(ctx, out, rows, runlog.MatchSource)
}

// appendMatches adds the rows of one kind to the questions they answer.
func appendMatches(ctx context.Context, out []runlog.Found, rows *sql.Rows, kind string) error {
	defer func() { _ = rows.Close() }()
	last := 0
	for rows.Next() {
		m := runlog.Match{Kind: kind}
		var r runLogTaskRow
		var i, total int
		if err := rows.Scan(&i, &total, &r.cmd, &r.run, &r.t.StepKey, &r.sensor, &r.t.SensorName, &r.t.Tool, &r.t.ToolVersion, &r.t.Via, &r.t.SeenIP,
			&r.exits, &r.checks, &r.t.ChecksTotal, &r.t.HostsTotal, &r.started, &r.t.CompletedAt,
			&m.Host, &m.Requests, &m.Hosts, &m.FirstAt, &m.LastAt); err != nil {
			return lookupError(ctx, fmt.Errorf("scan run log match: %w", err))
		}
		m.Task = r.task()
		if f := &out[i-1]; i != last {
			f.Total += total
			last = i
		}
		out[i-1].Matches = append(out[i-1].Matches, m)
	}
	if err := rows.Err(); err != nil {
		return lookupError(ctx, fmt.Errorf("run log lookup: %w", err))
	}
	return nil
}

// Bounds of one lookup over job targets. Jobs are read newest first, in
// batches of at most lookupBatchJobs jobs and lookupBatchBytes stored bytes
// (a batch of long lists is short), until maxLookupTargets were read.
const (
	lookupBatchJobs  = 500
	lookupBatchBytes = 512 << 10
	maxLookupTargets = 200_000
	// maxWindowJobs bounds the jobs of the time span one lookup holds in memory,
	// without their targets (about 250 bytes each).
	maxWindowJobs = 200_000
)

// lookupError marks a read that was stopped for time: by the database's limit
// or by ctx's deadline. A caller that went away is an ordinary error, though
// the database reports both as query_canceled.
func lookupError(ctx context.Context, err error) error {
	// Past the deadline the driver may name the end of a read in other ways (closed
	// rows, a closed connection).
	late := errors.Is(ctx.Err(), context.DeadlineExceeded)
	if err != nil && (late || isStatementTimeout(err) && !errors.Is(ctx.Err(), context.Canceled)) {
		return errors.Join(runlog.ErrTooSlow, err)
	}
	return err
}

// windowJobsSQL are the jobs of organization $1 that can contact targets and that a
// sensor had, or may have had, between $2 and $3 (runlog.WindowJob.Touches decides
// for a span in it), and that fulfil cond. The size of a stored payload is read
// without opening it.
func windowJobsSQL(cond string) string {
	cols := `SELECT c.id, COALESCE(NULLIF(c.payload->>'scanner', ''), NULLIF(c.payload->>'preferred_tool', ''), '') AS tool,
	       pg_column_size(c.payload) AS size, c.created_at, c.acknowledged_at, c.completed_at,
	       COALESCE(c.status IN ('acknowledged', 'running'), false) AS running, COALESCE(` + earlierClaimSQL + `, false) AS earlier
	  FROM commands c
	 WHERE c.tenant_id = $1 AND c.type IN ('scan', 'validate', 'retest', 'connector_scan')` + cond
	return cols + ` AND c.acknowledged_at IS NOT NULL AND c.completed_at >= $2 AND c.acknowledged_at <= $3
	 UNION ALL ` + cols + ` AND c.acknowledged_at IS NOT NULL AND c.completed_at IS NULL AND c.acknowledged_at <= $3
	   AND (c.status IN ('acknowledged', 'running') OR c.acknowledged_at >= $2::timestamptz - interval '3 days')
	 UNION ALL ` + cols + ` AND c.created_at <= $3 AND COALESCE(c.acknowledged_at, c.completed_at, 'infinity') >= $2
	   AND (c.lease_epoch > 0 OR c.requeue_count > 0) AND ` + earlierClaimSQL
}

// Window reads the newest jobs of a span, at most r.windowJobs, with how
// completely each is recorded; more says that the span holds others.
func (r *RunLogRepository) Window(ctx context.Context, tenantID shared.ID, reader *shared.ID, from, to time.Time) (jobs []runlog.WindowJob, more bool, err error) {
	args, visible := []any{tenantID.String(), from, to, runlog.MaxHosts, r.windowJobs + 1}, ""
	if reader != nil {
		args, visible = append(args, reader.String()), ` AND c.id NOT IN (SELECT id FROM hidden_commands)`
	}
	rows, err := r.db.QueryContext(ctx, hiddenCommandsSQL(reader, 6)+`
		SELECT c.id, c.tool, c.size, c.created_at, c.acknowledged_at, c.completed_at, c.running, c.earlier,
		       `+runLogUnrecordedSQL("$4")+`, COALESCE(l.addrs_partial, false), COALESCE(`+runLogUnknownSourceSQL+`, true)
		  FROM (SELECT * FROM (`+windowJobsSQL(visible)+`) j ORDER BY COALESCE(j.acknowledged_at, j.created_at) DESC, j.id LIMIT $5) c
		  LEFT JOIN scan_run_logs l ON l.tenant_id = $1 AND l.command_id = c.id`, args...)
	if err != nil {
		return nil, false, lookupError(ctx, fmt.Errorf("jobs of a run log lookup: %w", err))
	}
	defer func() { _ = rows.Close() }()
	n, seen := 0, map[shared.ID]bool{}
	for rows.Next() {
		if n++; n > r.windowJobs {
			return jobs, true, nil
		}
		var j runlog.WindowJob
		if err := rows.Scan(&j.ID, &j.Tool, &j.Size, &j.Created, &j.Claimed, &j.Ended, &j.Running, &j.Earlier,
			&j.Unrecorded, &j.AddrsPartial, &j.UnknownSource); err != nil {
			return nil, false, lookupError(ctx, fmt.Errorf("scan a job of a run log lookup: %w", err))
		}
		if seen[j.ID] {
			continue // both its own claim and an earlier one are in the span
		}
		seen[j.ID] = true
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, false, lookupError(ctx, fmt.Errorf("jobs of a run log lookup: %w", err))
	}
	return jobs, false, nil
}

// Hidden reads when the jobs that Window leaves out for reader ran, and the
// recorded tasks that Lookup leaves out, at most r.windowJobs of them.
func (r *RunLogRepository) Hidden(ctx context.Context, tenantID, reader shared.ID, from, to time.Time) (jobs []runlog.WindowJob, more bool, err error) {
	rows, err := r.db.QueryContext(ctx, hiddenCommandsSQL(&reader, 5)+`
		SELECT j.created_at, j.acknowledged_at, j.completed_at, j.running, j.earlier
		  FROM (`+windowJobsSQL(` AND c.id IN (SELECT id FROM hidden_commands)`)+`) j
		UNION ALL
		SELECT l.completed_at, COALESCE(l.started_at, l.completed_at), l.completed_at, false, false
		  FROM scan_run_logs l
		 WHERE l.tenant_id = $1 AND l.about_finding AND l.command_id IN (SELECT id FROM hidden_commands)
		   AND l.completed_at >= $2 AND COALESCE(l.started_at, l.completed_at) <= $3
		 LIMIT $4`, tenantID.String(), from, to, r.windowJobs+1, reader.String())
	if err != nil {
		return nil, false, lookupError(ctx, fmt.Errorf("hidden tasks of a run log lookup: %w", err))
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if len(jobs) == r.windowJobs {
			return jobs, true, nil
		}
		var j runlog.WindowJob
		if err := rows.Scan(&j.Created, &j.Claimed, &j.Ended, &j.Running, &j.Earlier); err != nil {
			return nil, false, lookupError(ctx, fmt.Errorf("scan a hidden task of a run log lookup: %w", err))
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, false, lookupError(ctx, fmt.Errorf("hidden tasks of a run log lookup: %w", err))
	}
	return jobs, false, nil
}

// Jobs finds the jobs whose targets hold the looked up host or address of a
// question, or may hold it. A job counts from when a sensor took it to its end; one
// that has not ended counts to now, and one that ended without an end time for
// three days. A job given back to the queue keeps no times of the sensor that had
// it: when that may have been in the window, the job may hold the host
// (earlierClaimSQL). The route of a job without a run log is told as direct only in
// an organization without proxy pools: a missing egress row does not prove a direct
// route. A job that changed hands since Window read it is still told; one whose row
// is gone counts as unread.
func (r *RunLogRepository) Jobs(ctx context.Context, tenantID shared.ID, qs []runlog.Query, jobs []runlog.WindowJob) ([]runlog.JobMatch, []runlog.WindowJob, error) {
	out := []runlog.JobMatch{}
	if len(jobs) == 0 || len(qs) == 0 {
		return out, nil, nil
	}
	subjects, err := r.lookupSubjects(ctx, tenantID, qs)
	if err != nil {
		return nil, nil, lookupError(ctx, err)
	}
	m, read, targets, unread := runlog.NewMatcher(subjects), 0, 0, []runlog.WindowJob{}
	for read < len(jobs) && targets < maxLookupTargets {
		end := nextLookupBatch(jobs, read)
		n, gone, err := r.lookupJobs(ctx, tenantID, qs, m, jobs[read:end], &out)
		if errors.Is(lookupError(ctx, err), runlog.ErrTooSlow) {
			break // what was found so far still counts, the rest is unread
		}
		if err != nil {
			return nil, nil, err
		}
		read, targets, unread = end, targets+n, append(unread, gone...)
	}
	return out, append(unread, jobs[read:]...), nil
}

// nextLookupBatch is the end of the batch that starts at from: at least one
// job, within the bounds above.
func nextLookupBatch(jobs []runlog.WindowJob, from int) int {
	end, bytes := from, int64(0)
	for end < len(jobs) && end-from < lookupBatchJobs && (end == from || bytes+jobs[end].Size <= lookupBatchBytes) {
		bytes += jobs[end].Size
		end++
	}
	return end
}

// lookupJobEndSQL is when job c could last send requests.
const lookupJobEndSQL = `COALESCE(c.completed_at, CASE WHEN c.status IN ('acknowledged', 'running') THEN now()
		ELSE LEAST(now(), c.acknowledged_at + interval '3 days') END)`

// earlierClaimSQL: a sensor had job c before the claim it shows, or it shows
// none, and it may have sent requests.
// Every claim raises lease_epoch and nothing lowers it, while a job that goes
// back to the queue loses its times. A sensor that refused the job did not
// start it, so claims that ended so are left out: all but one stopped by its
// owner while it ran (kill_switch) or for a rule the platform does not know. A
// refusal that failed the job belongs to the claim it shows.
const earlierClaimSQL = `(GREATEST(c.lease_epoch - CASE WHEN c.acknowledged_at IS NULL THEN 0 ELSE 1 END, c.requeue_count) >
	GREATEST(0, jsonb_array_length(jsonb_path_query_array(c.refusals, '$[*] ? (@.rule != "kill_switch" && @.rule != "unknown")'))
		- CASE WHEN c.acknowledged_at IS NOT NULL AND c.status = 'failed' THEN 1 ELSE 0 END))`

// lookupJobs adds to out those of jobs that hold, or may hold, the host of a
// question. It returns how many targets it read, and those of jobs that are gone.
func (r *RunLogRepository) lookupJobs(ctx context.Context, tenantID shared.ID, qs []runlog.Query, m *runlog.Matcher, jobs []runlog.WindowJob, out *[]runlog.JobMatch) (read int, gone []runlog.WindowJob, err error) {
	ids, addrs, left := make([]string, len(jobs)), false, make(map[shared.ID]runlog.WindowJob, len(jobs))
	for i, j := range jobs {
		ids[i], left[j.ID] = j.ID.String(), j
	}
	for _, q := range qs {
		addrs = addrs || q.Addr.IsValid()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.id, c.payload->>'scan_run_id', COALESCE(c.payload->>'step_key', ''), s.id, COALESCE(s.name, ''),
		       COALESCE(NULLIF(l.tool, ''), NULLIF(c.payload->>'scanner', ''), NULLIF(c.payload->>'preferred_tool', ''), ''),
		       COALESCE(l.tool_version, ''),
		       CASE WHEN s.id IS NULL THEN 'shared' WHEN l.command_id IS NOT NULL THEN l.egress_via
		            WHEN px.eps IS NOT NULL THEN 'proxy' WHEN pools.found THEN 'unknown' ELSE 'direct' END,
		       CASE WHEN l.command_id IS NOT NULL THEN COALESCE(host(l.seen_ip), '')
		            WHEN px.eps IS NULL AND NOT pools.found THEN COALESCE(host(s.ip_address), '') ELSE '' END,
		       ARRAY(SELECT DISTINCT host(x.address) FROM proxy_endpoint_exits x
		              WHERE x.tenant_id = $1 AND x.endpoint_id = ANY(COALESCE(l.endpoint_ids, px.eps)) ORDER BY 1),
		       COALESCE(c.status, ''), COALESCE(c.acknowledged_at, c.created_at), `+lookupJobEndSQL+`, c.payload->'targets', COALESCE(c.payload->>'target', ''),
		       CASE WHEN $3 THEN ARRAY(SELECT h.host FROM scan_run_log_hosts h
		              WHERE h.tenant_id = $1 AND h.command_id = c.id AND cardinality(h.addrs) BETWEEN 1 AND 15) ELSE '{}' END,
		       c.acknowledged_at, c.completed_at, COALESCE(c.status IN ('acknowledged', 'running'), false)
		  FROM commands c
		 CROSS JOIN (SELECT EXISTS (SELECT 1 FROM proxy_pools WHERE tenant_id = $1) AS found) pools
		  LEFT JOIN sensors s ON s.id = c.sensor_id AND s.tenant_id = $1
		  LEFT JOIN scan_run_logs l ON l.tenant_id = $1 AND l.command_id = c.id
		  LEFT JOIN LATERAL (SELECT e.endpoint_ids AS eps FROM proxy_command_egress e
		              WHERE e.tenant_id = $1 AND e.command_id = c.id ORDER BY e.lease_epoch DESC LIMIT 1) px ON true
		 WHERE c.tenant_id = $1 AND c.id = ANY($2::uuid[])
		 ORDER BY COALESCE(c.acknowledged_at, c.created_at) DESC, c.id`, tenantID.String(), pq.Array(ids), addrs)
	if err != nil {
		return 0, nil, fmt.Errorf("jobs of a run log lookup: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			row    runLogTaskRow
			now    runlog.WindowJob // the job as it is now
			j      runlog.JobMatch
			list   []byte
			target string
			logged pq.StringArray
		)
		if err := rows.Scan(&row.cmd, &row.run, &row.t.StepKey, &row.sensor, &row.t.SensorName, &row.t.Tool, &row.t.ToolVersion,
			&row.t.Via, &row.t.SeenIP, &row.exits, &j.Status, &j.From, &j.To, &list, &target, &logged, &now.Claimed, &now.Ended, &now.Running); err != nil {
			return 0, nil, fmt.Errorf("scan a job of a run log lookup: %w", err)
		}
		if _, err := shared.IDFromString(row.run.String); err != nil {
			row.run.Valid = false
		}
		j.Task = row.task()
		picked := left[j.Task.CommandID]
		delete(left, j.Task.CommandID)
		targets := jobTargetList(list, target)
		read += len(targets)
		if j.Held = inWindows(m.Match(runlog.JobTargets{Targets: targets, Logged: logged}), qs, picked, now); j.Held != nil {
			*out = append(*out, j)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("jobs of a run log lookup: %w", err)
	}
	for _, j := range left {
		gone = append(gone, j)
	}
	return read, gone, nil
}

// inWindows leaves in held only the questions whose window the job touched when
// it was picked; nil when none is left. A question whose window only an earlier
// claim may have been in, at an unknown time, is HeldUnknown.
func inWindows(held []runlog.Held, qs []runlog.Query, picked, now runlog.WindowJob) []runlog.Held {
	some := false
	for i, h := range held {
		switch q := qs[i]; {
		case h == runlog.HeldNo:
			continue
		case !picked.Touches(q.From, q.To):
			held[i] = runlog.HeldNo
			continue
		case !now.Held(q.From, q.To):
			held[i] = runlog.HeldUnknown
		}
		some = true
	}
	if !some {
		return nil
	}
	return held
}

// jobTargetList is a job's targets; empty when its list cannot be read.
func jobTargetList(list []byte, target string) []string {
	var targets []string
	if len(list) > 0 && json.Unmarshal(list, &targets) != nil {
		return nil
	}
	if target != "" {
		targets = append(targets, target)
	}
	return targets
}

// maxLookupAliases bounds the addresses of a name, or names of an address.
const maxLookupAliases = 1000

// lookupSubjects are the questions' hosts and addresses with the addresses the
// inventory holds for a name, or the names it holds for an address (resolves_to):
// at most maxLookupAliases of each, and KnownCut says when there are more.
func (r *RunLogRepository) lookupSubjects(ctx context.Context, tenantID shared.ID, qs []runlog.Query) ([]runlog.Subject, error) {
	out, names, addrs := make([]runlog.Subject, len(qs)), make([]string, len(qs)), make([]bool, len(qs))
	at := make(map[string][]int, len(qs))
	for i, q := range qs {
		out[i], names[i] = runlog.Subject{Host: q.Host, Addr: q.Addr}, q.Host
		if q.Addr.IsValid() {
			names[i], addrs[i] = q.Addr.String(), true
		}
		at[names[i]] = append(at[names[i]], i)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.name, o.name
		  FROM (SELECT DISTINCT u.name, u.addr FROM unnest($2::text[], $3::bool[]) AS u(name, addr)) s
		 CROSS JOIN LATERAL (
		       SELECT a.name FROM assets n
		         JOIN asset_relationships e ON e.tenant_id = $1 AND e.source_asset_id = n.id AND e.relationship_type = 'resolves_to'
		         JOIN assets a ON a.tenant_id = $1 AND a.id = e.target_asset_id
		        WHERE NOT s.addr AND n.tenant_id = $1 AND n.name = s.name
		       UNION
		       SELECT n.name FROM assets a
		         JOIN asset_relationships e ON e.tenant_id = $1 AND e.target_asset_id = a.id AND e.relationship_type = 'resolves_to'
		         JOIN assets n ON n.tenant_id = $1 AND n.id = e.source_asset_id
		        WHERE s.addr AND a.tenant_id = $1 AND a.name = s.name
		        LIMIT $4) o`, tenantID.String(), pq.Array(names), pq.Array(addrs), maxLookupAliases+1)
	if err != nil {
		return nil, fmt.Errorf("addresses of the looked up host: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s, other string
		if err := rows.Scan(&s, &other); err != nil {
			return nil, fmt.Errorf("scan an address of the looked up host: %w", err)
		}
		for _, i := range at[s] {
			if len(out[i].Known) == maxLookupAliases {
				out[i].KnownCut = true
				continue
			}
			out[i].Known = append(out[i].Known, other)
		}
	}
	return out, rows.Err()
}

// runLogUnrecordedSQL: the task has no run log l, or one that does not say
// every host (none, or more than are kept).
func runLogUnrecordedSQL(maxHosts string) string {
	return `(l.command_id IS NULL OR l.hosts_total = 0 OR l.hosts_total > ` + maxHosts + `)`
}

// runLogUnknownSourceSQL: run log l does not say which address the task left from.
const runLogUnknownSourceSQL = `CASE l.egress_via
	WHEN 'direct' THEN l.seen_ip IS NULL
	WHEN 'proxy' THEN cardinality(l.endpoint_ids) = 0 OR EXISTS (
	    SELECT 1 FROM unnest(l.endpoint_ids) e(id)
	     WHERE NOT EXISTS (SELECT 1 FROM proxy_endpoint_exits x
	                        WHERE x.tenant_id = l.tenant_id AND x.endpoint_id = e.id))
	ELSE true END`

// Coverage counts the tasks of a run that a sensor took, by tool, with how many
// have no full run log.
func (r *RunLogRepository) Coverage(ctx context.Context, tenantID, runID shared.ID) ([]runlog.ToolCoverage, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.tool, count(*), count(*) FILTER (WHERE t.unrecorded)
		  FROM (
		       SELECT COALESCE(NULLIF(c.payload->>'scanner', ''), NULLIF(c.payload->>'preferred_tool', ''), '') AS tool,
		              `+runLogUnrecordedSQL("$2")+` AS unrecorded
		         FROM commands c
		         LEFT JOIN scan_run_logs l ON l.tenant_id = $1 AND l.command_id = c.id AND l.scan_run_id = $4::uuid
		        WHERE c.tenant_id = $1 AND c.type IN ('scan', 'validate', 'retest', 'connector_scan')
		          AND c.acknowledged_at IS NOT NULL AND c.payload->>'scan_run_id' = $3) t
		 GROUP BY t.tool`, tenantID.String(), runlog.MaxHosts, runID.String(), runID.String())
	if err != nil {
		return nil, fmt.Errorf("run log coverage: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []runlog.ToolCoverage{}
	for rows.Next() {
		var c runlog.ToolCoverage
		if err := rows.Scan(&c.Tool, &c.Tasks, &c.Unrecorded); err != nil {
			return nil, fmt.Errorf("scan run log coverage: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("run log coverage: %w", err)
	}
	return out, nil
}
