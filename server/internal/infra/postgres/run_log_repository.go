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
}

// NewRunLogRepository returns a run log repository on db.
func NewRunLogRepository(db *DB) *RunLogRepository { return &RunLogRepository{db: db} }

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

// Lookup finds the tasks a host or an address matches in a window: as a
// target (the host, or an address of it) and, for an address, as the
// source the traffic left from (the address the platform saw the sensor at,
// or a verified exit address of a proxy endpoint the task used).
func (r *RunLogRepository) Lookup(ctx context.Context, tenantID shared.ID, q runlog.Query) ([]runlog.Match, error) {
	limit := q.Limit
	if limit <= 0 || limit > runlog.MaxLookupRows {
		limit = runlog.MaxLookupRows
	}
	out := []runlog.Match{}
	target := q.Host
	var addr any
	if q.Addr.IsValid() {
		target = q.Addr.String()
		addr = q.Addr.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+runLogTaskColumns+`, h.host, h.requests, 1, h.first_at, h.last_at
		  FROM scan_run_log_hosts h
		  JOIN `+runLogTaskFrom+` ON l.tenant_id = h.tenant_id AND l.command_id = h.command_id
		 WHERE h.tenant_id = $1
		   AND (h.host = $2 OR ($3::inet IS NOT NULL AND h.addrs @> ARRAY[$3::inet]))
		   AND h.last_at >= $4 AND h.first_at <= $5
		   AND ($6 OR NOT l.about_finding)`+hiddenRunLogTasksSQL(q, 8)+`
		 ORDER BY h.last_at DESC, h.command_id
		 LIMIT $7`, campaignReaderArg(q, tenantID.String(), target, addr, q.From, q.To, q.IncludeFindingTasks, limit)...)
	if err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log lookup by target: %w", err))
	}
	if out, err = appendMatches(ctx, out, rows, runlog.MatchTarget); err != nil {
		return nil, err
	}
	if addr == nil {
		return out, nil
	}
	rows, err = r.db.QueryContext(ctx, `
		SELECT `+runLogTaskColumns+`, '', COALESCE(agg.requests, 0), COALESCE(agg.hosts, 0),
		       COALESCE(agg.first_at, COALESCE(l.started_at, l.completed_at)), COALESCE(agg.last_at, l.completed_at)
		  FROM `+runLogTaskFrom+`
		  LEFT JOIN LATERAL (
		       SELECT sum(h.requests)::bigint AS requests, count(*)::int AS hosts,
		              min(h.first_at) AS first_at, max(h.last_at) AS last_at
		         FROM scan_run_log_hosts h
		        WHERE h.tenant_id = l.tenant_id AND h.command_id = l.command_id) agg ON true
		 WHERE l.tenant_id = $1
		   AND (l.seen_ip = $2::inet
		        OR (cardinality(l.endpoint_ids) > 0 AND l.endpoint_ids && ARRAY(
		            SELECT x.endpoint_id FROM proxy_endpoint_exits x WHERE x.tenant_id = $1 AND x.address = $2::inet)))
		   AND l.completed_at >= $3 AND COALESCE(l.started_at, l.completed_at) <= $4
		   AND ($5 OR NOT l.about_finding)`+hiddenRunLogTasksSQL(q, 7)+`
		 ORDER BY l.completed_at DESC, l.command_id
		 LIMIT $6`, campaignReaderArg(q, tenantID.String(), addr, q.From, q.To, q.IncludeFindingTasks, limit)...)
	if err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log lookup by source: %w", err))
	}
	return appendMatches(ctx, out, rows, runlog.MatchSource)
}

// hiddenRunLogTasksSQL leaves out the tasks about a pentest finding
// q.CampaignReader (bound at placeholder n, campaignReaderArg) may not see;
// empty when nobody's campaigns limit the lookup. The tenant is $1.
func hiddenRunLogTasksSQL(q runlog.Query, n int) string {
	if q.CampaignReader == nil {
		return ""
	}
	return fmt.Sprintf(" AND NOT (l.about_finding AND l.command_id IN (%s))", hiddenFindingCommandsSQL("$1::uuid", fmt.Sprintf("$%d::uuid", n)))
}

// campaignReaderArg appends the reader hiddenRunLogTasksSQL binds, if any.
func campaignReaderArg(q runlog.Query, args ...any) []any {
	if q.CampaignReader != nil {
		args = append(args, q.CampaignReader.String())
	}
	return args
}

// HidesTasks reports whether q.CampaignReader leaves out a recorded task or a
// job (Jobs) of the window.
func (r *RunLogRepository) HidesTasks(ctx context.Context, tenantID shared.ID, q runlog.Query) (bool, error) {
	if q.CampaignReader == nil {
		return false, nil
	}
	var hides bool
	err := r.db.QueryRowContext(ctx, `
		WITH hidden_commands(id) AS MATERIALIZED (`+hiddenFindingCommandsSQL("$1::uuid", "$4::uuid")+`)
		SELECT EXISTS (SELECT 1 FROM scan_run_logs l
		        WHERE l.tenant_id = $1::uuid AND l.about_finding
		          AND l.completed_at >= $2 AND COALESCE(l.started_at, l.completed_at) <= $3
		          AND l.command_id IN (SELECT id FROM hidden_commands))
		    OR EXISTS (SELECT 1 FROM commands c
		        WHERE c.tenant_id = $1::uuid AND c.id IN (SELECT id FROM hidden_commands) AND `+lookupJobSQL+`)`,
		tenantID.String(), q.From, q.To, q.CampaignReader.String()).Scan(&hides)
	if err != nil {
		return false, lookupError(ctx, fmt.Errorf("run log hidden tasks: %w", err))
	}
	return hides, nil
}

func appendMatches(ctx context.Context, out []runlog.Match, rows *sql.Rows, kind string) ([]runlog.Match, error) {
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		m := runlog.Match{Kind: kind}
		var r runLogTaskRow
		if err := rows.Scan(&r.cmd, &r.run, &r.t.StepKey, &r.sensor, &r.t.SensorName, &r.t.Tool, &r.t.ToolVersion, &r.t.Via, &r.t.SeenIP,
			&r.exits, &r.checks, &r.t.ChecksTotal, &r.t.HostsTotal, &r.started, &r.t.CompletedAt,
			&m.Host, &m.Requests, &m.Hosts, &m.FirstAt, &m.LastAt); err != nil {
			return nil, fmt.Errorf("scan run log match: %w", err)
		}
		m.Task = r.task()
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log lookup: %w", err))
	}
	return out, nil
}

// Bounds of one lookup over job targets. Jobs are read newest first, in
// batches of at most lookupBatchJobs jobs and lookupBatchBytes stored bytes
// (a batch of long lists is short), until maxLookupTargets were read.
const (
	lookupBatchJobs  = 500
	lookupBatchBytes = 512 << 10
	maxLookupTargets = 200_000
)

// lookupError marks a read that was stopped for time: by the database's limit
// or by ctx's deadline. A caller that went away is an ordinary error, though
// the database reports both as query_canceled.
func lookupError(ctx context.Context, err error) error {
	if isStatementTimeout(err) && !errors.Is(ctx.Err(), context.Canceled) {
		return errors.Join(runlog.ErrTooSlow, err)
	}
	return err
}

// Jobs finds the jobs a sensor took in the window whose targets hold the
// looked up host or address, or may hold it. A job counts from when a sensor
// took it to its end; one that has not ended counts to now, and one that ended
// without an end time for three days (as Coverage reads it). A job given back
// to the queue keeps no times of the sensor that had it: when that may have been
// in the window, the job may hold the host (earlierClaimSQL). The route of a
// job without a run log is told as direct only in an organization without
// proxy pools: a missing egress row does not prove a direct route.
func (r *RunLogRepository) Jobs(ctx context.Context, tenantID shared.ID, q runlog.Query) ([]runlog.JobMatch, int, error) {
	known, err := r.lookupAliases(ctx, tenantID, q)
	if err != nil {
		return nil, 0, lookupError(ctx, err)
	}
	ids, sizes, err := r.pickJobs(ctx, tenantID, q)
	if err != nil {
		return nil, 0, err
	}
	return r.readJobs(ctx, tenantID, q, known, ids, sizes)
}

// lookupJobSQL: job c can contact targets and a sensor had it, or may have had
// it, in the window ($2 to $3).
var lookupJobSQL = `c.type IN ('scan', 'validate', 'retest', 'connector_scan')
		           AND (` + lookupHeldSQL + ` OR ` + earlierClaimSQL("$2", "$3") + `)`

// pickJobs are the jobs one lookup reads, newest first, with the size of each
// stored payload: reading that opens no list. Those about a pentest finding
// q.CampaignReader may not see are not among them, nor counted as unread.
func (r *RunLogRepository) pickJobs(ctx context.Context, tenantID shared.ID, q runlog.Query) (ids pq.StringArray, sizes pq.Int64Array, err error) {
	args, visible := []any{tenantID.String(), q.From, q.To}, ""
	if q.CampaignReader != nil {
		visible = ` AND c.id NOT IN (` + hiddenFindingCommandsSQL("$1::uuid", "$4::uuid") + `)`
		args = append(args, q.CampaignReader.String())
	}
	if err = r.db.QueryRowContext(ctx, `
		SELECT COALESCE(array_agg(j.id ORDER BY j.at DESC, j.id), '{}'), COALESCE(array_agg(j.size ORDER BY j.at DESC, j.id), '{}')
		  FROM (SELECT c.id, COALESCE(c.acknowledged_at, c.created_at) AS at, pg_column_size(c.payload) AS size
		          FROM commands c
		         WHERE c.tenant_id = $1 AND `+lookupJobSQL+visible+`) j`, args...).Scan(&ids, &sizes); err != nil {
		return nil, nil, lookupError(ctx, fmt.Errorf("jobs of a run log lookup: %w", err))
	}
	return ids, sizes, nil
}

// readJobs reads the picked jobs within the bounds above. A job that changed
// hands since it was picked is still told; one whose row is gone counts as
// unread.
func (r *RunLogRepository) readJobs(ctx context.Context, tenantID shared.ID, q runlog.Query, known, ids []string, sizes []int64) ([]runlog.JobMatch, int, error) {
	out, read, targets, gone := []runlog.JobMatch{}, 0, 0, 0
	for read < len(ids) && targets < maxLookupTargets {
		end := nextLookupBatch(sizes, read)
		n, missing, err := r.lookupJobs(ctx, tenantID, q, known, ids[read:end], &out)
		if errors.Is(lookupError(ctx, err), runlog.ErrTooSlow) {
			break // what was found so far still counts, the rest is unread
		}
		if err != nil {
			return nil, 0, err
		}
		read, targets, gone = end, targets+n, gone+missing
	}
	return out, len(ids) - read + gone, nil
}

// nextLookupBatch is the end of the batch that starts at from: at least one
// job, within the bounds above.
func nextLookupBatch(sizes []int64, from int) int {
	end, bytes := from, int64(0)
	for end < len(sizes) && end-from < lookupBatchJobs && (end == from || bytes+sizes[end] <= lookupBatchBytes) {
		bytes += sizes[end]
		end++
	}
	return end
}

// lookupJobEndSQL is when job c could last send requests.
const lookupJobEndSQL = `COALESCE(c.completed_at, CASE WHEN c.status IN ('acknowledged', 'running') THEN now()
		ELSE LEAST(now(), c.acknowledged_at + interval '3 days') END)`

// lookupHeldSQL: the claim job c shows was in the window ($2 to $3).
const lookupHeldSQL = `COALESCE(c.acknowledged_at <= $3 AND ` + lookupJobEndSQL + ` >= $2, false)`

// earlierClaimSQL: a sensor had job c before the claim it shows, or it shows
// none, that may have been between from and to, and it may have sent requests.
// Every claim raises lease_epoch and nothing lowers it, while a job that goes
// back to the queue loses its times. A sensor that refused the job did not
// start it, so claims that ended so are left out: all but one stopped by its
// owner while it ran (kill_switch) or for a rule the platform does not know. A
// refusal that failed the job belongs to the claim it shows.
func earlierClaimSQL(from, to string) string {
	return `(c.created_at <= ` + to + ` AND COALESCE(c.acknowledged_at, c.completed_at, now()) >= ` + from + `
		AND GREATEST(c.lease_epoch - CASE WHEN c.acknowledged_at IS NULL THEN 0 ELSE 1 END, c.requeue_count) >
			GREATEST(0, jsonb_array_length(jsonb_path_query_array(c.refusals, '$[*] ? (@.rule != "kill_switch" && @.rule != "unknown")'))
				- CASE WHEN c.acknowledged_at IS NOT NULL AND c.status = 'failed' THEN 1 ELSE 0 END))`
}

// lookupJobs adds to out the jobs of ids that hold, or may hold, the looked up
// host. It returns how many targets it read, and how many of ids are gone.
func (r *RunLogRepository) lookupJobs(ctx context.Context, tenantID shared.ID, q runlog.Query, known, ids []string, out *[]runlog.JobMatch) (read, missing int, err error) {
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
		       CASE WHEN $5 THEN ARRAY(SELECT h.host FROM scan_run_log_hosts h
		              WHERE h.tenant_id = $1 AND h.command_id = c.id AND cardinality(h.addrs) BETWEEN 1 AND 15) ELSE '{}' END,
		       `+lookupHeldSQL+`
		  FROM commands c
		 CROSS JOIN (SELECT EXISTS (SELECT 1 FROM proxy_pools WHERE tenant_id = $1) AS found) pools
		  LEFT JOIN sensors s ON s.id = c.sensor_id AND s.tenant_id = $1
		  LEFT JOIN scan_run_logs l ON l.tenant_id = $1 AND l.command_id = c.id
		  LEFT JOIN LATERAL (SELECT e.endpoint_ids AS eps FROM proxy_command_egress e
		              WHERE e.tenant_id = $1 AND e.command_id = c.id ORDER BY e.lease_epoch DESC LIMIT 1) px ON true
		 WHERE c.tenant_id = $1 AND c.id = ANY($4::uuid[])
		 ORDER BY COALESCE(c.acknowledged_at, c.created_at) DESC, c.id`, tenantID.String(), q.From, q.To, pq.Array(ids), q.Addr.IsValid())
	if err != nil {
		return 0, 0, fmt.Errorf("jobs of a run log lookup: %w", err)
	}
	defer func() { _ = rows.Close() }()
	missing = len(ids)
	for rows.Next() {
		var (
			row    runLogTaskRow
			held   bool
			j      runlog.JobMatch
			list   []byte
			target string
			logged pq.StringArray
		)
		if err := rows.Scan(&row.cmd, &row.run, &row.t.StepKey, &row.sensor, &row.t.SensorName, &row.t.Tool, &row.t.ToolVersion,
			&row.t.Via, &row.t.SeenIP, &row.exits, &j.Status, &j.From, &j.To, &list, &target, &logged, &held); err != nil {
			return 0, 0, fmt.Errorf("scan a job of a run log lookup: %w", err)
		}
		targets := jobTargetList(list, target)
		read += len(targets)
		missing--
		if j.Held = runlog.TargetsHold(runlog.JobTargets{Targets: targets, Logged: logged}, q, known); j.Held == runlog.HeldNo {
			continue
		}
		if !held {
			// Only an earlier claim, at an unknown time, may have been in the window.
			j.Held = runlog.HeldUnknown
		}
		if _, err := shared.IDFromString(row.run.String); err != nil {
			row.run.Valid = false
		}
		j.Task = row.task()
		*out = append(*out, j)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, fmt.Errorf("jobs of a run log lookup: %w", err)
	}
	return read, missing, nil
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

// lookupAliases are the addresses the inventory holds for the looked up name,
// or the names it holds for the looked up address (resolves_to).
func (r *RunLogRepository) lookupAliases(ctx context.Context, tenantID shared.ID, q runlog.Query) ([]string, error) {
	subject, mine, other := q.Host, "n", "a"
	if q.Addr.IsValid() {
		subject, mine, other = q.Addr.String(), "a", "n"
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT `+other+`.name
		  FROM asset_relationships e
		  JOIN assets n ON n.tenant_id = $1 AND n.id = e.source_asset_id
		  JOIN assets a ON a.tenant_id = $1 AND a.id = e.target_asset_id
		 WHERE e.tenant_id = $1 AND e.relationship_type = 'resolves_to' AND `+mine+`.name = $2
		 LIMIT $3`, tenantID.String(), subject, maxLookupAliases)
	if err != nil {
		return nil, fmt.Errorf("addresses of the looked up host: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan an address of the looked up host: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// coverageTasksSQL are the tasks a sensor took whose type can contact targets
// ($1 the organization); idx_commands_run_log_coverage.
const coverageTasksSQL = `
	SELECT c.id, c.payload, false AS earlier FROM commands c
	 WHERE c.tenant_id = $1 AND c.type IN ('scan', 'validate', 'retest', 'connector_scan')
	   AND c.acknowledged_at IS NOT NULL`

// coverageEarlierSQL are the tasks a sensor had before and gave back; the
// condition (earlierClaimSQL) follows.
const coverageEarlierSQL = `
	SELECT c.id, c.payload, true AS earlier FROM commands c
	 WHERE c.tenant_id = $1 AND c.type IN ('scan', 'validate', 'retest', 'connector_scan')
	   AND `

// Coverage counts the tasks of a run, or those that ran in a window, by
// tool, with how many have no full run log. A task that ended without an end
// time is read as ended within three days of its start (a scan runs for at
// most one). In a window, a task that a sensor had before and gave back has no
// full run log: nothing says what that sensor sent (earlierClaimSQL).
func (r *RunLogRepository) Coverage(ctx context.Context, tenantID shared.ID, q runlog.CoverageQuery) ([]runlog.ToolCoverage, error) {
	args := []any{tenantID.String(), q.Addr, runlog.MaxHosts}
	var tasks, join string
	if q.RunID != nil {
		args = append(args, q.RunID.String(), q.RunID.String())
		tasks = coverageTasksSQL + ` AND c.payload->>'scan_run_id' = $4`
		join = ` AND l.scan_run_id = $5::uuid`
	} else {
		args = append(args, q.From, q.To)
		tasks = coverageTasksSQL + ` AND c.completed_at >= $4 AND COALESCE(c.started_at, c.acknowledged_at) <= $5
			UNION ALL` + coverageTasksSQL + ` AND c.completed_at IS NULL AND COALESCE(c.started_at, c.acknowledged_at) <= $5
			   AND (c.status IN ('acknowledged', 'running')
			        OR COALESCE(c.started_at, c.acknowledged_at) >= $4::timestamptz - interval '3 days')
			UNION ALL` + coverageEarlierSQL + earlierClaimSQL("$4", "$5")
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.tool, count(DISTINCT t.id), count(DISTINCT t.id) FILTER (WHERE t.unrecorded),
		       count(DISTINCT t.id) FILTER (WHERE NOT t.unrecorded AND t.unknown_source)
		  FROM (
		       SELECT COALESCE(NULLIF(c.payload->>'scanner', ''), NULLIF(c.payload->>'preferred_tool', ''), '') AS tool, c.id,
		              (c.earlier OR l.command_id IS NULL OR l.hosts_total = 0 OR l.hosts_total > $3
		               OR ($2 AND l.addrs_partial)) AS unrecorded,
		              ($2 AND CASE l.egress_via
		                  WHEN 'direct' THEN l.seen_ip IS NULL
		                  WHEN 'proxy' THEN cardinality(l.endpoint_ids) = 0 OR EXISTS (
		                      SELECT 1 FROM unnest(l.endpoint_ids) e(id)
		                       WHERE NOT EXISTS (SELECT 1 FROM proxy_endpoint_exits x
		                                          WHERE x.tenant_id = l.tenant_id AND x.endpoint_id = e.id))
		                  ELSE true END) AS unknown_source
		         FROM (`+tasks+`) c
		         LEFT JOIN scan_run_logs l ON l.tenant_id = $1 AND l.command_id = c.id`+join+`) t
		 GROUP BY t.tool`, args...)
	if err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log coverage: %w", err))
	}
	defer func() { _ = rows.Close() }()
	out := []runlog.ToolCoverage{}
	for rows.Next() {
		var c runlog.ToolCoverage
		if err := rows.Scan(&c.Tool, &c.Tasks, &c.Unrecorded, &c.UnknownSource); err != nil {
			return nil, fmt.Errorf("scan run log coverage: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, lookupError(ctx, fmt.Errorf("run log coverage: %w", err))
	}
	return out, nil
}
