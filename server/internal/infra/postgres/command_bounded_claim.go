package postgres

// The bounded read behind the claim, the poll and the heartbeat doorbell of
// an organization's sensor (docs/architecture/job-dispatch.md, "Fair order").
//
// The poll used to evaluate every gate on every pending command of the
// organization and sort them all, so one poll cost more the deeper the queue
// was. It now reads the queue as streams. A stream is the pending commands
// of the organization that share placement (pin and zone), run, tool,
// priority and target-count size: the columns before created_at in
// idx_commands_claim_streams. Within a stream the dispatch order is the age
// (aging only lifts older commands, and one tool and size is one lane), so
// the first n claimable commands of the queue are among the first n
// claimable commands of each stream. A poll therefore:
//
//  1. lists the streams the sensor may take with one index probe each, and
//     leaves out whole streams whose zone, pin, tool or run rules them out;
//  2. reads each stream oldest first, applying the same gates as before to
//     every row, until it has enough commands or has read its share of
//     claimReadBudget;
//  3. ranks what it found.
//
// The cost grows with the number of streams (runs in progress), never with
// the number of commands waiting in them.
//
// A stream whose share ran out before enough commands were found may hold
// more behind the ones that cannot be claimed now. The same read then also
// sweeps the rows behind the heads (command_claim_sweep.go): one line through
// all of them that goes on where the last sweep stopped, so every command is
// reached whatever arrives before it.
//
// A budget only ever leaves commands out. The gates run on every row that is
// offered, and the claim checks them again.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// claimReadBudget is how many pending commands one poll reads and gates,
// shared equally by the streams. A stream always gets at least as many as the
// poll wants, so the budget never cuts a stream whose commands are claimable.
// The doorbell only needs to know that there is work: its streams get their
// share and no more, so its count is a lower bound with many streams, and it
// stays inside its time limit.
const claimReadBudget = 2000

// Stream columns of idx_commands_claim_streams. The index expressions are
// these texts: changing one needs a new index.
const (
	noIDSQL           = `'00000000-0000-0000-0000-000000000000'::uuid`
	streamSensorSQL   = `COALESCE(commands.sensor_id, ` + noIDSQL + `)`
	streamZoneSQL     = `COALESCE(commands.scan_zone_id, ` + noIDSQL + `)`
	streamRunSQL      = `("left"(COALESCE(commands.payload->>'scan_run_id', ''), 64) COLLATE "C")`
	streamToolSQL     = `("left"(COALESCE(` + commandToolSQL + `, ''), 64) COLLATE "C")`
	streamPrioritySQL = `(COALESCE(commands.priority, '')::text COLLATE "C")`
	// streamSizeSQL is the number of digits of the command's target count.
	streamSizeSQL = `char_length((CASE WHEN jsonb_typeof(commands.payload->'targets') = 'array'
			THEN jsonb_array_length(commands.payload->'targets') ELSE 1 END)::text)`
	streamPendingSQL = `commands.status = 'pending' AND NOT COALESCE(commands.is_platform_job, FALSE)`

	streamColumnsSQL = streamRunSQL + `, ` + streamToolSQL + `, ` + streamPrioritySQL + `, ` + streamSizeSQL
)

// claimRead is the bounded read of one sensor over the commands matching
// where: the CTE cand holds the commands to offer, at most passLimit of each
// stream's head and of the sweep.
type claimRead struct {
	where string
	args  []any
	// withSensor: $2 is the sensor and lane_sensor holds its speeds.
	withSensor bool
	// passLimit is how many commands a stream, and the sweep, offers at most.
	passLimit int
	// stopAt ends the read of the heads after that many commands in all, in
	// no particular order, and sweeps only when they offer nothing; 0 reads
	// every head and always sweeps.
	stopAt int
	// skip is a further condition (" AND ...") on the commands read: a
	// command it leaves out does not count against a stream's share.
	skip string
	// from is where the last sweep stopped, rows how many commands it scans; 0
	// rows: no sweep.
	from sweepState
	rows int
	// sweepOnly leaves the heads out: they were just read and offered nothing.
	sweepOnly bool
	// allHosts reads commands whose hosts are busy too (the split of
	// command_host_split.go looks for exactly those).
	allHosts bool
}

// ctes is the WITH list of the read (without WITH), and its arguments.
func (q claimRead) ctes() (string, []any) {
	n := len(q.args)
	args := append(append([]any{}, q.args...), q.from.args()...)

	places := `SELECT ` + noIDSQL + ` AS s_sensor, ` + noIDSQL + ` AS s_zone`
	tool := `found.s_tool = ''`
	if q.withSensor {
		places = `SELECT p.s_sensor, z.s_zone
			FROM (VALUES ($2::uuid), (` + noIDSQL + `)) p(s_sensor)
			CROSS JOIN (SELECT ` + noIDSQL + ` AS s_zone
			            UNION SELECT m.zone_id FROM scan_zone_sensors m
			            WHERE m.tenant_id = $1 AND m.sensor_id = $2) z`
		tool = `(found.s_tool = '' OR found.s_tool IN (
				SELECT "left"(st.tool, 64) FROM sensors ss, unnest(` + sensorDispatchTools("ss") + `) AS st(tool)
				WHERE ss.id = $2 AND ss.tenant_id = $1))`
	}
	stop := ""
	if q.stopAt > 0 {
		stop = "\n\t\t\tLIMIT " + strconv.Itoa(q.stopAt)
	}
	pass := strconv.Itoa(q.passLimit)
	least := pass
	sensorParam, capsParam, sweepWhen := "", "$2", "(SELECT bool_or(short) FROM deep)"
	if q.withSensor {
		sensorParam, capsParam = "$2", "$3"
	}
	if q.stopAt > 0 {
		least = "1"
		sweepWhen = "NOT EXISTS (SELECT 1 FROM heads) AND NOT EXISTS (SELECT 1 FROM kept_jobs)"
	}
	maybe := cheapGateSQL(sensorParam, capsParam, "k IN (SELECT busy_hosts.k FROM busy_hosts)")
	if q.withSensor {
		maybe += " AND " + featureClaimPredicate(sensorParam)
	}
	if q.allHosts {
		maybe = sqlTrue
	}
	heads := `SELECT stream, ` + noClaimColumnsSQL + ` FROM streams WHERE FALSE`
	if !q.sweepOnly {
		heads = `SELECT w.stream, j.c_id, j.c_at, j.c_cls, j.c_short, j.c_run
			FROM streams w
			CROSS JOIN LATERAL (
				SELECT ` + claimColumnsSQL + `
				FROM (SELECT commands.* FROM commands
				      WHERE ` + streamRowsSQL("w") + q.skip + `
				      ORDER BY commands.created_at, commands.id
				      LIMIT (SELECT n FROM claim_share)) commands
				CROSS JOIN lane_sensor
				WHERE ` + firstGateSQL(maybe, q.where) + `
				ORDER BY commands.created_at, commands.id
				LIMIT ` + pass + `
			) j` + stop
	}
	// Each step of found is one index probe: the first command of the next
	// stream after the last one, in index order.
	return `places AS (` + places + `
		), found AS (
			SELECT places.s_sensor, places.s_zone, f.s_run, f.s_tool, f.s_priority, f.s_size
			FROM places CROSS JOIN LATERAL (` + nextStreamSQL("places", "") + `) f
			UNION ALL
			SELECT found.s_sensor, found.s_zone, f.s_run, f.s_tool, f.s_priority, f.s_size
			FROM found CROSS JOIN LATERAL (` + nextStreamSQL("found",
		`AND (`+streamColumnsSQL+`) > (found.s_run, found.s_tool, found.s_priority, found.s_size)`) + `) f
		), streams AS (
			SELECT found.*, jsonb_build_array(s_sensor, s_zone, s_run, s_tool, s_priority, s_size)::text COLLATE "C" AS stream
			FROM found
			WHERE ` + tool + `
			  AND NOT EXISTS (
				SELECT 1 FROM scan_runs ended_run
				WHERE ended_run.tenant_id = $1
				  AND ended_run.id = CASE WHEN found.s_run ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
				                          THEN found.s_run::uuid END
				  AND ended_run.status IN ` + terminalRunStatusesSQL + `)
		), claim_share AS MATERIALIZED (
			SELECT GREATEST(` + least + `, ` + strconv.Itoa(claimReadBudget) + ` / GREATEST(count(*), 1)) AS n FROM streams
		), ` + busyHostsCTE + `, heads AS MATERIALIZED (
			` + heads + `
		), deep AS MATERIALIZED (
			SELECT w.*, h.created_at AS b_at, h.id AS b_id, COALESCE(o.n, 0) < ` + pass + ` AS short
			FROM streams w
			LEFT JOIN (SELECT stream, count(*) AS n FROM heads GROUP BY stream) o ON o.stream = w.stream
			CROSS JOIN LATERAL (
				SELECT commands.created_at, commands.id FROM commands
				WHERE ` + streamRowsSQL("w") + q.skip + `
				ORDER BY commands.created_at, commands.id
				LIMIT 1 OFFSET (SELECT n - 1 FROM claim_share)) h
		), blocked AS MATERIALIZED (
			SELECT * FROM deep WHERE ` + sweepWhen + `
		), ` + claimSweep{
		rows: streamRowsSQL("b"), skip: q.skip, maybe: maybe, gate: q.where,
		columns: claimColumnsSQL, names: "c_id, c_at, c_cls, c_short, c_run", none: noClaimColumnsSQL,
		kept: len(q.from.kept) > 0, from: "commands CROSS JOIN lane_sensor",
		scan: q.rows, pass: q.passLimit, firstArg: n + 1,
	}.ctes() + `, cand AS MATERIALIZED (
			SELECT c_id, c_at, c_cls, c_short, c_run FROM heads UNION SELECT * FROM sweep_jobs
		)`, args
}

// claimColumnsSQL is what the read keeps of a command.
var claimColumnsSQL = `commands.id AS c_id, commands.created_at AS c_at, ` + claimClassSQL + ` AS c_cls,
				       ` + shortJobSQL("commands") + ` AS c_short,
				       COALESCE(commands.payload->>'scan_run_id', commands.id::text) AS c_run`

// noClaimColumnsSQL is claimColumnsSQL without a command.
const noClaimColumnsSQL = `NULL::uuid AS c_id, NULL::timestamptz AS c_at, NULL::int AS c_cls, NULL::boolean AS c_short, NULL::text AS c_run`

// busyHostsCTE is every host key a pending command of the organization $1
// must not carry now because a command in flight holds it: the held keys
// and the ones that conflict with them (hostKeyConflictsSQL, seen from the
// holder). It is a shortcut, not the rule: hostFreePredicate decides.
const busyHostsCTE = `busy_hosts AS MATERIALIZED (
			SELECT DISTINCT c.k
			FROM commands hk CROSS JOIN LATERAL unnest(hk.host_keys) AS held(k)
			CROSS JOIN LATERAL (` + heldConflictsSQL + `) c
			WHERE hk.tenant_id = $1
			  AND hk.status IN ('acknowledged', 'running') AND hk.host_keys IS NOT NULL
			  AND (hk.settled_host_keys IS NULL OR held.k <> ALL(hk.settled_host_keys))
		)`

// heldConflictsSQL lists the keys a waiting command may not carry while
// another one holds held.k.
const heldConflictsSQL = `SELECT held.k WHERE held.k NOT LIKE 'in:%'
			UNION ALL SELECT 'in:' || substr(held.k, 5) WHERE held.k LIKE 'net:%'
			UNION ALL SELECT 'net:' || substr(held.k, 4) WHERE held.k LIKE 'in:%'`

// cheapGateSQL is a cheap condition that every command the full gates let
// through meets, read from the command's own columns: due, not expired, not
// refused by or failed on the sensor in sensorParam ("" for none), asking for
// no capability missing from capsParam, and carrying no key for which busy (a
// condition on k) holds. It lets a read pass commands that cannot be claimed
// now without paying for the full gates, which still decide.
func cheapGateSQL(sensorParam, capsParam, busy string) string {
	sensor := ""
	if sensorParam != "" {
		sensor = ` AND ` + refusedByPredicate(sensorParam) + ` AND ` + failedOnPredicate(sensorParam)
	}
	return scheduledDuePredicate + `
			AND (commands.expires_at IS NULL OR commands.expires_at > NOW())` + sensor + `
			AND NOT COALESCE((SELECT bool_or(` + busy + `) FROM unnest(commands.host_keys) AS k), FALSE)
			AND ` + capabilityClaimPredicate(capsParam)
}

// firstGateSQL is the gates where behind the cheap condition maybe, as one
// opaque check per row (perRowGateSQL).
func firstGateSQL(maybe, where string) string {
	return `(CASE WHEN NOT (` + maybe + `) THEN FALSE WHEN ` + where + ` THEN TRUE ELSE FALSE END)`
}

// nextStreamSQL is the first pending command, as stream columns, of the
// organization $1 in the placement of from, after the condition more.
func nextStreamSQL(from, more string) string {
	return `
				SELECT ` + streamRunSQL + ` AS s_run, ` + streamToolSQL + ` AS s_tool,
				       ` + streamPrioritySQL + ` AS s_priority, ` + streamSizeSQL + ` AS s_size
				FROM commands
				WHERE commands.tenant_id = $1 AND ` + streamPendingSQL + `
				  AND ` + streamSensorSQL + ` = ` + from + `.s_sensor AND ` + streamZoneSQL + ` = ` + from + `.s_zone
				  ` + more + `
				ORDER BY ` + streamColumnsSQL + `
				LIMIT 1`
}

// streamRowsSQL keeps the commands of the stream w.
func streamRowsSQL(w string) string {
	return strings.ReplaceAll(`commands.tenant_id = $1 AND `+streamPendingSQL+`
				        AND `+streamSensorSQL+` = w.s_sensor AND `+streamZoneSQL+` = w.s_zone
				        AND `+streamRunSQL+` = w.s_run AND `+streamToolSQL+` = w.s_tool
				        AND `+streamPrioritySQL+` = w.s_priority AND `+streamSizeSQL+` = w.s_size`, "w.", w+".")
}

// fairPendingQuery is the poll's read (GetPendingForSensor): the ids of at
// most limit commands of read, in dispatch order, and where the sweep
// stopped. The order (RFC-046 §11): priority class with aging,
// short work before long work on the claiming sensor while short work used no
// more than half of its time (command_claim_lanes.go), then round-robin
// across runs (a run's commands already held count as served, so a run with
// nothing running goes before one that has jobs running), then age. One large
// run therefore does not starve a small run queued after it.
func fairPendingQuery(read claimRead, limit int) (string, []any) {
	read.passLimit = limit
	ctes, args := read.ctes()
	lanes := noLaneCTEs
	if read.withSensor {
		lanes = laneSensorCTE + `,
		` + laneBusyCTE
	}
	return `
		WITH RECURSIVE ` + lanes + `,
		lane_pref AS (SELECT short_s <= long_s AS short_first FROM lane_busy),
		` + ctes + `,
		` + runHeldCTE + `, laned AS (
			SELECT DISTINCT cand.c_id, cand.c_at, cand.c_run,
			       (CASE WHEN cand.c_cls > 1 AND cand.c_short AND lane_pref.short_first THEN 2 ELSE cand.c_cls END) AS c_cls,
			       (cand.c_short IS DISTINCT FROM lane_pref.short_first) AS c_lane
			FROM cand CROSS JOIN lane_pref
		), ranked AS (
			SELECT c_id, c_cls, c_lane, c_at,
			       ROW_NUMBER() OVER (PARTITION BY c_cls, c_lane, laned.c_run ORDER BY c_at, c_id) + COALESCE(run_held.n, 0) AS c_rn
			FROM laned LEFT JOIN run_held ON run_held.c_run = laned.c_run
		), top AS (
			SELECT * FROM ranked ORDER BY c_cls, c_lane, c_rn, c_at, c_id LIMIT ` + strconv.Itoa(limit) + `
		)
		SELECT (SELECT array_agg(c_id::text ORDER BY c_cls, c_lane, c_rn, c_at, c_id) FROM top),
		       ` + sweepEndSQL, args
}

// GetPendingForSensorExcluding is GetPendingForSensor without the commands
// in exclude: the next page of a claim whose first candidates were all
// withheld by checks that run after the query (command.PendingPager), so
// work deeper in the queue the sensor may run is not starved by them.
func (r *CommandRepository) GetPendingForSensorExcluding(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, capabilities []string, limit int, exclude []shared.ID) ([]*command.Command, error) {
	if limit <= 0 {
		return nil, nil
	}
	where, args := pendingForSensorWhere(tenantID, sensorID, capabilities)
	read := claimRead{where: where, args: args, withSensor: sensorID != nil}
	if len(exclude) > 0 {
		read.skip = fmt.Sprintf(" AND commands.id <> ALL($%d::uuid[])", len(args)+1)
		read.args = append(read.args, pq.Array(commandIDStrings(exclude)))
	}
	walker := claimWalker{tenant: tenantID}
	if sensorID != nil {
		walker.sensor = *sensorID
	}
	var out []*command.Command
	_, err := r.sweeps.run(walker, pollSweepTime, func(from sweepState, rows int, heads bool) (sweepEnd, error) {
		var end sweepEnd
		read.from, read.rows, read.sweepOnly = from, rows, !heads
		query, qargs := fairPendingQuery(read, limit)
		err := r.readClaims(ctx, func(tx *sql.Tx) error {
			var ids []string
			var err error
			if end, err = scanSweep(tx.QueryRowContext(ctx, query, qargs...), pq.Array(&ids)); err != nil {
				return err
			}
			end.found = len(ids)
			if len(ids) == 0 {
				return nil
			}
			res, err := tx.QueryContext(ctx, r.selectQuery()+`
				JOIN unnest($2::uuid[]) WITH ORDINALITY AS o(o_id, o_ord) ON o.o_id = commands.id
				WHERE commands.tenant_id = $1 AND commands.status = 'pending'
				ORDER BY o.o_ord`, tenantID.String(), pq.Array(ids))
			if err != nil {
				return err
			}
			defer res.Close()
			for res.Next() {
				cmd, err := r.scanCommandFromRows(res)
				if err != nil {
					return err
				}
				out = append(out, cmd)
			}
			return res.Err()
		})
		return end, err
	})
	if err != nil {
		return nil, fmt.Errorf("failed to get pending commands: %w", err)
	}
	return out, nil
}

// readClaims runs read in a read-only transaction without JIT: a poll reads
// a bounded number of rows, but its estimated cost (many correlated gates)
// passes the JIT threshold, and compiling it costs far more than running it.
func (r *CommandRepository) readClaims(ctx context.Context, read func(*sql.Tx) error) error {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
		return err
	}
	return read(tx)
}

// pendingCount is the doorbell's read: how many commands matching where the
// sensor could claim now, at most limit, through the same read as the poll.
// It stops at limit. What its sweep finds is remembered, so the poll it causes
// offers it.
func (r *CommandRepository) pendingCount(ctx context.Context, tenantID, sensorID shared.ID, where string, args []any, limit int) (sweepResult, error) {
	base := claimRead{where: where, args: args, withSensor: true, passLimit: limit, stopAt: limit}
	count := func(read claimRead) (sweepEnd, error) {
		ctes, qargs := read.ctes()
		var end sweepEnd
		err := r.readClaims(ctx, func(tx *sql.Tx) error {
			n := 0
			var err error
			end, err = scanSweep(tx.QueryRowContext(ctx, `
				WITH RECURSIVE `+noLaneCTEs+`,
				`+ctes+`
				SELECT (SELECT count(*) FROM (SELECT DISTINCT c_id FROM cand LIMIT `+strconv.Itoa(limit)+`) c), `+sweepEndSQL, qargs...), &n)
			end.found = n
			return err
		})
		return end, err
	}
	return r.sweeps.run(claimWalker{tenant: tenantID, sensor: sensorID}, doorbellSweepTime, func(from sweepState, rows int, heads bool) (sweepEnd, error) {
		read := base
		read.from = from
		if heads {
			// The heads alone first: mostly they answer, and a statement
			// without the sweep is much quicker to plan.
			if end, err := count(read); err != nil || end.found > 0 || !end.blocked {
				return end, err
			}
		}
		read.rows, read.sweepOnly = rows, true
		return count(read)
	})
}
