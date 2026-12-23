package postgres

// The sweep: how the bounded claim read (command_bounded_claim.go, and the
// shared read in command_shared_claim.go) reaches the commands behind the
// ones a sensor cannot claim now.
//
// The streams with more commands than their heads read, one after the other in
// stream order and each from behind its head, form one line. A sensor has one
// position in that line. A sweep scans the next rows of it and moves the
// position past what it scanned, back to the start after the end. It follows
// that:
//
//   - The position is never reset, and no stream is left out of the line, by
//     what the heads of the streams offer, by new streams or by their
//     priority: those only add their own rows. A command that stays claimable
//     is offered after at most (rows in the line, plus the rows that arrive
//     meanwhile) / (rows per read) sweeps.
//   - A command a sweep finds is remembered (sweepState.kept) and takes part
//     in every later read by its rank, like the commands at the heads, until
//     it can no longer be claimed. So one that ranks behind what the heads
//     offer today is not lost for a lap when they offer nothing tomorrow.
//   - Scanning is cheap (cheapGateSQL): the full gates run only on the
//     commands that condition lets through.
//
// A read sweeps when some stream offers less than was asked for: only then
// may a command behind a head be due before what the heads offer.
//
// A call that found nothing goes on at once with a longer scan, up to
// maxSweepPasses and a time limit, while fewer than maxSweeping calls do so.
// The result says whether the call saw the whole line (sweepResult.complete):
// only then does "nothing found" mean "nothing claimable".
//
// The state is a hint in this process. It decides what a read looks at,
// never what may be claimed. After a restart, or on another API replica, the
// sweep starts at the beginning of the line.

import (
	"database/sql"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// sweepRows is how many commands the first scan of a call reads. A further
	// one reads as many as fit in the time left at the rate of the one before,
	// at most sweepGrowth times as many as that and maxSweepRows.
	sweepRows    = 5000
	maxSweepRows = 40000
	sweepGrowth  = 4
	// maxSweepKept is how many found commands are remembered for a sensor.
	maxSweepKept = 64
	// maxSweepPasses bounds the scans of one call.
	maxSweepPasses = 8
	// sweepGates is how many commands one scan checks against the full gates.
	sweepGates = 2000
	// doorbellSweepTime and pollSweepTime are how long a call may go on
	// scanning. The first is well under the doorbell's query timeout (1 s).
	// A poll may take longer: it is rare (a ring, or the 5-minute safety poll),
	// one call of it then covers some 100,000 commands whatever other API
	// replicas have read, and for a shared sensor it is the only read.
	doorbellSweepTime = 500 * time.Millisecond
	pollSweepTime     = 3 * time.Second
	// maxSweeping is how many calls of this process may go on scanning at
	// once, so a large fleet facing a blocked queue costs the database a
	// fixed number of connections and cores. The others do one scan each.
	maxSweeping = 4
	// maxClaimWalkers bounds the sensors whose state is remembered.
	maxClaimWalkers = 16384
)

// sweepPosition is the last command a sweep read. The zero value is the
// start of the line. The fields compare as text in line order: at is a UTC
// time of fixed width.
type sweepPosition struct {
	stream, at, id string
}

// sweepState is what a sensor's last sweep left: where it stopped, and the
// commands sweeps found that could still be claimed then, oldest find first.
type sweepState struct {
	at   sweepPosition
	kept []string
}

// args are the arguments of a read: the position, then the commands kept.
func (s sweepState) args() []any {
	if s.at == (sweepPosition{}) {
		return []any{nil, nil, nil, pq.Array(s.kept)}
	}
	return []any{s.at.stream, s.at.at, s.at.id, pq.Array(s.kept)}
}

// before reports whether p comes before q in the line.
func (p sweepPosition) before(q sweepPosition) bool {
	if p.stream != q.stream {
		return p.stream < q.stream
	}
	if p.at != q.at {
		return p.at < q.at
	}
	return p.id < q.id
}

// claimSweep is the scan of one read, over the CTE blocked
// (stream, b_at, b_id, and what rows needs): the streams of the line, with
// the last command their heads read.
type claimSweep struct {
	// rows keeps the commands of the stream b; maybe is the cheap
	// condition, gate the full one.
	rows, maybe, gate string
	// columns and from are what the read takes of a command that passes, and
	// names the names of the columns.
	columns, names, from string
	// none is a typed NULL for each of the columns.
	none string
	// skip is a further condition (" AND ...") on the commands.
	skip string
	// scan is how many commands are scanned, pass how many are offered.
	scan, pass int
	// kept: there are remembered commands to look at.
	kept bool
	// firstArg is the first of the arguments of sweepState.args.
	firstArg int
}

// ctes adds kept_jobs (the remembered commands that can still be claimed),
// swept_jobs (what this scan found), sweep_jobs (names: both) and sweep_end.
// Planning the gates takes longer than running them on a few rows, so a part
// with nothing to read leaves them out.
func (s claimSweep) ctes() string {
	arg := func(i int) string { return "$" + strconv.Itoa(s.firstArg+i) }
	scan, pass, gates := strconv.Itoa(s.scan), strconv.Itoa(min(s.pass, maxSweepKept)), strconv.Itoa(sweepGates)
	swept := `swept AS (
			SELECT NULL::text COLLATE "C" AS stream, NULL::timestamptz AS at, NULL::uuid AS id WHERE FALSE
		), sweep_gated AS (SELECT * FROM swept), swept_jobs AS (SELECT NULL::text COLLATE "C" AS stream, ` + s.none + ` WHERE FALSE)`
	if s.scan > 0 {
		swept = `swept AS MATERIALIZED (
			SELECT b.stream, c.at, c.id, c.maybe
			FROM (SELECT blocked.*,
			             CASE WHEN blocked.stream = p.stream AND (p.at, p.id) > (blocked.b_at, blocked.b_id) THEN p.at ELSE blocked.b_at END AS from_at,
			             CASE WHEN blocked.stream = p.stream AND (p.at, p.id) > (blocked.b_at, blocked.b_id) THEN p.id ELSE blocked.b_id END AS from_id
			      FROM blocked CROSS JOIN sweep_from p
			      WHERE p.stream IS NULL OR blocked.stream >= p.stream
			      ORDER BY blocked.stream OFFSET 0) b
			CROSS JOIN LATERAL (
				SELECT commands.created_at AS at, commands.id, (` + s.maybe + `) AS maybe FROM commands
				WHERE ` + s.rows + s.skip + `
				  AND (commands.created_at, commands.id) > (b.from_at, b.from_id)
				ORDER BY commands.created_at, commands.id
				LIMIT ` + scan + `) c
			LIMIT ` + scan + `
		), sweep_gated AS MATERIALIZED (
			SELECT stream, at, id FROM swept WHERE maybe ORDER BY stream, at, id LIMIT ` + gates + `
		), swept_jobs AS MATERIALIZED (
			SELECT g.stream, j.*
			FROM sweep_gated g CROSS JOIN LATERAL (
				SELECT ` + s.columns + ` FROM ` + s.from + `
				WHERE commands.id = g.id AND ` + perRowGateSQL(s.gate) + `
			) j
			ORDER BY g.stream, g.at, g.id
			LIMIT ` + pass + `
		)`
	}
	kept := `kept_jobs AS (SELECT 0::bigint AS n, ` + s.none + ` FROM unnest(` + arg(3) + `::uuid[]) WHERE FALSE)`
	if s.kept {
		kept = `kept_jobs AS MATERIALIZED (
			SELECT k.n, j.*
			FROM unnest(` + arg(3) + `::uuid[]) WITH ORDINALITY AS k(id, n) CROSS JOIN LATERAL (
				SELECT ` + s.columns + ` FROM ` + s.from + `
				WHERE commands.id = k.id AND ` + perRowGateSQL(s.gate) + s.skip + `
			) j
		)`
	}
	return `sweep_from AS MATERIALIZED (
			SELECT ` + arg(0) + `::text COLLATE "C" AS stream, ` + arg(1) + `::timestamptz AS at, ` + arg(2) + `::uuid AS id
		), ` + swept + `, ` + kept + `, sweep_jobs AS (
			SELECT ` + s.names + ` FROM kept_jobs UNION SELECT ` + s.names + ` FROM swept_jobs
		), sweep_end AS (
			SELECT EXISTS (SELECT 1 FROM blocked) AS blocked, e.stream, e.at, e.id
			FROM (SELECT 1) one LEFT JOIN LATERAL (
				(SELECT j.stream, j.c_at AS at, j.c_id AS id FROM swept_jobs j
				 WHERE (SELECT count(*) FROM swept_jobs) >= ` + pass + `
				 ORDER BY 1 DESC, 2 DESC, 3 DESC LIMIT 1)
				UNION ALL
				(SELECT g.stream, g.at, g.id FROM sweep_gated g
				 WHERE (SELECT count(*) FROM swept_jobs) < ` + pass + ` AND (SELECT count(*) FROM sweep_gated) >= ` + gates + `
				 ORDER BY 1 DESC, 2 DESC, 3 DESC LIMIT 1)
				UNION ALL
				(SELECT w.stream, w.at, w.id FROM swept w
				 WHERE (SELECT count(*) FROM swept_jobs) < ` + pass + ` AND (SELECT count(*) FROM sweep_gated) < ` + gates + `
				   AND (SELECT count(*) FROM swept) >= GREATEST(` + scan + `, 1)
				 ORDER BY 1 DESC, 2 DESC, 3 DESC LIMIT 1)
			) e ON TRUE
		)`
}

// sweepEndSQL is the sweep's result as the last columns of a read
// (scanSweep).
const sweepEndSQL = `(SELECT blocked FROM sweep_end), (SELECT stream FROM sweep_end),
		       (SELECT to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || 'Z' FROM sweep_end),
		       (SELECT id::text FROM sweep_end),
		       ARRAY(SELECT c_id::text FROM kept_jobs ORDER BY n) || ARRAY(SELECT c_id::text FROM swept_jobs ORDER BY stream, c_at, c_id)`

// sweepEnd is what one read of a call did.
type sweepEnd struct {
	// found is how many commands the read offers, heads and sweep.
	found int
	// blocked: the read swept, or would with rows to scan.
	blocked bool
	// next is the state for the next read. Its position is the last command
	// the scan covered, or the start when it came to the end of the line.
	next sweepState
}

// scanSweep reads one row: dest, then sweepEndSQL.
func scanSweep(row *sql.Row, dest any) (sweepEnd, error) {
	var e sweepEnd
	var stream, at, id sql.NullString
	if err := row.Scan(dest, &e.blocked, &stream, &at, &id, pq.Array(&e.next.kept)); err != nil {
		return sweepEnd{}, err
	}
	e.next.at = sweepPosition{stream: stream.String, at: at.String, id: id.String}
	return e, nil
}

// sweepResult is what one call found.
type sweepResult struct {
	// found is how many commands were found.
	found int
	// complete: the call saw every command the sensor may be offered. False
	// when it found nothing before its limits: something may still wait.
	complete bool
}

// claimWalker is one reader of the queue: a sensor in its organization (no
// organization for a shared sensor).
type claimWalker struct {
	tenant, sensor shared.ID
}

// claimSweeps holds the state of every walker. The zero value is ready.
type claimSweeps struct {
	mu sync.Mutex
	m  map[claimWalker]walkerState
	// sweeping counts the calls that scan more than once now.
	sweeping int
	// now is the clock (tests); nil: time.Now.
	now func() time.Time
	// passes is the most scans of one call (tests); 0: maxSweepPasses.
	passes int
}

type walkerState struct {
	sweepState
	used time.Time
}

func (c *claimSweeps) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// run makes one call: read, from the walker's state, again with further scans
// while nothing is found and commands are left unread, within maxSweepPasses
// and limit. read gets heads = false on the further ones: the heads were just
// read and offered nothing.
//
// The first read's error is the call's. A later one (the caller's deadline)
// ends the call with what is known: nothing found, not complete.
func (c *claimSweeps) run(w claimWalker, limit time.Duration, read func(from sweepState, rows int, heads bool) (sweepEnd, error)) (sweepResult, error) {
	started := c.clock()
	passes := maxSweepPasses
	if c.passes > 0 {
		passes = c.passes
	}
	state := c.state(w)
	first, rows, wrapped, slot := state.at, sweepRows, false, false
	defer func() {
		if slot {
			c.leave()
		}
	}()
	for pass := 1; ; pass++ {
		began := c.clock()
		end, err := read(state, rows, pass == 1)
		if err != nil {
			if pass > 1 {
				// An unfinished sweep: the next call goes on.
				return sweepResult{}, nil //nolint:nilerr // nothing found yet is the answer
			}
			return sweepResult{}, err
		}
		if !end.blocked {
			// The heads offered what they hold: the position stays.
			end.next.at = state.at
		}
		state = end.next
		c.keep(w, state)
		if end.found > 0 || !end.blocked {
			return sweepResult{found: end.found, complete: true}, nil
		}
		if state.at == (sweepPosition{}) {
			if wrapped || first == (sweepPosition{}) {
				return sweepResult{complete: true}, nil
			}
			wrapped = true
		} else if wrapped && !state.at.before(first) {
			return sweepResult{complete: true}, nil
		}
		now := c.clock()
		next := maxSweepRows
		if took := now.Sub(began); took > 0 {
			left := limit - now.Sub(started)
			// A fifth is kept back: rows are not all equally dear.
			next = int(float64(rows) * float64(left) * 0.8 / float64(took))
		}
		if pass >= passes || next < sweepRows/4 {
			return sweepResult{}, nil
		}
		if !slot {
			if slot = c.enter(); !slot {
				return sweepResult{}, nil
			}
		}
		rows = min(next, rows*sweepGrowth, maxSweepRows)
	}
}

// enter takes one of the maxSweeping places, leave gives it back.
func (c *claimSweeps) enter() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sweeping >= maxSweeping {
		return false
	}
	c.sweeping++
	return true
}

func (c *claimSweeps) leave() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweeping--
}

func (c *claimSweeps) state(w claimWalker) sweepState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[w].sweepState
}

// keep records the walker's state, with the last maxSweepKept commands found;
// the zero state needs no entry. With maxClaimWalkers remembered, the one
// unused for the longest time goes.
func (c *claimSweeps) keep(w claimWalker, s sweepState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.at == (sweepPosition{}) && len(s.kept) == 0 {
		delete(c.m, w)
		return
	}
	s.kept = lastDistinct(s.kept, maxSweepKept)
	if c.m == nil {
		c.m = map[claimWalker]walkerState{}
	}
	if _, known := c.m[w]; !known && len(c.m) >= maxClaimWalkers {
		var oldest claimWalker
		var at time.Time
		for k, p := range c.m {
			if at.IsZero() || p.used.Before(at) {
				oldest, at = k, p.used
			}
		}
		delete(c.m, oldest)
	}
	c.m[w] = walkerState{sweepState: s, used: c.clock()}
}

// lastDistinct is ids without repeats, at most the last n.
func lastDistinct(ids []string, n int) []string {
	out := make([]string, 0, min(len(ids), 2*n))
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return slices.Clone(out[max(0, len(out)-n):])
}
