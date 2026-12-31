package migrate

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/safego"
)

// While a file that is one transaction runs, a second session looks at it: at
// what it waits for, so the person at the upgrade can read which table is busy
// and who holds it, and at its transaction id, which tells for certain what
// became of the file when its own session is lost.

// blockedBySQL names the table a session waits for and the sessions that hold
// it. Never their query text: it may hold values. PostgreSQL shows the state
// and start of another role's session only to a member of pg_read_all_stats.
const blockedBySQL = `
	SELECT COALESCE((SELECT min(l.relation::regclass::text) FROM pg_locks l WHERE l.pid = $1 AND NOT l.granted), ''),
	       a.pid, COALESCE(a.usename, ''), left(COALESCE(a.application_name, ''), 60), COALESCE(a.state, ''),
	       COALESCE(to_char(a.xact_start AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS "UTC"'), '')
	FROM pg_stat_activity a
	WHERE a.pid = ANY (pg_blocking_pids($1))
	ORDER BY a.xact_start NULLS LAST, a.pid
	LIMIT 3`

// fullXidSQL is the 64-bit id of the transaction a session has open, NULL for
// none. backend_xid holds its low half; the current snapshot tells the rest.
const fullXidSQL = `
	SELECT (` + widenXidSQL + `)::text
	FROM (SELECT backend_xid::text::bigint AS low, pg_snapshot_xmax(pg_current_snapshot())::text::bigint AS near
	      FROM pg_stat_activity WHERE pid = $1) x`

// widenXidSQL is the 64-bit id with the low half low that is closest to near.
// The snapshot's xmax is only one past the latest finished transaction, so a
// running one may be above it as well as below, and either side of a wrap of
// the low half; the two are never 2^31 apart.
const widenXidSQL = `near - near % 4294967296 + low + CASE
	WHEN low - near % 4294967296 > 2147483648 THEN -4294967296
	WHEN low - near % 4294967296 < -2147483648 THEN 4294967296
	ELSE 0 END`

// watched is what was seen of a running file last.
type watched struct {
	blocker string // the busy table and the sessions that hold it, "" for none
	xid     string // the file's transaction, "" when it was not seen
}

// watch looks at the session pid until the returned function is called. A
// failure to look is ignored: the file runs all the same.
func (r *Runner) watch(ctx context.Context, pid int, timeout time.Duration, onBlocked func(string)) func() watched {
	if pid == 0 {
		return func() watched { return watched{} }
	}
	every := time.Second
	if timeout > 0 {
		every = min(max(timeout/5, 20*time.Millisecond), every)
	}
	wctx, cancel := context.WithCancel(ctx)
	seen := make(chan watched, 1)
	safego.Go(nil, "migrate-watch", func() {
		var last watched
		defer func() { seen <- last }() // also after a panic: the run waits for it
		defer func() {
			if v := recover(); v != nil {
				r.logf("warning: stopped looking at what the migration waits for: %v", v)
				panic(v) // safego recovers and counts it
			}
		}()
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-tick.C:
			}
			var xid sql.NullString
			if r.DB.QueryRowContext(wctx, fullXidSQL, pid).Scan(&xid) == nil && xid.Valid {
				last.xid = xid.String
			}
			if now := readBlocker(wctx, r.DB, pid); now != "" {
				if last.blocker == "" {
					onBlocked(now)
				}
				last.blocker = now
			}
		}
	})
	return func() watched {
		cancel()
		return <-seen
	}
}

func readBlocker(ctx context.Context, q queryer, pid int) string {
	rows, err := q.QueryContext(ctx, blockedBySQL, pid)
	if err != nil {
		return ""
	}
	defer func() { _ = rows.Close() }()
	table := ""
	var sessions []string
	for rows.Next() {
		var holder int
		var user, app, state, since string
		if err := rows.Scan(&table, &holder, &user, &app, &state, &since); err != nil {
			return ""
		}
		s := fmt.Sprintf("session %d (user %q, application %q", holder, user, app)
		if state != "" {
			s += ", " + state
		}
		if since != "" {
			s += ", in a transaction since " + since
		}
		sessions = append(sessions, s+")")
	}
	if rows.Err() != nil || len(sessions) == 0 {
		return ""
	}
	if table != "" {
		return "the table " + table + ", held by " + strings.Join(sessions, " and ")
	}
	return "rows held by " + strings.Join(sessions, " and ")
}

// clearIfAborted settles a file whose session was lost or stopped: when
// PostgreSQL says that its transaction was aborted, nothing of it was applied
// and the dirty mark goes. canceled: PostgreSQL has said so already, and the
// transaction id ("" when it was not seen) is not needed. It reports whether it
// cleared the mark. The lost session's migration lock is taken again first, and
// the mark is cleared only if it is still this version's.
func (r *Runner) clearIfAborted(ctx context.Context, lost *sql.Conn, t tables, version int64, xid string, canceled bool) bool {
	if xid == "" && !canceled {
		return false
	}
	// The run may have been stopped: the mark is worth settling all the same.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	// End that session for good: a live one would keep the migration lock.
	_ = lost.Raw(func(any) error { return driver.ErrBadConn })
	cleared := false
	quiet := &Runner{DB: r.DB, LockTimeout: 6 * time.Second}
	err := quiet.withLock(cctx, func(conn *sql.Conn, _ tables) error {
		for !canceled {
			var status sql.NullString
			if err := conn.QueryRowContext(cctx, `SELECT pg_xact_status($1::text::xid8)`, xid).Scan(&status); err != nil {
				return err
			}
			if status.String == "aborted" {
				break
			}
			if status.String != "in progress" {
				return nil
			}
			select {
			case <-cctx.Done():
				return cctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		st, err := readState(cctx, conn, t)
		if err != nil || !st.Dirty || st.Tracker != version {
			return err
		}
		if err := setClean(cctx, conn, t); err != nil {
			return err
		}
		cleared = true
		return nil
	})
	return err == nil && cleared
}
