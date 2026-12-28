package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// blockedBySQL names the table a session waits for and the sessions that hold
// it. Never their query text: it may hold values. A role that may not see
// another role's session gets no state and no start time.
const blockedBySQL = `
	SELECT COALESCE((SELECT min(l.relation::regclass::text) FROM pg_locks l WHERE l.pid = $1 AND NOT l.granted), ''),
	       a.pid, COALESCE(a.usename, ''), left(COALESCE(a.application_name, ''), 60), COALESCE(a.state, ''),
	       COALESCE(extract(epoch FROM clock_timestamp() - a.xact_start), 0)::bigint
	FROM pg_stat_activity a
	WHERE a.pid = ANY (pg_blocking_pids($1))
	ORDER BY a.xact_start NULLS LAST, a.pid
	LIMIT 3`

// watchBlocker looks, from a second session, at what the file running on conn
// waits for. The returned function stops looking and gives what was seen last
// ("" for nothing). It is only for the message: a failure to look is ignored.
func (r *Runner) watchBlocker(ctx context.Context, conn *sql.Conn, on bool, timeout time.Duration) func() string {
	var pid int
	if !on || conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid) != nil {
		return func() string { return "" }
	}
	wctx, cancel := context.WithCancel(ctx)
	seen := make(chan string, 1)
	go func() {
		last := ""
		defer func() { seen <- last }()
		tick := time.NewTicker(min(max(timeout/5, 20*time.Millisecond), time.Second))
		defer tick.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-tick.C:
				if now := readBlocker(wctx, r.DB, pid); now != "" {
					last = now
				}
			}
		}
	}()
	return func() string {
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
		var user, app, state string
		var open int64
		if err := rows.Scan(&table, &holder, &user, &app, &state, &open); err != nil {
			return ""
		}
		s := fmt.Sprintf("session %d (user %q, application %q", holder, user, app)
		if state != "" {
			s += fmt.Sprintf(", %s, transaction open for %ds", state, open)
		}
		sessions = append(sessions, s+")")
	}
	if rows.Err() != nil || len(sessions) == 0 {
		return ""
	}
	if table != "" {
		return "table " + table + " by " + strings.Join(sessions, ", ")
	}
	return "rows by " + strings.Join(sessions, ", ")
}

func heldBy(blocker string) string {
	if blocker == "" {
		return ""
	}
	return ", held on " + blocker
}
