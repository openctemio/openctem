package slacorrect

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/tools/toolaudit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	sladom "github.com/openctemio/openctem/server/pkg/domain/sla"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	actorName = "sla-correct"

	// reasonCorrection and reasonReverted are the reasons of the history
	// entries an apply and a revert write.
	reasonCorrection = sladom.ReasonPlatformCorrection
	reasonReverted   = sladom.ReasonPlatformCorrectionReverted
)

var undoHeader = []string{"tenant_id", "finding_id", "previous_sla_deadline", "previous_sla_status", "sla_deadline", "history_entry"}

// moveSQL changes each deadline only while it is still the one read.
const moveSQL = `
	UPDATE findings f SET sla_deadline = v.to_at
	FROM unnest($2::uuid[], $3::timestamptz[], $4::timestamptz[]) AS v(id, from_at, to_at)
	WHERE f.tenant_id = $1 AND f.id = v.id AND f.sla_deadline = v.from_at
	RETURNING f.id`

const historySQL = `
	INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, created_at)
	VALUES ($1, $2, $3, $4, 'system', 'system: SLA correction', $5, 'auto', NOW())`

// noticeSQL tells the organization's owners and administrators once per run.
const noticeSQL = `
	INSERT INTO notifications (tenant_id, audience, audience_id, notification_type, title, body, severity, url)
	SELECT $1::uuid, 'user', v.user_id, 'system_alert', $2, $3, 'info', '/findings'
	  FROM v_user_effective_role v
	  JOIN tenant_members m ON m.tenant_id = v.tenant_id AND m.user_id = v.user_id AND m.status = 'active'
	 WHERE v.tenant_id = $1::uuid AND v.role IN ('owner', 'admin')`

// createUndo creates the undo file (never overwrites one) with its header.
func createUndo(path string) (*os.File, *csv.Writer, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-chosen path
	if err != nil {
		return nil, nil, fmt.Errorf("create undo file: %w", err)
	}
	w := csv.NewWriter(f)
	if err := w.Write(undoHeader); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("write undo file: %w", err)
	}
	return f, w, nil
}

func applyAll(ctx context.Context, db *sql.DB, opts Options, rep *Report, moves [][]move) error {
	f, undo, err := createUndo(opts.UndoPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	runID := toolaudit.NewRunID()
	for i := range rep.Tenants {
		tr := &rep.Tenants[i]
		var failed error
		for page := range slices.Chunk(moves[i], opts.BatchSize) {
			if failed = writeUndo(f, undo, tr.TenantID, page); failed != nil {
				break
			}
			n, err := writePage(ctx, db, tr.TenantID, opts.Bug, reasonCorrection, page)
			tr.Applied += n
			rep.Applied += n
			if failed = err; failed != nil {
				break
			}
		}
		// What was written is audited and told even when a later page failed.
		if err := errors.Join(failed, announce(ctx, db, tr, runID)); err != nil {
			return fmt.Errorf("organization %s: %w", tr.TenantID, err)
		}
	}
	return nil
}

func writeUndo(f *os.File, w *csv.Writer, tid string, page []move) error {
	for _, m := range page {
		if err := w.Write([]string{tid, m.id, stamp(m.from), m.status, stamp(m.to), m.entry}); err != nil {
			return fmt.Errorf("write undo file: %w", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("write undo file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("write undo file: %w", err)
	}
	return nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// writePage changes one page of deadlines and records each in the finding's
// history, in one transaction.
func writePage(ctx context.Context, db *sql.DB, tid, bug, reason string, page []move) (int, error) {
	ids := make([]string, len(page))
	from := make([]string, len(page))
	to := make([]string, len(page))
	byID := make(map[string]move, len(page))
	for i, m := range page {
		ids[i], from[i], to[i] = m.id, stamp(m.from), stamp(m.to)
		byID[m.id] = m
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	// The one way past the tighten-only guard, for this transaction only.
	if _, err := tx.ExecContext(ctx, `SET LOCAL openctem.sla_restart = on`); err != nil {
		return 0, fmt.Errorf("mark sla change: %w", err)
	}
	moved, err := updated(ctx, tx, tid, ids, from, to)
	if err != nil {
		return 0, err
	}
	for _, id := range moved {
		m := byID[id]
		raw, err := json.Marshal(map[string]any{
			"reason":                reason,
			"bug":                   bug,
			"previous_sla_deadline": m.from.UTC().Format(time.RFC3339),
			"sla_deadline":          m.to.UTC().Format(time.RFC3339),
			"previous_sla_status":   m.status,
			"corrected_entry":       m.entry,
		})
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, historySQL, shared.NewID().String(), tid, id,
			string(vulnerability.ActivitySLARebaselined), raw); err != nil {
			return 0, fmt.Errorf("record history: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(moved), nil
}

func updated(ctx context.Context, tx *sql.Tx, tid string, ids, from, to []string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, moveSQL, tid, pq.Array(ids), pq.Array(from), pq.Array(to))
	if err != nil {
		return nil, fmt.Errorf("move deadlines: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func record(ctx context.Context, db *sql.DB, tid, runID string, counts map[string]int) error {
	id, err := shared.IDFromString(tid)
	if err != nil {
		return err
	}
	if err := toolaudit.Record(ctx, postgres.NewAuditRepository(&postgres.DB{DB: db}), toolaudit.Event{
		TenantID: id, Action: audit.ActionFindingSLACorrected, ResourceType: audit.ResourceTypeFinding,
		Actor: actorName, RunID: runID, Counts: counts,
	}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

// announce writes the organization's audit entry and tells its administrators.
func announce(ctx context.Context, db *sql.DB, tr *TenantReport, runID string) error {
	if tr.Applied == 0 {
		return nil
	}
	counts := map[string]int{"deadlines": tr.Applied, "open": tr.Open, "closed": tr.Closed}
	if err := record(ctx, db, tr.TenantID, runID, counts); err != nil {
		return err
	}
	body := fmt.Sprintf("%d SLA deadlines were set back to the date they had before a fault of the platform moved them. "+
		"Each finding's history shows the change. %d of the open ones are still overdue.", tr.Applied, tr.OverdueAfter)
	if _, err := db.ExecContext(ctx, noticeSQL, tr.TenantID, "SLA deadlines corrected", body); err != nil {
		return fmt.Errorf("notify administrators: %w", err)
	}
	return nil
}

// revert puts the deadlines of an applied run back, each only while it is
// still the one the run wrote.
func revert(ctx context.Context, db *sql.DB, opts Options) (*Report, error) {
	byTenant, order, err := readUndo(opts.RevertPath, opts.Tenant)
	if err != nil {
		return nil, err
	}
	rep := &Report{Bug: opts.Bug, Apply: opts.Apply, Revert: true}
	runID := toolaudit.NewRunID()
	for _, tid := range order {
		page := byTenant[tid]
		tr := TenantReport{TenantID: tid}
		ids := make([]string, len(page))
		at := make([]string, len(page))
		for i, m := range page {
			ids[i], at[i] = m.id, stamp(m.from)
		}
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM findings f
			JOIN unnest($2::uuid[], $3::timestamptz[]) AS v(id, at) ON f.id = v.id AND f.sla_deadline = v.at
			WHERE f.tenant_id = $1`, tid, pq.Array(ids), pq.Array(at)).Scan(&tr.Correct); err != nil {
			return rep, fmt.Errorf("organization %s: %w", tid, err)
		}
		rep.Total += tr.Correct
		if opts.Apply {
			for chunk := range slices.Chunk(page, opts.BatchSize) {
				n, err := writePage(ctx, db, tid, opts.Bug, reasonReverted, chunk)
				if err != nil {
					return rep, fmt.Errorf("organization %s: %w", tid, err)
				}
				tr.Applied += n
				rep.Applied += n
			}
			if tr.Applied > 0 {
				if err := record(ctx, db, tid, runID, map[string]int{"reverted": tr.Applied}); err != nil {
					return rep, fmt.Errorf("organization %s: %w", tid, err)
				}
			}
		}
		rep.Tenants = append(rep.Tenants, tr)
	}
	return rep, nil
}

// readUndo reads an undo file as the moves that put it back: from is the date
// the run wrote, to the date it replaced.
func readUndo(path string, only *shared.ID) (map[string][]move, []string, error) {
	f, err := os.Open(path) //nolint:gosec // operator-chosen path
	if err != nil {
		return nil, nil, fmt.Errorf("open undo file: %w", err)
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	header, err := r.Read()
	if err != nil || !slices.Equal(header, undoHeader) {
		return nil, nil, errors.New("-revert: not an sla-correct undo file")
	}
	out := map[string][]move{}
	var order []string
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, order, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read undo file: %w", err)
		}
		tid := rec[0]
		if only != nil && tid != only.String() {
			continue
		}
		previous, err := time.Parse(time.RFC3339Nano, rec[2])
		if err != nil {
			return nil, nil, fmt.Errorf("read undo file: %w", err)
		}
		written, err := time.Parse(time.RFC3339Nano, rec[4])
		if err != nil {
			return nil, nil, fmt.Errorf("read undo file: %w", err)
		}
		if _, ok := out[tid]; !ok {
			order = append(order, tid)
		}
		out[tid] = append(out[tid], move{id: rec[1], from: written, to: previous, entry: rec[5]})
	}
}
