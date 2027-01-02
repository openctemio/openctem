package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// findingTransition says who moved findings and why (see
// vulnerability.StatusTransition). A platform writer sets it on its
// transaction (setFindingTransition) before it changes findings.status; the
// trigger trg_findings_record_transition (migration 002180) then writes one
// timeline entry per finding it moved, in the same transaction, with the old
// and the new status. A move the platform makes is therefore never missing
// from a finding's timeline, and the entry never exists without the move.
type findingTransition = vulnerability.StatusTransition

// setFindingTransition names the writer of every status change the rest of
// tx makes (transaction-local). Evidence attached to ctx
// (vulnerability.WithTransitionEvidence) is merged into its changes.
func setFindingTransition(ctx context.Context, tx *sql.Tx, t findingTransition) error {
	if ev := vulnerability.TransitionEvidence(ctx); len(ev) > 0 {
		merged := make(map[string]any, len(ev)+len(t.Changes))
		for k, v := range ev {
			merged[k] = v
		}
		for k, v := range t.Changes {
			merged[k] = v
		}
		t.Changes = merged
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("marshal finding transition: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.transition', $1, true)`, string(raw)); err != nil {
		return fmt.Errorf("set finding transition: %w", err)
	}
	return nil
}

// withFindingTransition runs fn in a transaction whose status changes are
// recorded as t (see findingTransition).
func (db *DB) withFindingTransition(ctx context.Context, t findingTransition, fn func(tx *sql.Tx) error) error {
	return db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := setFindingTransition(ctx, tx, t); err != nil {
			return err
		}
		return fn(tx)
	})
}

// queryIDsWithTransition runs one status-writing statement whose first
// returned column is a finding id, recorded as t, and returns the ids.
func (db *DB) queryIDsWithTransition(ctx context.Context, t findingTransition, query string, args ...any) ([]shared.ID, error) {
	var out []shared.ID
	err := db.withFindingTransition(ctx, t, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			if id, err := shared.IDFromString(s); err == nil {
				out = append(out, id)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		_ = rows.Close()
		// The audit entry of what moved, with the move.
		jobs, err := durablejob.MovedJobs(ctx, out)
		if err != nil {
			return err
		}
		return insertDurableJobsTx(ctx, tx, jobs)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// execWithTransition runs one status-writing statement recorded as t and
// returns the rows it affected.
func (db *DB) execWithTransition(ctx context.Context, t findingTransition, query string, args ...any) (int64, error) {
	var n int64
	err := db.withFindingTransition(ctx, t, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// clearFindingTransition stops recording status changes as the transition
// set earlier in tx (a writer that records its own entries for later moves).
func clearFindingTransition(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.transition', '', true)`); err != nil {
		return fmt.Errorf("clear finding transition: %w", err)
	}
	return nil
}

// execStatusWrite runs a statement that may change findings.status. When ctx
// carries a vulnerability.StatusTransition (an application path moving a
// finding on the platform's behalf), it runs in a transaction recorded as
// that transition, so the move and its timeline entry commit together. When
// ctx marks a person's move (vulnerability.WithPersonMove), the transaction is
// marked openctem.person_move, so the regression trigger does not count a
// person moving a finding back from resolved (Undo, a correction). A change an
// application makes at once is recorded in the same transaction
// (vulnerability.WithAIChange), and an undo marks its record there
// (vulnerability.WithAIUndo). Otherwise it runs as is.
func (db *DB) execStatusWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	t, platform := vulnerability.StatusTransitionFrom(ctx)
	person := vulnerability.IsPersonMove(ctx)
	jobs := len(durablejob.FromContext(ctx)) > 0
	_, byAI := vulnerability.AIChangeFrom(ctx)
	undo, undoing := vulnerability.AIUndoFrom(ctx)
	if !platform && !person && !jobs && !byAI && !undoing {
		return db.ExecContext(ctx, query, args...)
	}
	var res sql.Result
	err := db.Transaction(ctx, func(tx *sql.Tx) error {
		if platform {
			if err := setFindingTransition(ctx, tx, t); err != nil {
				return err
			}
		}
		if person {
			if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.person_move', 'on', true)`); err != nil {
				return fmt.Errorf("mark person move: %w", err)
			}
		}
		if undoing {
			if err := markUndone(ctx, tx, undo); err != nil {
				return err
			}
		}
		if err := recordAIChange(ctx, tx, func() (err error) {
			res, err = tx.ExecContext(ctx, query, args...)
			return err
		}); err != nil {
			return err
		}
		if undoing {
			// A write that changed nothing must not leave the record marked.
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				return vulnerability.ErrUndoNotApplied
			}
		}
		// Ticket status sync queued with the status it pushes.
		return enqueueContextJobsTx(ctx, tx, res)
	})
	return res, err
}

// queryStatusWriteIDs is execStatusWrite for a status write that ends in
// RETURNING id: it returns the ids of the rows the statement changed.
func (db *DB) queryStatusWriteIDs(ctx context.Context, attempted []shared.ID, query string, args ...any) ([]shared.ID, error) {
	var ids []shared.ID
	err := db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := markStatusWriteTx(ctx, tx); err != nil {
			return err
		}
		if err := recordAIChange(ctx, tx, func() (err error) {
			ids, err = scanWrittenIDs(ctx, tx, query, args...)
			return err
		}); err != nil {
			return err
		}
		// The ticket status pushes of the findings this write moved, with
		// the moves.
		return enqueueContextJobsForTx(ctx, tx, attempted, ids)
	})
	return ids, err
}

// scanWrittenIDs runs a write that ends in RETURNING id and returns the ids.
func scanWrittenIDs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]shared.ID, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []shared.ID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		parsed, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		ids = append(ids, parsed)
	}
	return ids, rows.Err()
}

// markStatusWriteTx marks tx like execStatusWrite marks its own transaction
// (the platform transition or a person's move carried by ctx), for a status
// write that runs inside a caller's transaction.
func markStatusWriteTx(ctx context.Context, tx *sql.Tx) error {
	if t, platform := vulnerability.StatusTransitionFrom(ctx); platform {
		if err := setFindingTransition(ctx, tx, t); err != nil {
			return err
		}
	}
	if vulnerability.IsPersonMove(ctx) {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.person_move', 'on', true)`); err != nil {
			return fmt.Errorf("mark person move: %w", err)
		}
	}
	return nil
}
