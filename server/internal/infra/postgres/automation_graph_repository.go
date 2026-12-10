package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A workflow's row, nodes and edges are written together: each method below
// runs every statement in one transaction, so a failure part way (a node
// that does not insert, a lost connection) leaves the stored workflow as it
// was instead of a half-built or emptied graph.

// CreateWithGraph inserts w, w.Nodes and w.Edges in one transaction.
func (r *AutomationRepository) CreateWithGraph(ctx context.Context, w *automation.Workflow) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := insertAutomation(ctx, tx, w); err != nil {
			return err
		}
		return insertAutomationGraph(ctx, tx, w)
	})
}

// ReplaceGraph deletes the stored edges and nodes of w, inserts w.Nodes and
// w.Edges and updates w's row, in one transaction. The workflow row is
// locked first, in w's tenant: two saves of one graph run one after the
// other, and a workflow of another tenant is ErrNotFound.
func (r *AutomationRepository) ReplaceGraph(ctx context.Context, w *automation.Workflow) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := lockAutomation(ctx, tx, w.TenantID, w.ID); err != nil {
			return err
		}
		if err := deleteAutomationGraph(ctx, tx, w.ID); err != nil {
			return err
		}
		if err := insertAutomationGraph(ctx, tx, w); err != nil {
			return err
		}
		return updateAutomation(ctx, tx, w)
	})
}

// DeleteWithGraph deletes the edges, nodes and row of workflow id of
// tenantID in one transaction; ErrNotFound when tenantID has no such
// workflow.
func (r *AutomationRepository) DeleteWithGraph(ctx context.Context, tenantID, id shared.ID) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := lockAutomation(ctx, tx, tenantID, id); err != nil {
			return err
		}
		if err := deleteAutomationGraph(ctx, tx, id); err != nil {
			return err
		}
		return deleteAutomation(ctx, tx, tenantID, id)
	})
}

// lockAutomation locks the row of workflow id in tenantID for the rest of
// tx; ErrNotFound when there is none.
func lockAutomation(ctx context.Context, tx *sql.Tx, tenantID, id shared.ID) error {
	var one int
	err := tx.QueryRowContext(ctx,
		`SELECT 1 FROM automations WHERE id = $1 AND tenant_id = $2 FOR UPDATE`,
		id.String(), tenantID.String()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("failed to lock workflow: %w", err)
	}
	return nil
}

// insertAutomationGraph inserts w's nodes, then its edges (edges name nodes
// by key).
func insertAutomationGraph(ctx context.Context, ex automationExecer, w *automation.Workflow) error {
	for _, n := range w.Nodes {
		if err := insertAutomationNode(ctx, ex, n); err != nil {
			return fmt.Errorf("node %s: %w", n.NodeKey, err)
		}
	}
	for _, e := range w.Edges {
		if err := insertAutomationEdge(ctx, ex, e); err != nil {
			return err
		}
	}
	return nil
}

// deleteAutomationGraph deletes a workflow's edges, then its nodes.
func deleteAutomationGraph(ctx context.Context, ex automationExecer, id shared.ID) error {
	if _, err := ex.ExecContext(ctx, `DELETE FROM automation_edges WHERE automation_id = $1`, id.String()); err != nil {
		return fmt.Errorf("failed to delete workflow edges: %w", err)
	}
	if _, err := ex.ExecContext(ctx, `DELETE FROM automation_nodes WHERE automation_id = $1`, id.String()); err != nil {
		return fmt.Errorf("failed to delete workflow nodes: %w", err)
	}
	return nil
}
