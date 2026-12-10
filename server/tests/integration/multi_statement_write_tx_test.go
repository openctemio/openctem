package integration

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/app/scanrun"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Writes that span several statements (a workflow with its nodes and
// edges, a scan workflow with its steps) run in one transaction: when the
// last statement fails, the statements before it roll back and the stored
// data stays as it was. Each case makes one statement fail with a trigger
// (testdb.InjectFault) that matches only rows this test created.

func newGraphTxService(db *sql.DB) *automation.WorkflowService {
	pg := &postgres.DB{DB: db}
	return automation.NewWorkflowService(
		postgres.NewAutomationRepository(pg),
		postgres.NewAutomationNodeRepository(pg),
		postgres.NewAutomationEdgeRepository(pg),
		postgres.NewAutomationRunRepository(pg),
		postgres.NewAutomationRunStepRepository(pg),
		logger.NewNop(),
	)
}

func graphTxKey(prefix string) string {
	return prefix + "_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}

func graphTxInput(tenant shared.ID, name, trigger, action string) automation.CreateWorkflowInput {
	return automation.CreateWorkflowInput{
		TenantID: tenant,
		Name:     name,
		Nodes: []automation.CreateNodeInput{
			{NodeKey: trigger, NodeType: automationdom.NodeTypeTrigger, Name: "Manual",
				Config: automationdom.NodeConfig{TriggerType: automationdom.TriggerTypeManual}},
			{NodeKey: action, NodeType: automationdom.NodeTypeAction, Name: "Act"},
		},
		Edges: []automation.CreateEdgeInput{{SourceNodeKey: trigger, TargetNodeKey: action}},
	}
}

// storedGraph returns the node keys and the edge count stored for workflow id.
func storedGraph(ctx context.Context, t *testing.T, db *sql.DB, id shared.ID) ([]string, int) {
	t.Helper()
	var keys []string
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT COALESCE(array_agg(node_key ORDER BY node_key), '{}') FROM automation_nodes WHERE automation_id = $1`,
		id.String()).Scan(pq.Array(&keys)))
	var edges int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM automation_edges WHERE automation_id = $1`, id.String()).Scan(&edges))
	return keys, edges
}

func TestWorkflowGraphWritesAreAtomic(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	tenant := seedTenant(t, db)
	svc := newGraphTxService(db)

	t.Run("create: a failing edge stores no workflow and no node", func(t *testing.T) {
		trigger, action := graphTxKey("trig"), graphTxKey("act")
		name := graphTxKey("create")
		testdb.InjectFault(t, ctx, "automation_edges", "INSERT", "source_node_key", trigger)

		_, err := svc.CreateWorkflow(ctx, graphTxInput(tenant, name, trigger, action))
		require.ErrorContains(t, err, "injected test failure")

		var workflows, nodes int
		require.NoError(t, db.QueryRowContext(ctx,
			`SELECT count(*) FROM automations WHERE tenant_id = $1 AND name = $2`, tenant.String(), name).Scan(&workflows))
		require.NoError(t, db.QueryRowContext(ctx,
			`SELECT count(*) FROM automation_nodes WHERE node_key IN ($1, $2)`, trigger, action).Scan(&nodes))
		assert.Zero(t, workflows, "the workflow row rolled back")
		assert.Zero(t, nodes, "the nodes rolled back")
	})

	t.Run("update: a failing row update keeps the previous graph", func(t *testing.T) {
		trigger, action := graphTxKey("trig"), graphTxKey("act")
		wf, err := svc.CreateWorkflow(ctx, graphTxInput(tenant, graphTxKey("update"), trigger, action))
		require.NoError(t, err)
		before, edges := storedGraph(ctx, t, db, wf.ID)
		require.Len(t, before, 2)
		require.Equal(t, 1, edges)

		// The row update is the last statement of the save.
		testdb.InjectFault(t, ctx, "automations", "UPDATE", "id", wf.ID.String())
		next := graphTxInput(tenant, "", graphTxKey("trig"), graphTxKey("act"))
		_, err = svc.UpdateWorkflowGraph(ctx, automation.UpdateWorkflowGraphInput{
			TenantID: tenant, WorkflowID: wf.ID,
			Nodes: next.Nodes, Edges: next.Edges,
		})
		require.ErrorContains(t, err, "injected test failure")

		after, edges := storedGraph(ctx, t, db, wf.ID)
		assert.Equal(t, before, after, "the previous nodes are still stored")
		assert.Equal(t, 1, edges, "the previous edge is still stored")
	})

	t.Run("delete: a failing row delete keeps the graph", func(t *testing.T) {
		wf, err := svc.CreateWorkflow(ctx, graphTxInput(tenant, graphTxKey("delete"), graphTxKey("trig"), graphTxKey("act")))
		require.NoError(t, err)

		testdb.InjectFault(t, ctx, "automations", "DELETE", "id", wf.ID.String())
		require.ErrorContains(t, svc.DeleteWorkflow(ctx, tenant, shared.NewID(), wf.ID), "injected test failure")

		keys, edges := storedGraph(ctx, t, db, wf.ID)
		assert.Len(t, keys, 2, "the nodes are still stored")
		assert.Equal(t, 1, edges, "the edge is still stored")
	})

	t.Run("another tenant cannot replace or delete the graph", func(t *testing.T) {
		other := seedTenant(t, db)
		wf, err := svc.CreateWorkflow(ctx, graphTxInput(tenant, graphTxKey("tenant"), graphTxKey("trig"), graphTxKey("act")))
		require.NoError(t, err)
		repo := postgres.NewAutomationRepository(&postgres.DB{DB: db})

		foreign := *wf
		foreign.TenantID = other
		foreign.Nodes, foreign.Edges = nil, nil
		require.ErrorIs(t, repo.ReplaceGraph(ctx, &foreign), shared.ErrNotFound)
		require.ErrorIs(t, repo.DeleteWithGraph(ctx, other, wf.ID), shared.ErrNotFound)

		keys, edges := storedGraph(ctx, t, db, wf.ID)
		assert.Len(t, keys, 2)
		assert.Equal(t, 1, edges)
	})
}

func TestScanWorkflowCloneIsAtomic(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	tenant := seedTenant(t, db)
	pg := &postgres.DB{DB: db}
	repo := postgres.NewScanWorkflowRepository(pg)
	svc := scanrun.NewService(
		repo, postgres.NewScanWorkflowStepRepository(pg),
		postgres.NewScanRunRepository(pg), postgres.NewStepRunRepository(pg),
		postgres.NewSensorRepository(pg), postgres.NewCommandRepository(pg), nil, logger.NewNop(),
	)

	original, err := scanworkflow.NewWorkflow(tenant, graphTxKey("orig"), "")
	require.NoError(t, err)
	first, err := scanworkflow.NewStep(original.ID, graphTxKey("first"), "", 0, []string{"dns"})
	require.NoError(t, err)
	last, err := scanworkflow.NewStep(original.ID, graphTxKey("last"), "", 1, []string{"dns"})
	require.NoError(t, err)
	original.Steps = []*scanworkflow.Step{first, last}
	require.NoError(t, repo.CreateWithSteps(ctx, original))

	// The clone's last step fails: the clone's row and its first step roll
	// back with it.
	testdb.InjectFault(t, ctx, "scan_workflow_steps", "INSERT", "step_key", last.StepKey)
	cloneName := graphTxKey("clone")
	_, err = svc.CloneTemplate(ctx, scanrun.CloneTemplateInput{
		TenantID: tenant.String(), TemplateID: original.ID.String(), NewName: cloneName,
	})
	require.ErrorContains(t, err, "injected test failure")

	var clones, steps int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM scan_workflows WHERE tenant_id = $1 AND name = $2`, tenant.String(), cloneName).Scan(&clones))
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT count(*) FROM scan_workflow_steps WHERE step_key = $1`, first.StepKey).Scan(&steps))
	assert.Zero(t, clones, "the cloned workflow rolled back")
	assert.Equal(t, 1, steps, "only the original's step is stored")
}
