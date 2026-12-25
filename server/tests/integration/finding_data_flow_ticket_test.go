package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// flowTracker keeps the issues a rule opens.
type flowTracker struct {
	appjira.Client
	issues []appjira.CreateIssueInput
}

func (c *flowTracker) CreateIssue(_ context.Context, in appjira.CreateIssueInput) (*appjira.CreateIssueResult, error) {
	c.issues = append(c.issues, in)
	return &appjira.CreateIssueResult{Key: "SEC-1", BrowseURL: "https://flow.atlassian.net/browse/SEC-1"}, nil
}

// ruleTickets is the ticket service as the create ticket step of a rule sees it.
type ruleTickets struct{ svc *appjira.SyncService }

func (r ruleTickets) CreateTicketFromFinding(ctx context.Context, tenantID, findingID, projectKey, issueType string) (automation.TicketRef, error) {
	info, err := r.svc.CreateTicketFromFinding(ctx, appjira.CreateTicketInput{TenantID: tenantID, FindingID: findingID,
		ProjectKey: projectKey, IssueType: issueType, Route: ticketing.RouteAutomation})
	if err != nil {
		return automation.TicketRef{}, err
	}
	return automation.TicketRef{Key: info.TicketKey, URL: info.TicketURL}, nil
}

func (r ruleTickets) SyncFindingStatus(ctx context.Context, tenantID, findingID shared.ID) error {
	return r.svc.SyncFindingStatus(ctx, tenantID, findingID)
}

// flowsNotWritten refuses every write of a data flow.
type flowsNotWritten struct{ *postgres.DataFlowRepository }

func (flowsNotWritten) ReplaceDataFlows(context.Context, shared.ID, []vulnerability.FindingTrace) (int, error) {
	return 0, errors.New("the write failed")
}

// The ticket a rule opens for a finding of the same import shows its data
// flow. When the flow cannot be stored, the finding is still announced and
// still gets its ticket, without the section.
func TestFindingDataFlows_TicketOfARuleInTheSameImport(t *testing.T) {
	for name, writeFails := range map[string]bool{"stored": false, "the write fails": true} {
		t.Run(name, func(t *testing.T) {
			r := newV2Rig(t, ingest.DefaultBlindingGuard())
			db := &postgres.DB{DB: r.db}
			findings, flows := postgres.NewFindingRepository(db), postgres.NewDataFlowRepository(db)
			svc := ingest.NewService(
				postgres.NewAssetRepository(db), findings,
				postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
				postgres.NewSensorRepository(db), postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
				postgres.NewAuditRepository(db), logger.NewNop())
			svc.SetDataFlowRepository(flows)
			if writeFails {
				svc.SetDataFlowRepository(flowsNotWritten{flows})
			}
			tracker := &flowTracker{}
			jiraSync := appjira.NewSyncService(findings, tracker, logger.NewNop())
			jiraSync.SetDataFlows(ticketing.NewDataFlows(flows, "https://console.example.com", nil, logger.NewNop()))
			rule := automation.NewTicketActionHandler(nil, ruleTickets{jiraSync}, nil, logger.NewNop())
			announced := 0
			svc.SetFindingCreatedCallback(func(ctx context.Context, tenantID shared.ID, fs []*vulnerability.Finding) {
				for _, f := range fs {
					announced++
					if _, err := rule.Execute(ctx, &automation.ActionInput{TenantID: tenantID, ActionType: automationdom.ActionTypeCreateTicket,
						ActionConfig: map[string]any{"project_key": "SEC"},
						TriggerData:  map[string]any{"finding": map[string]any{"id": f.ID().String()}}}); err != nil {
						t.Errorf("the rule opened no ticket: %v", err)
					}
				}
			})
			tn := r.newTenant("semgrep")
			tid := tn.tenant
			agt := &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
			rep := flowReport("github.com/acme/"+tid.String()[:8], flowOf("src/routes.js", 4))
			if _, err := svc.Ingest(context.Background(), agt, ingest.Input{Report: rep}); err != nil {
				t.Fatal(err)
			}
			if announced != 1 || len(tracker.issues) != 1 {
				t.Fatalf("%d findings announced, %d tickets, want one each", announced, len(tracker.issues))
			}
			d := tracker.issues[0].Description
			if has := strings.Contains(d, "*Data flow:*\n1. source, src/routes.js:3"); has == writeFails {
				t.Fatalf("section shown: %v, write failed: %v\n%s", has, writeFails, d)
			}
		})
	}
}
