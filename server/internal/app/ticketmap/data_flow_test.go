package ticketmap

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	ticketmapdom "github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type flowStore struct{ tenant shared.ID }

func (s flowStore) GetDataFlowsWithLocations(_ context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error) {
	if tenantID != s.tenant {
		return nil, nil, nil
	}
	id := shared.NewID()
	return []*vulnerability.FindingDataFlow{vulnerability.ReconstituteFindingDataFlow(vulnerability.FindingDataFlowData{ID: id, FindingID: findingID})},
		map[string][]*vulnerability.FindingFlowLocation{id.String(): {
			vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{DataFlowID: id, LocationType: "source", FilePath: "src/a.go", StartLine: 3, Snippet: "x := q"}),
			vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{DataFlowID: id, StepIndex: 1, LocationType: "sink", FilePath: "src/db.go", StartLine: 40}),
		}}, nil
}

type findingObjects struct {
	taskObjects
	finding *vulnerability.Finding
}

func (o findingObjects) Finding(context.Context, shared.ID, shared.ID) (*vulnerability.Finding, error) {
	return o.finding, nil
}
func (o findingObjects) Asset(context.Context, shared.ID, shared.ID) (*AssetInfo, error) {
	return &AssetInfo{Name: "api"}, nil
}

func TestRenderFindingCreate_DataFlow(t *testing.T) {
	ctx := context.Background()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "SQL injection")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("SQL injection")
	f.SetLocation("src/db.go", 40, 40, 0, 0)
	intg := shared.NewID()
	repo := &memProfiles{versions: map[shared.ID]*ticketmapdom.Version{}}
	p := repo.add(f.TenantID(), intg, ticketmapdom.ObjectFinding, "10004", "Bug", "1")
	preset, _ := ticketmapdom.PresetByID(ticketmapdom.ObjectFinding, "security_bug")
	repo.versions[p.ID].Spec = preset.Spec
	s := NewService(repo, nil, nil, findingObjects{finding: f}, "https://console.example.com", logger.NewNop())
	s.SetDataFlows(ticketing.NewDataFlows(flowStore{f.TenantID()}, "https://console.example.com", nil, logger.NewNop()))

	pc, err := s.RenderFindingCreate(ctx, f.TenantID(), intg, "SEC", "10004", f.ID())
	if err != nil || pc == nil {
		t.Fatalf("%+v %v", pc, err)
	}
	desc, _ := pc.Fields["description"].(string)
	if !strings.Contains(desc, "Location: src/db.go:40\nData flow:\n1. source, src/a.go:3\n2. sink, src/db.go:40\nCVE: ") || strings.Contains(desc, "x :=") {
		t.Fatalf("description:\n%s", desc)
	}
}

// A task's ticket links to its findings; their flows stay out of it.
func TestTaskValues_NoDataFlow(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "SQL injection")
	if err != nil {
		t.Fatal(err)
	}
	v := TaskValues(&remediation.Task{ID: shared.NewID(), TenantID: f.TenantID()}, ticketing.TaskText{}, []*vulnerability.Finding{f, f}, 2, nil, "https://console.example.com")
	for path := range v {
		if strings.Contains(path, "data_flow") {
			t.Errorf("a task has %s", path)
		}
	}
	for _, r := range v["task.findings_table"].Table.Rows {
		if !strings.HasPrefix(r[len(r)-1], "https://console.example.com/findings/"+f.ID().String()) {
			t.Errorf("no link: %q", r)
		}
	}
}
