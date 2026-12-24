package ticketmap

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	ticketmapdom "github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// textObjects is a task whose data exposure finding is not among the members
// the table lists (it is a page further, or outside the caller's scope).
type textObjects struct {
	taskObjects
	all []*vulnerability.Finding
	err error
}

func (o textObjects) TaskTextMembers(context.Context, shared.ID, shared.ID) ([]*vulnerability.Finding, error) {
	return o.all, o.err
}

func TestRenderTaskCreate_TextOfADataExposure(t *testing.T) {
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "zap", vulnerability.SeverityHigh, "records")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("Records of Jane Doe")
	if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	ctx, intg := context.Background(), shared.NewID()
	repo := &memProfiles{versions: map[shared.ID]*ticketmapdom.Version{}}
	p := repo.add(f.TenantID(), intg, ticketmapdom.ObjectTask, "10043", "Remediation Task", "51")
	spec := &repo.versions[p.ID].Spec
	spec.Minimization = ticketmapdom.MinFull
	spec.Fields = append(spec.Fields, ticketmapdom.Row{ID: "d", Source: ticketmapdom.Source{Kind: ticketmapdom.SourceTemplate, Template: "{{ task.description }}"},
		Target:    ticketmapdom.Target{FieldID: "description", Schema: ticketmapdom.FieldSchema{Type: "string", System: "description"}},
		Direction: ticketmapdom.DirOut, Sync: ticketmapdom.SyncCreate})
	task := &remediation.Task{ID: shared.NewID(), TenantID: f.TenantID(), Title: "Records of Jane Doe", Description: "Ask 0901234567 first."}
	objects := textObjects{taskObjects: taskObjects{task: task}, all: []*vulnerability.Finding{f}}

	pc, err := NewService(repo, nil, nil, objects, "https://console.example.com", logger.NewNop()).RenderTaskCreate(ctx, f.TenantID(), intg, "SEC", "10043", task.ID)
	if err != nil || pc == nil {
		t.Fatalf("%+v %v", pc, err)
	}
	if pc.Fields["summary"] != "Data exposure finding" {
		t.Errorf("summary %q", pc.Fields["summary"])
	}
	if d, _ := pc.Fields["description"].(string); strings.Contains(d, "0901234567") || !strings.Contains(d, "Ask ") {
		t.Errorf("description %q", d)
	}

	// Not knowing the members is no reason to send the text.
	objects.err = errors.New("db down")
	if pc, err := NewService(repo, nil, nil, objects, "https://console.example.com", logger.NewNop()).RenderTaskCreate(ctx, f.TenantID(), intg, "SEC", "10043", task.ID); err == nil {
		t.Errorf("rendered without its members: %+v", pc)
	}
}
