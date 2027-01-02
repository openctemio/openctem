package compliance

import (
	"context"
	"errors"
	"testing"
	"time"

	compliancedom "github.com/openctemio/openctem/server/pkg/domain/compliance"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type readFrameworks struct {
	compliancedom.FrameworkRepository
}

func (readFrameworks) GetByID(context.Context, shared.ID, shared.ID) (*compliancedom.Framework, error) {
	return &compliancedom.Framework{}, nil
}

type readControls struct {
	compliancedom.ControlRepository
	control *compliancedom.Control
}

func (r readControls) GetByID(context.Context, shared.ID) (*compliancedom.Control, error) {
	return r.control, nil
}

type failingAssessments struct {
	compliancedom.AssessmentRepository
	err     error
	written int
}

func (r *failingAssessments) GetByTenantAndControl(context.Context, shared.ID, shared.ID) (*compliancedom.Assessment, error) {
	return nil, r.err
}

func (r *failingAssessments) Upsert(context.Context, *compliancedom.Assessment) error {
	r.written++
	return nil
}

// A read that fails is not "never assessed": writing a new record then would
// replace the stored notes, owner, priority and due date with blanks.
func TestUpdateAssessment_FailingReadWritesNothing(t *testing.T) {
	frameworkID, controlID := shared.NewID(), shared.NewID()
	control := compliancedom.ReconstituteControl(controlID, frameworkID, "A1", "t", "", "", nil, 0, nil, time.Now())
	input := UpdateAssessmentInput{
		TenantID: shared.NewID().String(), FrameworkID: frameworkID.String(),
		ControlID: controlID.String(), Status: "implemented", ActorID: shared.NewID().String(),
	}

	readErr := errors.New("connection reset")
	repo := &failingAssessments{err: readErr}
	svc := NewComplianceService(readFrameworks{}, readControls{control: control}, repo, nil, logger.NewNop())
	if _, err := svc.UpdateAssessment(context.Background(), input); !errors.Is(err, readErr) {
		t.Fatalf("error = %v, want the read error", err)
	}
	if repo.written != 0 {
		t.Fatalf("wrote %d records after a failing read", repo.written)
	}

	repo = &failingAssessments{err: compliancedom.ErrAssessmentNotFound}
	svc = NewComplianceService(readFrameworks{}, readControls{control: control}, repo, nil, logger.NewNop())
	if _, err := svc.UpdateAssessment(context.Background(), input); err != nil || repo.written != 1 {
		t.Fatalf("never assessed: err = %v, written = %d, want a new record", err, repo.written)
	}
}
