package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type rightsAnswer struct{ campaign error }

func (rightsAnswer) AuthorizeStep(ctx context.Context, _ automation.StepAuthorization) (context.Context, error) {
	return ctx, nil
}

func (rightsAnswer) GetByID(context.Context, shared.ID, shared.ID) (*vulnerability.Finding, error) {
	return &vulnerability.Finding{}, nil
}

func (a rightsAnswer) AssertFindingCampaign(context.Context, shared.ID, shared.ID) error {
	return a.campaign
}

// A campaign that is not theirs is a no. One that could not be read is unknown:
// the triage then files nothing and says that the rights were not checked.
func TestAIRequesterRights_TheCampaign(t *testing.T) {
	away := errors.New("the database is away")
	for name, tc := range map[string]struct {
		campaign error
		may      bool
		err      error
	}{
		"open to them":   {may: true},
		"not theirs":     {campaign: fmt.Errorf("campaign: %w", shared.ErrNotFound)},
		"forbidden":      {campaign: shared.ErrForbidden},
		"could not read": {campaign: away, err: away},
	} {
		t.Run(name, func(t *testing.T) {
			a := rightsAnswer{campaign: tc.campaign}
			may, err := aiRequesterRights{auth: a, campaigns: a, findings: a}.
				MayTriage(context.Background(), shared.NewID(), shared.NewID(), shared.NewID())
			if may != tc.may || !errors.Is(err, tc.err) {
				t.Errorf("%v, %v; want %v, %v", may, err, tc.may, tc.err)
			}
		})
	}
}
