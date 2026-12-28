package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type rightsAnswer struct {
	campaign error
	lacks    permission.Permission
	broken   error
	noAI     bool
	noList   error
}

func (a rightsAnswer) LevelOf(context.Context, shared.ID, shared.ID) (aiaccess.Level, error) {
	if a.noAI {
		return aiaccess.None, a.noList
	}
	return aiaccess.Use, a.noList
}

func (a rightsAnswer) AuthorizeStep(ctx context.Context, req automation.StepAuthorization) (context.Context, error) {
	if a.broken != nil {
		return nil, a.broken
	}
	if a.lacks != "" && a.lacks == req.Permission {
		return nil, shared.ErrForbidden
	}
	return ctx, nil
}

func (rightsAnswer) GetByID(context.Context, shared.ID, shared.ID) (*vulnerability.Finding, error) {
	return &vulnerability.Finding{}, nil
}

func (a rightsAnswer) AssertAIAnswer(context.Context, shared.ID, shared.ID) error {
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
			may, err := aiRequesterRights{auth: a, campaigns: a, access: a, findings: a}.
				MayTriage(context.Background(), shared.NewID(), shared.NewID(), shared.NewID())
			if may != tc.may || !errors.Is(err, tc.err) {
				t.Errorf("%v, %v; want %v, %v", may, err, tc.may, tc.err)
			}
		})
	}
}

// A check of many findings goes on only while its person has both permissions.
// When that cannot be read it is unknown, never yes.
func TestAIRequesterRights_Holds(t *testing.T) {
	away := errors.New("the database is away")
	for name, tc := range map[string]struct {
		a     rightsAnswer
		holds bool
		err   error
	}{
		"has both":          {holds: true},
		"no triage":         {a: rightsAnswer{lacks: permission.AITriageTrigger}},
		"may not change":    {a: rightsAnswer{lacks: permission.FindingsWrite}},
		"could not be read": {a: rightsAnswer{broken: away}, err: away},
		"not on the list":   {a: rightsAnswer{noAI: true}},
		"list not read":     {a: rightsAnswer{noList: away}, err: away},
	} {
		t.Run(name, func(t *testing.T) {
			holds, err := aiRequesterRights{auth: tc.a, campaigns: tc.a, access: tc.a, findings: tc.a}.Holds(context.Background(), shared.NewID(), shared.NewID())
			if holds != tc.holds || !errors.Is(err, tc.err) {
				t.Errorf("%v, %v; want %v, %v", holds, err, tc.holds, tc.err)
			}
		})
	}
}
