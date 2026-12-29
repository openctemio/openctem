package finding

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// failingScopeRepo cannot read who is on a campaign, or which assets are
// hidden.
type failingScopeRepo struct {
	fullDataScopeRepo
	campaign, asset error
}

func (r *failingScopeRepo) HasHiddenAssets(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, r.asset
}

func (r *failingScopeRepo) FindingPentestAccess(context.Context, shared.ID, shared.ID, string) (datascope.PentestFindingAccess, error) {
	return datascope.PentestFindingAccess{Found: true, Pentest: true, HasCampaign: true, Role: "lead"}, r.campaign
}

func (r *failingScopeRepo) FindingIDsHiddenByCampaign(context.Context, shared.ID, string, []shared.ID) ([]shared.ID, error) {
	return nil, r.campaign
}

type oneFinding struct {
	vulnerability.FindingRepository
	f *vulnerability.Finding
}

func (r oneFinding) GetByID(context.Context, shared.ID, shared.ID) (*vulnerability.Finding, error) {
	return r.f, nil
}

// A check that cannot be made refuses as "not found", and the log says why.
func TestFailedAccessCheck_IsLogged(t *testing.T) {
	f := mkFinding(t, shared.NewID(), vulnerability.FindingSourcePentest)
	for name, repo := range map[string]*failingScopeRepo{
		"campaign": {campaign: errors.New("cause-7")},
		"asset":    {asset: errors.New("cause-7")},
		"none":     {},
	} {
		var out bytes.Buffer
		log := logger.New(logger.Config{Level: "warn", Format: "json", Output: &out})
		user := shared.NewID().String()
		scope := datascope.New(repo, func(context.Context) datascope.Caller { return datascope.Caller{UserID: user} }, log)
		for path, ask := range map[string]func() error{
			"by-id guard": func() error { return (&VulnerabilityService{dataScope: scope}).assertFindingScope(t.Context(), f) },
			"action": func() error {
				_, err := (&FindingActionsService{findingRepo: oneFinding{f: f}, dataScope: scope}).loadActionFinding(t.Context(), f.TenantID(), f.ID().String())
				return err
			},
		} {
			out.Reset()
			err := ask()
			if name == "none" {
				if err != nil || out.Len() != 0 {
					t.Errorf("%s: %v, log %q, want it let in", path, err, out.String())
				}
				continue
			}
			if !errors.Is(err, shared.ErrNotFound) || !strings.Contains(out.String(), "cause-7") {
				t.Errorf("%s, %s: %v, log %q", name, path, err, out.String())
			}
		}
	}
}
