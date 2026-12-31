package automation

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type activeMember struct{}

func (activeMember) GetMembership(_ context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error) {
	return tenantdom.NewMembership(userID, tenantID, tenantdom.RoleMember, nil)
}

func (activeMember) IsActiveTenantMember(context.Context, shared.ID, shared.ID) (bool, error) {
	return true, nil
}

func (activeMember) GetUserPermissions(context.Context, string, string) ([]string, error) {
	return nil, nil
}

// noScope cannot say which assets a person sees.
type noScope struct {
	ScopeChecker
	err error
}

func (s noScope) ForUser(context.Context, shared.ID, shared.ID) (*shared.DataScope, error) {
	return nil, s.err
}

// An asset whose scope cannot be read is refused as one that does not exist;
// the log says why, but not for a person who simply may not act.
func TestAuthorizeStep_LogsAFailedAssetScope(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		logged bool
	}{
		"failed":     {errors.New("cause-7"), true},
		"missing":    {shared.ErrNotFound, false},
		"not active": {datascope.ErrInactivePrincipal, false},
	} {
		var out bytes.Buffer
		a := NewPrincipalAuthorizer(activeMember{}, activeMember{}, noScope{err: c.err}, nil)
		a.SetLogger(logger.New(logger.Config{Level: "warn", Format: "json", Output: &out}))
		_, err := a.AuthorizeStep(t.Context(), StepAuthorization{TenantID: shared.NewID(), PrincipalID: shared.NewID(), AssetIDs: []shared.ID{shared.NewID()}})
		if !errors.Is(err, errSubjectNotFound) {
			t.Errorf("%s: %v, want the answer for no subject", name, err)
		}
		if strings.Contains(out.String(), "cause-7") != c.logged || !c.logged && out.Len() != 0 {
			t.Errorf("%s: log %q", name, out.String())
		}
	}
}
