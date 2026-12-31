package remediation

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

type fixCodeRepo struct {
	remediationdom.SuggestionRepository
}

func (fixCodeRepo) GetSuggestion(context.Context, shared.ID, shared.ID, *shared.DataScope) (*remediationdom.Suggestion, error) {
	return &remediationdom.Suggestion{}, nil
}

func (fixCodeRepo) SuggestionMembers(context.Context, shared.ID, shared.ID, *shared.DataScope, pagination.Pagination) (pagination.Result[remediationdom.SuggestionMember], error) {
	return pagination.Result[remediationdom.SuggestionMember]{Data: []remediationdom.SuggestionMember{
		{FilePath: "deploy/app.yaml", FixCode: "tls: true\ndb_password: example-value-1"}}}, nil
}

// The fix code a scanner proposed is read straight from the database.
func TestMembers_FixCodeMasked(t *testing.T) {
	s := NewSuggestionService(fixCodeRepo{}, logger.NewNop())
	s.SetSecretPlaces(codeviewtest.Places{})
	res, err := s.Members(context.Background(), shared.NewID(), shared.NewID(), pagination.New(1, 10))
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Data[0].FixCode; got != "tls: true\ndb_password: ********" {
		t.Fatalf("shown: %q", got)
	}
}
