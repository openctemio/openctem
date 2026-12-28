package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type oneModelChange struct {
	PriorityImpactPreviewer
	c *scoring.LastModelChange
}

func (o oneModelChange) LastModelChange(context.Context, shared.ID, findingapp.ModelChangeReader) (*scoring.LastModelChange, error) {
	return o.c, nil
}

type noVersions struct{ ScoringVersionReader }

// The page links to the change's findings by its id, and explains the numbers
// to a reader who does not see every asset.
func TestGetLastModelChange_Response(t *testing.T) {
	for want, c := range map[string]*scoring.LastModelChange{
		`"id":42,"limited":false`: {ChangeID: 42},
		`"id":43,"limited":true`:  {ChangeID: 43, Limited: true},
		`"change":null`:           nil,
	} {
		h := &TenantHandler{priorityPreview: oneModelChange{c: c}, scoringVersions: noVersions{}}
		ctx := context.WithValue(t.Context(), middleware.TenantIDKey, shared.NewID().String())
		w := httptest.NewRecorder()
		h.GetLastModelChange(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%d %s, want %s", w.Code, w.Body.String(), want)
		}
	}
}
