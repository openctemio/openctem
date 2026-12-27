package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// GET /scope/effects says whether the caller's organization has a scope
// change still being applied, to whoever sees the lists it changes, and
// nothing about another organization.
func TestScopeEffectsState_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(_ *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		sh.SetEffectReader(scopeapp.NewEffects(postgres.NewScopeEffectsRepository(db), nil, logger.NewNop()))
	})
	org, other := h.tenant(), h.tenant()
	h.exec(`INSERT INTO scope_effect_state (tenant_id, requested_at, applied_at, failed_at)
		VALUES ($1, now(), now() - interval '1 minute', now())`, org)

	type state struct {
		Applying bool `json:"applying"`
		Failing  bool `json:"failing"`
	}
	get := func(u policyUser) (st state) {
		t.Helper()
		if err := json.Unmarshal([]byte(h.expect(u, http.MethodGet, "/api/v1/scope/effects", "", http.StatusOK)), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	// Refusals first: no permission to see findings or assets, no answer.
	outsider := h.member(org, "member")
	h.tokenWith(&outsider, org, permission.ScansRead.String())
	h.expect(outsider, http.MethodGet, "/api/v1/scope/effects", "", http.StatusForbidden)
	if st := get(h.member(other, "owner")); st.Applying || st.Failing {
		t.Errorf("another organization's change shows: %+v", st)
	}

	reader := h.member(org, "member")
	h.tokenWith(&reader, org, permission.FindingsRead.String())
	if st := get(reader); !st.Applying || !st.Failing {
		t.Errorf("state %+v, want applying and failing", st)
	}
	h.exec(`UPDATE scope_effect_state SET applied_at = requested_at, failed_at = NULL WHERE tenant_id = $1`, org)
	if st := get(reader); st.Applying || st.Failing {
		t.Errorf("state %+v once applied", st)
	}
}
