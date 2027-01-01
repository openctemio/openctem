package postgres

import (
	"context"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	vexapp "github.com/openctemio/openctem/server/internal/app/vex"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vex"
)

// betweenVEX runs something once after the service read the statements and
// before the write.
type betweenVEX struct {
	*VEXStatementRepository
	meanwhile func()
}

func (r *betweenVEX) once() {
	if f := r.meanwhile; f != nil {
		r.meanwhile = nil
		f()
	}
}

func (r *betweenVEX) SettleRequests(ctx context.Context, tenantID shared.ID, requests []shared.ID, force vex.InForce) ([]shared.ID, error) {
	r.once()
	return r.VEXStatementRepository.SettleRequests(ctx, tenantID, requests, force)
}

func (r *betweenVEX) WriteEffects(ctx context.Context, tenantID shared.ID, effects []vex.Effect, force vex.InForce) (vex.EffectResult, error) {
	r.once()
	return r.VEXStatementRepository.WriteEffects(ctx, tenantID, effects, force)
}

// A statement written while the waiting requests are being closed keeps the
// request it backs: in the daily job and when another statement is deleted.
func TestVEXRequests_StatementWrittenMeanwhileKeepsTheRequest_DB(t *testing.T) {
	for name, daily := range map[string]bool{"daily job": true, "deleted statement": false} {
		t.Run(name, func(t *testing.T) {
			f := newVEXFixture(t)
			repo := &betweenVEX{VEXStatementRepository: NewVEXStatementRepository(&DB{DB: f.db})}
			svc := vexapp.NewService(repo, &vexScope{tenant: f.tenant}, nil, nil)
			id := f.finding(f.tenant, f.a1, f.v20, vexReqCVE, "sca", "in_progress")
			first, second := f.notAffected(svc, vexapp.Input{}), shared.NewID().String()
			repo.meanwhile = func() {
				mustExec(t, f.db, `INSERT INTO vex_statements (id, tenant_id, vuln_id, product_id, asset_id, status, justification, origin)
					VALUES ($1, $2, $3, $4, $5, 'not_affected', 'component_not_present', 'manual')`,
					second, f.tenant.String(), vexReqCVE, f.product, f.a1.String())
			}
			var err error
			if daily {
				mustExec(t, f.db, `DELETE FROM vex_statements WHERE id = $1`, first)
				_, err = svc.WithdrawUnbackedRequests(t.Context(), 500)
			} else {
				_, err = svc.Delete(t.Context(), f.tenant, first, auditapp.AuditContext{})
			}
			if err != nil {
				t.Fatal(err)
			}
			if repo.meanwhile != nil {
				t.Fatal("nothing was written meanwhile")
			}
			if r := f.request(id); r.status != "pending" || f.withdrawnNotes(id) != 0 ||
				r.justification != "VEX not_affected: component_not_present (statement "+second+")" {
				t.Errorf("the request of a standing statement is %s: %s", r.status, r.justification)
			}
		})
	}
}
