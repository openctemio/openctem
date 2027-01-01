package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/controllowering"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeControlLowering struct {
	applied bool
	tenants []shared.ID
}

func (f *fakeControlLowering) State(_ context.Context, id shared.ID) (controllowering.State, error) {
	f.tenants = append(f.tenants, id)
	ends := time.Now().Add(time.Hour)
	s := controllowering.State{EndsAt: &ends}
	if f.applied {
		s.AppliedAt = &ends
	}
	return s, nil
}

func (f *fakeControlLowering) Impact(context.Context, shared.ID) (*findingapp.ControlLoweringImpact, error) {
	return &findingapp.ControlLoweringImpact{Raised: 3}, nil
}

func (f *fakeControlLowering) ApplyNow(_ context.Context, id shared.ID) (bool, error) {
	f.tenants = append(f.tenants, id)
	first := !f.applied
	f.applied = true
	return first, nil
}

// The counts cover the whole organization: only a person who may write SLA
// settings gets them. The organization is the signed-in one.
func TestControlLoweringHandler(t *testing.T) {
	svc := &fakeControlLowering{}
	h := NewControlLoweringHandler(svc, logger.NewNop())
	tenant := shared.NewID()
	call := func(serve http.HandlerFunc, perms ...string) ControlLoweringResponse {
		t.Helper()
		ctx := context.WithValue(context.Background(), middleware.TenantIDKey, tenant.String())
		ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/?tenant_id="+shared.NewID().String(), nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		var out ControlLoweringResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	if out := call(h.Get, permission.SLARead.String()); !out.Pending || out.EndsAt == nil || out.Impact != nil {
		t.Fatalf("reader: %+v", out)
	}
	if out := call(h.Get, permission.SLAWrite.String()); out.Impact == nil || out.Impact.Raised != 3 {
		t.Fatalf("writer: %+v", out)
	}
	call(h.Apply, permission.SLAWrite.String())
	call(h.Apply, permission.SLAWrite.String())
	if out := call(h.Get, permission.SLAWrite.String()); out.Pending || out.Impact != nil {
		t.Fatalf("after apply: %+v", out)
	}
	for _, got := range svc.tenants {
		if got != tenant {
			t.Fatalf("asked for another organization: %s", got)
		}
	}
}
