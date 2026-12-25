package proxypool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	pooldom "github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// pathRepo answers which pool a sensor uses: its own assignment, or the
// organization's default pool.
type pathRepo struct {
	*fakeRepo
	assigned *pooldom.Assignment
	standard *pooldom.Pool
}

func (r *pathRepo) GetAssignment(context.Context, shared.ID, shared.ID) (*pooldom.Assignment, error) {
	return r.assigned, nil
}

func (r *pathRepo) DefaultPool(context.Context, shared.ID) (*pooldom.Pool, error) {
	return r.standard, nil
}

// A job says whether its pool was named for the sensor, apart from which
// targets the pool carries: a host that refuses proxies makes the jobs of a
// named pool wait, and runs direct when it only inherits the default. A
// disabled pool stays a named one. The sensor is never sent this.
func TestJobEgressSaysWhetherThePoolWasNamed(t *testing.T) {
	tenant, sensor := shared.NewID(), shared.NewID()
	pool := &pooldom.Pool{ID: shared.NewID(), TenantID: tenant, Enabled: true,
		Endpoints: []*pooldom.Endpoint{{ID: shared.NewID(), Enabled: true, Scheme: "http", Host: "10.0.0.5", Port: 3128}}}
	off := *pool
	off.Enabled = false
	named := &pooldom.Assignment{Mode: pooldom.ModePool, PoolID: &pool.ID}

	for name, tc := range map[string]struct {
		repo *pathRepo
		want bool
	}{
		"named":           {&pathRepo{fakeRepo: newFakeRepo(), assigned: named}, true},
		"named, disabled": {&pathRepo{fakeRepo: newFakeRepo(), assigned: named}, true},
		"inherited":       {&pathRepo{fakeRepo: newFakeRepo(), standard: pool}, false},
	} {
		stored := pool
		if strings.HasSuffix(name, "disabled") {
			stored = &off
		}
		tc.repo.pools[key(tenant, pool.ID)] = stored
		eg, err := NewService(tc.repo, nil, nil, logger.NewNop()).JobEgress(context.Background(), tenant, sensor)
		if err != nil || eg == nil {
			t.Fatalf("%s: %+v %v", name, eg, err)
		}
		if eg.Assigned != tc.want {
			t.Errorf("%s: Assigned = %v, want %v", name, eg.Assigned, tc.want)
		}
		raw, err := json.Marshal(eg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "assigned") {
			t.Errorf("%s: the sensor's payload changed: %s", name, raw)
		}
	}
}
