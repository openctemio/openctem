package tenantai

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeMark struct {
	m     tenant.AIInternalModel
	err   error
	asked int
}

func (f *fakeMark) InternalModel(context.Context) (tenant.AIInternalModel, error) {
	f.asked++
	return f.m, f.err
}

// docs/specs/ai-internal-platform-model.md, R7: a mark that cannot be read is
// no mark, and an organization that does not use the platform's model never has one.
func TestWithInternalModel_UnreadableMeansMasked(t *testing.T) {
	_, _, settings, tid, _, _ := realDataFixture(t, tenant.AISettings{Mode: tenant.AIModePlatform})
	src := &fakeMark{m: tenant.AIInternalModel{Mark: "m1", RunBy: "Example IT"}}
	get := func() tenant.AIConnection {
		t.Helper()
		s, err := WithInternalModel(settings, src, logger.NewNop()).Get(context.Background(), tid, tenant.AISettings{})
		if err != nil {
			t.Fatal(err)
		}
		return s.Connection()
	}
	if c := get(); c.Mark != "m1" || !c.MayHaveRealData() {
		t.Fatalf("marked: %+v", c)
	}
	src.err = errors.New("database is down")
	if c := get(); c.Mark != "" || c.MayHaveRealData() {
		t.Errorf("unreadable: %+v, want masked", c)
	}
	src.err, src.asked = nil, 0
	settings.rows[tid] = ownModel()
	if c := get(); c.Mark != "" || src.asked != 0 {
		t.Errorf("own provider or AI off: %+v, asked %d times", c, src.asked)
	}
}
