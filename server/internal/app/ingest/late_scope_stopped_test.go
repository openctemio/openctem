package ingest

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// A job taken back because of an exclusion has the excluded target removed
// from its targets. A sensor that ran it and reports late still has that
// target's results taken as the job's own, so the out-of-scope rule applies
// to them instead of holding them as off target.
func TestLateBinding_KeepsTargetsStoppedByExclusion(t *testing.T) {
	h, tenant, me, _, cmd := lateFixture()
	cmd.Payload = json.RawMessage(`{"scanner":"nuclei","targets":["app.example.com"],"scope_stopped_targets":["old.example.com"]}`)
	s := &Service{logger: logger.NewNop(), commands: h}

	b, reason, err := s.lateBinding(context.Background(), lateRep(tenant, me, cmd.ID, 1))
	if err != nil || reason != "" || b == nil {
		t.Fatalf("late binding: %v %q %v", b, reason, err)
	}
	slices.Sort(b.Targets)
	if !slices.Equal(b.Targets, []string{"app.example.com", "old.example.com"}) {
		t.Fatalf("targets = %v", b.Targets)
	}
}
