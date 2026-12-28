package validation

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A probe and a retest carry the one value their check saw.
func TestCommandDispatcher_TargetIsOneValue(t *testing.T) {
	const want = "https://app.example.com/a%2Cb"
	cc := &fakeCommandCreator{}
	d := NewCommandDispatcher(cc, allowAllGate{}, logger.NewNop())
	target := func(address string) Target {
		return Target{AssetID: shared.NewID(), Type: "website", Address: address}
	}
	probe := func(address string) error {
		_, err := d.Dispatch(context.Background(), ValidationJob{JobID: shared.NewID(), TenantID: shared.NewID(), FindingID: shared.NewID(),
			ExecutorKind: KindSafeCheck, Target: target(address), TimeoutSeconds: 60})
		return err
	}
	retest := func(address string) error {
		_, err := d.DispatchToolRetest(context.Background(), ToolRetestJob{TenantID: shared.NewID(), FindingID: shared.NewID(),
			RetestID: shared.NewID(), Tool: "nuclei", Target: target(address), RuleID: "r1", TimeoutSeconds: 60})
		return err
	}
	if err := probe("https://app.example.com/a,b"); err != nil {
		t.Fatal(err)
	}
	var v ValidateCommandPayload
	if err := json.Unmarshal(cc.created.Payload, &v); err != nil || v.Target.Address != want {
		t.Errorf("probe of %q, %v", v.Target.Address, err)
	}
	if err := retest("https://app.example.com/a,b"); err != nil {
		t.Fatal(err)
	}
	var r RetestCommandPayload
	if err := json.Unmarshal(cc.created.Payload, &r); err != nil || len(r.Targets) != 1 || r.Targets[0] != want || r.Items[0].Target != want {
		t.Errorf("retest of %q, %v", r.Targets, err)
	}
	for _, bad := range []string{"app.example.com:443,198.51.100.7", "https://app.example.com,198.51.100.7/", "app.example.com 198.51.100.7"} {
		cc.created = nil
		if err := probe(bad); !errors.Is(err, ErrTargetRefused) || cc.created != nil {
			t.Errorf("probe %q: %v", bad, err)
		}
		if err := retest(bad); !errors.Is(err, ErrTargetRefused) || cc.created != nil {
			t.Errorf("retest %q: %v", bad, err)
		}
	}
}
