package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The query behind the answer rule runs on the schema as migrated. When it
// fails nothing closes, which looks like a rule that keeps findings open.
func TestSplitByAnswer_RunsOnTheMigratedSchema_DB(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	in := []coverageCandidate{
		{id: shared.NewID(), rule: "web", template: "http/a.yaml"},
		{id: shared.NewID(), rule: "port", template: "network/a.yaml"},
	}
	confined := func(on bool) {
		caps := "{}"
		if on {
			caps = "{" + sensor.CapabilityNetConfined + "}"
		}
		f.exec(t, `UPDATE sensors SET reported_capabilities = $2::text[] WHERE id = $1`, f.sensor, caps)
	}
	for name, c := range map[string]struct {
		set      func(cmd shared.ID)
		answered int
		notSent  int
	}{
		"a sensor that sends every check": {func(shared.ID) { confined(false) }, 2, 0},
		"a confined sensor":               {func(shared.ID) { confined(true) }, 1, 1},
		"a sensor that is gone": {func(cmd shared.ID) {
			confined(false)
			f.exec(t, `UPDATE commands SET sensor_id = NULL WHERE id = $1`, cmd)
		}, 1, 1},
		"a run log with a list": {func(cmd shared.ID) {
			confined(true)
			f.exec(t, `UPDATE commands SET result = '{"metadata":{"run_log":{"checks":["port"],"checks_not_run":[{"check":"web"}],"checks_not_run_total":1}}}' WHERE id = $1`, cmd)
		}, 1, 1},
	} {
		cmd, _ := f.run(t, f.scan, "completed", f.host)
		c.set(cmd)
		kept := map[string][]shared.ID{}
		answered, err := repo.splitByAnswer(ctx, f.tenant, ingestreport.CoverageQuery{CommandID: cmd, ToolName: "nuclei"}, in, kept)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(answered) != c.answered || len(kept[keptCheckNotSent]) != c.notSent {
			t.Errorf("%s: %d answered, kept %v; want %d and %d not sent", name, len(answered), kept, c.answered, c.notSent)
		}
	}
}

// A sensor that lists what got no answer also lists what ran: a web check in
// neither list was not answered, whether the sensor is confined or not. A
// check of another kind keeps the earlier rule.
func TestSplitByAnswer_AWebCheckInNeitherListIsNotAnswered_DB(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	in := []coverageCandidate{
		{id: shared.NewID(), rule: "web-ran", template: "http/a.yaml"},
		{id: shared.NewID(), rule: "web-absent", template: "http/b.yaml"},
		{id: shared.NewID(), rule: "port", template: "network/a.yaml"},
	}
	f.exec(t, `UPDATE sensors SET reported_capabilities = '{}' WHERE id = $1`, f.sensor)
	cmd, _ := f.run(t, f.scan, "completed", f.host)
	f.exec(t, `UPDATE commands SET result = '{"metadata":{"run_log":{"checks":["web-ran"],"checks_not_run":[]}}}' WHERE id = $1`, cmd)
	kept := map[string][]shared.ID{}
	answered, err := repo.splitByAnswer(ctx, f.tenant, ingestreport.CoverageQuery{CommandID: cmd, ToolName: "nuclei"}, in, kept)
	if err != nil {
		t.Fatal(err)
	}
	if len(answered) != 2 || len(kept["checks_unknown"]) != 1 || kept["checks_unknown"][0] != in[1].id {
		t.Errorf("answered %d, kept %v; want the absent web check kept", len(answered), kept)
	}
}
