package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// list_sensors says about a sensor what the Sensors page says: the display
// state, its one reason with the fix, and the zones it scans.
func TestListSensorsTool_SaysWhatThePageSays(t *testing.T) {
	run := func(zonesErr error) (string, []string) {
		var read []string
		tool := listSensorsTool(func(_ context.Context, target string) (json.RawMessage, error) {
			read = append(read, target)
			if strings.HasPrefix(target, "/api/v1/scan-zones") {
				if zonesErr != nil {
					return nil, zonesErr
				}
				return json.RawMessage(`{"data":[{"name":"Hanoi","ranges":["10.1.0.0/16"],"sensor_ids":["s1"]},
					{"name":"Recovery","ranges":["10.9.0.0/16"],"sensor_ids":["other"]}]}`), nil
			}
			return json.RawMessage(`{"total":2,"items":[
				{"id":"s1","name":"ha-noi-01","state":"offline","display_state":"offline","top_reason":"key_expired",
				 "health_reasons":[{"code":"key_expired","severity":"critical","message":"Rotate the key."}],"api_key_prefix":"octs_x"},
				{"id":"s2","name":"ha-noi-02","state":"online","display_state":"working","top_reason":""}]}`), nil
		})
		res, err := tool(context.Background(), "", json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		return string(out), read
	}

	out, read := run(nil)
	for _, want := range []string{`"display_state":"offline"`, `"top_reason":"key_expired"`, `"state":"offline"`,
		"Rotate the key.", `"zones":[{"name":"Hanoi","ranges":["10.1.0.0/16"]}]`, `"display_state":"working"`} {
		if !strings.Contains(out, want) {
			t.Errorf("answer lacks %s: %s", want, out)
		}
	}
	for _, never := range []string{"api_key_prefix", "Recovery"} {
		if strings.Contains(out, never) {
			t.Errorf("answer holds %s: %s", never, out)
		}
	}
	// One read for the list and one for the zones, however many sensors.
	if len(read) != 2 {
		t.Errorf("reads = %v, want 2", read)
	}

	// A person who may not see scan zones still gets the sensors, without them.
	out, _ = run(shared.ErrForbidden)
	if !strings.Contains(out, "ha-noi-01") || strings.Contains(out, "zones") {
		t.Errorf("without the zone right: %s", out)
	}
}
