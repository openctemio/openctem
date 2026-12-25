package pagemon

import (
	"context"
	"fmt"
	"strings"
	"testing"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/pagemon"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type exposureCapture struct{ events []*exposuredom.ExposureEvent }

func (c *exposureCapture) BulkUpsert(_ context.Context, events []*exposuredom.ExposureEvent) error {
	c.events = append(c.events, events...)
	return nil
}

// The address of a script comes from the page; a secret in it does not go out
// with the exposure.
func TestAlert_ScriptAddressWithoutSecret(t *testing.T) {
	const host = "cdn.example.test"
	got := &exposureCapture{}
	s := NewService(nil, nil, nil)
	s.exposures = got
	s.alert(context.Background(), shared.NewID(), pagemon.Watch{ID: shared.NewID(), AssetID: shared.NewID(), URL: "https://app.example.test/"},
		pagemon.Snapshot{Scripts: []pagemon.ScriptRef{{Host: host, Src: "https://" + host + "/a.js?access_token=Kettle7Quarry&v=2"}}},
		pagemon.Diff{NewThirdPartyHosts: []string{host}})
	if len(got.events) != 1 {
		t.Fatalf("%d exposures", len(got.events))
	}
	text := fmt.Sprint(got.events[0].Title(), got.events[0].Details())
	if strings.Contains(text, "Kettle7") || !strings.Contains(text, host+"/a.js?access_token=") || !strings.Contains(text, "&v=2") {
		t.Errorf("exposure: %s", text)
	}
}
