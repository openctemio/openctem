package exposure

import (
	"fmt"
	"strings"
	"testing"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What leaves the register for people who may not see leaked accounts (a
// channel, an e-mail) names no account.
func TestExposureNotice_NamesNoAccount(t *testing.T) {
	const planted = "planted-leak@example.com"
	mk := func(typ exposuredom.EventType) *exposuredom.ExposureEvent {
		e, err := exposuredom.NewExposureEvent(shared.NewID(), typ, exposuredom.SeverityHigh, planted, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		e.UpdateDescription("found for " + planted)
		return e
	}
	leak := mk(exposuredom.EventTypeCredentialLeaked)
	n := exposureNotice(leak)
	if s := fmt.Sprintf("%+v", n); strings.Contains(s, planted) {
		t.Fatalf("the message names the account: %s", s)
	}
	if n.Title != "New high Exposure: Leaked credential" || !strings.Contains(n.URL, leak.ID().String()) {
		t.Fatalf("message = %+v", n)
	}
	if n := exposureNotice(mk(exposuredom.EventTypePortOpen)); !strings.Contains(n.Title, planted) || n.Body == "" {
		t.Fatalf("another kind lost its text: %+v", n)
	}
}
