package findingimport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// The worker has no request any more: an upload sent with a key gets the
// key's label back from the accepted record; a person's upload gets none.
func TestWithUploadLabel(t *testing.T) {
	tenant, owner, key := shared.NewID(), shared.NewID(), shared.NewID()
	l, ok := vialabel.From(withUploadLabel(context.Background(), tenant,
		Caller{UserID: owner.String(), APIKey: true, KeyRef: key.String(), KeyLabel: "nightly import"}))
	if !ok || l.Kind != vialabel.KindAPIKey || l.TenantID != tenant || l.Ref != key.String() || l.Name != "nightly import" ||
		l.PersonID == nil || *l.PersonID != owner {
		t.Errorf("label of a key's upload: %+v, %v", l, ok)
	}
	if l, ok := vialabel.From(withUploadLabel(context.Background(), tenant, Caller{KeyRef: key.String(), KeyLabel: "service"})); !ok || l.PersonID != nil {
		t.Errorf("label of a key without an owner: %+v, %v", l, ok)
	}
	if l, ok := vialabel.From(withUploadLabel(context.Background(), tenant, Caller{UserID: owner.String()})); ok {
		t.Errorf("a person's upload is labeled: %+v", l)
	}
}

// A job stored by an earlier version is read by this one and the other way
// round: the names in the stored job stay.
func TestCaller_StoredNames(t *testing.T) {
	b, err := json.Marshal(Caller{KeyRef: "id-1", KeyLabel: "nightly import"})
	if err != nil || !strings.Contains(string(b), `"api_key_id":"id-1"`) || !strings.Contains(string(b), `"api_key_name":"nightly import"`) {
		t.Errorf("%s, %v", b, err)
	}
}
