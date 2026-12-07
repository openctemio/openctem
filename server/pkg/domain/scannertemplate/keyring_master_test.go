package scannertemplate

import (
	"bytes"
	"testing"
)

// Setting APP_TEMPLATE_SIGNING_KEY to MasterFromEncryptionKey(key) keeps
// the organization keys operators copied while the variable was unset.
func TestMasterFromEncryptionKey_KeepsTemplateKeys(t *testing.T) {
	enc := bytes.Repeat([]byte{0x24}, 32)
	derived, err := NewKeyringFromEncryptionKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	master, err := MasterFromEncryptionKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	set, err := NewKeyring(master)
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "11111111-1111-7111-8111-111111111111"
	a, aid, _ := derived.PublicKey(tenant)
	b, bid, _ := set.PublicKey(tenant)
	if !a.Equal(b) || aid != bid {
		t.Error("organization template key differs")
	}
}
