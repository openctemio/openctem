package contentpack

import (
	"bytes"
	"testing"
)

// Setting APP_CONTENT_SIGNING_KEY to MasterFromEncryptionKey(key) keeps
// every key sensors pinned while the variable was unset: the platform key
// and each organization's key.
func TestMasterFromEncryptionKey_KeepsPinnedKeys(t *testing.T) {
	enc := bytes.Repeat([]byte{0x42}, 32)
	derived, err := NewSignerFromEncryptionKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	master, err := MasterFromEncryptionKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	set, err := NewSigner(master)
	if err != nil {
		t.Fatal(err)
	}
	a, aid, _ := derived.PlatformPublicKey()
	b, bid, _ := set.PlatformPublicKey()
	if !a.Equal(b) || aid != bid {
		t.Error("platform content key differs")
	}
	const tenant = "11111111-1111-7111-8111-111111111111"
	ta, _, _ := derived.PublicKey(tenant)
	tb, _, _ := set.PublicKey(tenant)
	if !ta.Equal(tb) {
		t.Error("organization content key differs")
	}
	if _, err := MasterFromEncryptionKey(enc[:16]); err == nil {
		t.Error("a short key must be refused")
	}
}
