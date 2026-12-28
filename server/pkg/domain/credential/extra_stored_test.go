package credential

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func protector(t *testing.T, letter string) *SecretProtector {
	t.Helper()
	key := []byte(strings.Repeat(letter, 32))
	enc, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return NewSecretProtector(enc, key)
}

// Fields stored readable by an older version are encrypted: nothing is lost,
// harmless ones stay readable, and a second run finds nothing to do.
func TestSealStoredExtra(t *testing.T) {
	p, tenant := protector(t, "k"), shared.NewID()
	details := map[string]any{
		"credential_type": "password", "extra_country": "VN", "extra_pass": "planted-1",
		"extra_card": json.Number("9007199254740993"), "extra_nested": map[string]any{"pw": "planted-2"},
		"extra_enc":   "planted-3", // a field of an old import that was called "enc"
		"extra_shown": RedactedValue,
	}
	if done, err := p.SealStoredExtra(tenant, details); err != nil || !done {
		t.Fatalf("done %v, %v", done, err)
	}
	raw, _ := json.Marshal(details)
	if strings.Contains(string(raw), "planted") || strings.Contains(string(raw), "9007199254740993") {
		t.Fatalf("a value is still readable: %s", raw)
	}
	if details["extra_country"] != "VN" || details["credential_type"] != "password" {
		t.Fatalf("a harmless field changed: %s", raw)
	}
	extra, err := p.OpenExtra(details)
	if err != nil || extra["pass"] != "planted-1" || extra["enc"] != "planted-3" || extra["card"] != json.Number("9007199254740993") {
		t.Fatalf("not readable through the key: %v, %v", extra, err)
	}
	if done, err := p.SealStoredExtra(tenant, details); err != nil || done {
		t.Fatalf("a second run changed the row: %v, %v", done, err)
	}
}

// A later import already sealed some fields: its values win, the older
// clear ones are added.
func TestSealStoredExtra_KeepsWhatIsSealedAlready(t *testing.T) {
	p, tenant := protector(t, "k"), shared.NewID()
	details := map[string]any{}
	if _, err := p.SealExtra(tenant, details, map[string]any{"pass": "new", "pin": "1"}, true); err != nil {
		t.Fatal(err)
	}
	details["extra_pass"], details["extra_answer"] = "old", "blue"
	if done, err := p.SealStoredExtra(tenant, details); err != nil || !done {
		t.Fatalf("done %v, %v", done, err)
	}
	extra, err := p.OpenExtra(details)
	if err != nil || extra["pass"] != "new" || extra["pin"] != "1" || extra["answer"] != "blue" {
		t.Fatalf("%v, %v", extra, err)
	}
}

// Without a key, or with sealed fields of another key, the row stays as it is.
func TestSealStoredExtra_ChangesNothingItCannotKeep(t *testing.T) {
	tenant := shared.NewID()
	details := map[string]any{"extra_pass": "planted"}
	if _, err := NewSecretProtector(nil, nil).SealStoredExtra(tenant, details); !errors.Is(err, ErrNoEncryptionKey) || details["extra_pass"] != "planted" {
		t.Fatalf("no key: %v", err)
	}
	if _, err := protector(t, "a").SealExtra(tenant, details, map[string]any{"pin": "1"}, true); err != nil {
		t.Fatal(err)
	}
	details["extra_pass"] = "planted"
	before, _ := json.Marshal(details)
	if _, err := protector(t, "b").SealStoredExtra(tenant, details); !errors.Is(err, ErrSecretUnreadable) {
		t.Fatalf("another key: %v", err)
	}
	if after, _ := json.Marshal(details); string(after) != string(before) {
		t.Fatal("the row changed although its sealed fields cannot be opened")
	}
}
