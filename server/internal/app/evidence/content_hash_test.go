package evidence

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type keepRepo struct {
	Repository
	recs []evidencedom.NewRecord
}

func (r *keepRepo) CountSince(context.Context, shared.ID, time.Time) (int, error) { return 0, nil }

func (r *keepRepo) InsertForFinding(_ context.Context, _, _ shared.ID, recs []evidencedom.NewRecord) error {
	r.recs = append(r.recs, recs...)
	return nil
}

func (r *keepRepo) InsertForFingerprints(_ context.Context, _ shared.ID, by map[string][]evidencedom.NewRecord) (int, error) {
	for _, recs := range by {
		r.recs = append(r.recs, recs...)
	}
	return len(by), nil
}

const (
	// Short enough to guess. The letters keep it from turning up by chance in
	// the time or a hash of the record: four digits alone once did.
	hashedPIN = "pin-zq-4711"
	toolHash  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func pinText(pin string) evidencedom.Item {
	return evidencedom.Item{Kind: evidencedom.KindRawText, Text: "api_key=" + pin + "\n", ContentSHA256: "sha256:" + toolHash}
}

// No record holds a hash that a guess of the masked value can be tried on,
// with a key and without one, from a scan and from a retest.
func TestPrepare_StoresNoPlainHashOfAMaskedValue(t *testing.T) {
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	norm, _ := evidencedom.Normalize(pinText(hashedPIN))
	norm.ContentSHA256 = ""
	plain := strings.TrimPrefix(evidencedom.Hash(norm), "sha256:")
	for name, enc := range map[string]crypto.Encryptor{
		"key": cipher, "changed key": crypto.NewKeyRing(cipher, cipher), "development": crypto.NewNoOpEncryptor(), "none": nil,
	} {
		repo := &keepRepo{}
		s := NewService(repo, enc, nil, nil, nil, logger.NewNop())
		s.StoreRetest(context.Background(), shared.NewID(), shared.NewID(), shared.NewID(), []evidencedom.Item{pinText(hashedPIN)}, Meta{})
		s.StoreDetections(context.Background(), shared.NewID(), []Detection{{Fingerprint: "f", Items: []evidencedom.Item{pinText(hashedPIN)}}})
		if len(repo.recs) != 2 {
			t.Fatalf("%s: %d records, want 2", name, len(repo.recs))
		}
		for _, nr := range repo.recs {
			content, err := json.Marshal(nr.Record.Item)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(content), hashedPIN) {
				t.Fatalf("%s: the value is not masked: %s", name, content)
			}
			stored := nr.Record.ContentSHA256 + string(content)
			if strings.Contains(stored, plain) || strings.Contains(stored, toolHash) {
				t.Errorf("%s, %s: a plain hash of the unmasked item is stored", name, nr.Record.Origin)
			}
			if nr.Record.ContentSHA256 == "" {
				t.Errorf("%s: no hash to recognize the item by", name)
			}
		}
	}
}

// An unknown kind keeps the whole JSON of the tool as text, but not the hash
// the tool took before anything was masked.
func TestDecode_UnknownKindKeepsNoToolHash(t *testing.T) {
	it, ok := evidencedom.Decode(json.RawMessage(`{"kind":"door_log","content_sha256":"sha256:` + toolHash + `","entry":"api_key=` + hashedPIN + `"}`))
	if !ok || !strings.Contains(it.Text, "entry") {
		t.Fatalf("not decoded: %+v", it)
	}
	if strings.Contains(it.Text, toolHash) {
		t.Errorf("the tool's hash is in the text: %s", it.Text)
	}
}
