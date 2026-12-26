package routes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	evidenceapp "github.com/openctemio/openctem/server/internal/app/evidence"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const evPIN = "4711"

// pinItem is an exchange whose only secret is a short one, with the hash a
// tool takes of it.
func pinItem(pin string) evidencedom.Item {
	sum := sha256.Sum256([]byte("GET /door\nX-Api-Key: " + pin))
	return evidencedom.Item{
		Kind: evidencedom.KindHTTPExchange, ContentSHA256: "sha256:" + hex.EncodeToString(sum[:]),
		HTTP: &evidencedom.HTTP{Request: &evidencedom.HTTPRequest{Method: "GET", URL: "https://a1.example.com/door",
			Headers: []evidencedom.Header{{Name: "X-Api-Key", Value: pin}}}},
	}
}

// earlierHash is the plain hash earlier versions stored for an item.
func earlierHash(t *testing.T, it evidencedom.Item) string {
	t.Helper()
	n, ok := evidencedom.Normalize(it)
	if !ok {
		t.Fatal("item not usable")
	}
	n.ContentSHA256 = ""
	return evidencedom.Hash(n)
}

func (h *evHarness) storePIN(svc *evidenceapp.Service, tenant, finding shared.ID) {
	svc.StoreDetections(context.Background(), tenant, []evidenceapp.Detection{
		{Fingerprint: finding.String(), Items: []evidencedom.Item{pinItem(evPIN)}},
	})
}

// makeEarlier turns a finding's record into what an earlier version stored.
func (h *evHarness) makeEarlier(finding shared.ID) {
	h.exec(`UPDATE finding_evidence SET content_sha256 = $2,
		content = jsonb_set(content::jsonb, '{content_sha256}', to_jsonb($3::text)) WHERE finding_id = $1`,
		finding.String(), earlierHash(h.t, pinItem(evPIN)), pinItem(evPIN).ContentSHA256)
}

func (h *evHarness) findPIN(body string) string {
	for i := range 10000 {
		pin := fmt.Sprintf("%04d", i)
		it := pinItem(pin)
		for _, sum := range []string{it.ContentSHA256, earlierHash(h.t, it)} {
			if strings.Contains(body, strings.TrimPrefix(sum, "sha256:")) {
				return pin
			}
		}
	}
	return ""
}

// A reader who may not reveal a value gets nothing in the answer that tells a
// right guess from a wrong one, for new records and for those of an earlier
// version.
func TestEvidenceItems_NoHashOfAMaskedValue(t *testing.T) {
	h := newEvidenceAuthzHarness(t)
	h.storePIN(h.svc, h.tenantA, h.findingA1)
	for _, stored := range []string{"now", "by an earlier version"} {
		if stored != "now" {
			h.makeEarlier(h.findingA1)
		}
		r, out := h.list(h.reader, h.findingA1)
		if len(out.Data) != 1 || len(out.Data[0].Revealable) != 1 {
			t.Fatalf("stored %s: want one record with one masked value, got %s", stored, r.body)
		}
		if pin := h.findPIN(r.body); pin != "" {
			t.Errorf("stored %s: the answer confirms the masked value %s", stored, pin)
		}
		d := out.Data[0]
		if len(d.ContentSHA256) != len("sha256:")+64 {
			t.Errorf("stored %s: content_sha256 = %q, want a sha256", stored, d.ContentSHA256)
		}
		d.Item.ContentSHA256 = ""
		if want := evidencedom.Hash(d.Item); d.ContentSHA256 != want {
			t.Errorf("stored %s: content_sha256 is not the hash of the item in the answer", stored)
		}
	}
}

// The same proof is recognized whatever version or key stored it.
func TestEvidenceItems_EqualProofIsKeptOnceAcrossVersionsAndKeys(t *testing.T) {
	h := newEvidenceAuthzHarness(t)
	oldKey, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := crypto.NewCipher([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	rotated := evidenceapp.NewService(postgres.NewFindingEvidenceRepository(&postgres.DB{DB: h.db}),
		crypto.NewKeyRing(newKey, oldKey), nil, nil, nil, logger.NewNop())
	once := func(what string, version int64) {
		t.Helper()
		if n := h.count(`SELECT count(*) FROM finding_evidence WHERE finding_id = $1`, h.findingA1.String()); n != 1 {
			t.Errorf("%s: %d records, want 1", what, n)
		}
		if _, out := h.list(h.reader, h.findingA1); out.EvidenceVersion != version {
			t.Errorf("%s: evidence version %d, want %d", what, out.EvidenceVersion, version)
		}
	}
	h.storePIN(h.svc, h.tenantA, h.findingA1)
	_, first := h.list(h.reader, h.findingA1)
	h.storePIN(rotated, h.tenantA, h.findingA1)
	once("after a key change", first.EvidenceVersion)
	h.makeEarlier(h.findingA1)
	_, first = h.list(h.reader, h.findingA1)
	h.storePIN(h.svc, h.tenantA, h.findingA1)
	once("stored by an earlier version", first.EvidenceVersion)
	h.storePIN(rotated, h.tenantA, h.findingA1)
	once("earlier version and key change", first.EvidenceVersion)

	// Another value is another proof.
	h.svc.StoreDetections(context.Background(), h.tenantA, []evidenceapp.Detection{
		{Fingerprint: h.findingA1.String(), Items: []evidencedom.Item{pinItem("4712")}},
	})
	if n := h.count(`SELECT count(*) FROM finding_evidence WHERE finding_id = $1`, h.findingA1.String()); n != 2 {
		t.Errorf("another value: %d records, want 2", n)
	}
}

func TestEvidenceItems_EqualTypedInProofIsKeptOnceAcrossVersions(t *testing.T) {
	h := newEvidenceAuthzHarness(t)
	entry := []map[string]any{{"method": "GET", "url": "https://a1.example.com/door", "request_headers": map[string]any{"X-Api-Key": evPIN}}}
	it, ok := evidencedom.FromRequestResponse(entry[0])
	if !ok {
		t.Fatal("entry not usable")
	}
	store := func() int {
		n, err := h.svc.StoreManual(context.Background(), h.tenantA, h.findingA1, entry, evidenceapp.Meta{})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := store(); n != 1 {
		t.Fatalf("stored %d, want 1", n)
	}
	if n := store(); n != 0 {
		t.Errorf("again: stored %d, want 0", n)
	}
	h.exec(`UPDATE finding_evidence SET content_sha256 = $2 WHERE finding_id = $1`, h.findingA1.String(), earlierHash(t, it))
	if n := store(); n != 0 {
		t.Errorf("stored by an earlier version: stored %d, want 0", n)
	}
}

func TestEvidenceItems_StoredHashDiffersPerOrganization(t *testing.T) {
	h := newEvidenceAuthzHarness(t)
	h.storePIN(h.svc, h.tenantA, h.findingA1)
	h.storePIN(h.svc, h.tenantB, h.findingB)
	if n := h.count(`SELECT count(DISTINCT content_sha256) FROM finding_evidence WHERE finding_id IN ($1, $2)`,
		h.findingA1.String(), h.findingB.String()); n != 2 {
		t.Errorf("%d different stored values for two organizations, want 2", n)
	}
	plain := strings.TrimPrefix(earlierHash(t, pinItem(evPIN)), "sha256:")
	if n := h.count(`SELECT count(*) FROM finding_evidence WHERE finding_id IN ($1, $2) AND (content_sha256 LIKE '%' || $3 || '%' OR content::text LIKE '%' || $3 || '%'
		OR content::text LIKE '%' || $4 || '%')`, h.findingA1.String(), h.findingB.String(), plain,
		strings.TrimPrefix(pinItem(evPIN).ContentSHA256, "sha256:")); n != 0 {
		t.Errorf("%d records hold a plain hash of the unmasked item", n)
	}
}
