package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// A pack whose stored files are gone (a database restored without the file
// storage) is "not found" for the sensors that may hold it, not a server
// error: they keep what they have, and the other packs are still served.
func TestSensorContentV2_FilesGoneIsNotFound_DB(t *testing.T) {
	h := newContentHarness(t)
	ctx := context.Background()
	org, other := h.tenant(), h.tenant()
	key := h.sensorKey(org)
	gone := h.upload(org, "1.0.0", words(3, nil))
	kept := h.upload(org, "2.0.0", words(3, map[int]bool{1: true}))
	same := h.upload(other, "1.0.0", words(3, nil)) // the same digest, another organization
	if same.Digest != gone.Digest {
		t.Fatal("the test needs one digest in two organizations")
	}
	if _, err := h.db.ExecContext(ctx, `UPDATE content_pack_blobs SET storage_key = 'gone-' || storage_key WHERE tenant_id = $1 AND digest = $2`,
		org, gone.Digest); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/packs/" + gone.Digest, "/packs/" + gone.Digest + "/index"} {
		if resp, raw := h.get(key, path); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), "content-not-found") {
			t.Fatalf("%s: %d %s, want 404 content-not-found", path, resp.StatusCode, raw)
		}
	}
	if resp, raw := h.get(key, "/packs/"+kept.Digest); resp.StatusCode != http.StatusOK {
		t.Fatalf("a pack whose files are there: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := h.get(h.sensorKey(other), "/packs/"+same.Digest); resp.StatusCode != http.StatusOK {
		t.Fatalf("the other organization's own copy: %d %s", resp.StatusCode, raw)
	}
}
