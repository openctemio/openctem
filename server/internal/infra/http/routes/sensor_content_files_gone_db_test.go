package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A pack whose stored files are gone (a database restored without the file
// storage) is "not found" for the sensors that may hold it, not a server
// error: they keep what they have, and the other packs are still served.
// The platform administrator's count sees it until the files are back.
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

	missing := func(tenantID string) (since *time.Time) {
		if err := h.db.QueryRowContext(ctx, `SELECT missing_since FROM content_pack_blobs WHERE tenant_id = $1 AND digest = $2`,
			tenantID, gone.Digest).Scan(&since); err != nil {
			t.Fatal(err)
		}
		return since
	}
	if missing(org) == nil || missing(other) != nil {
		t.Fatalf("recorded as missing: %v and %v, want only the first organization's", missing(org), missing(other))
	}
	if n, err := h.platform.MissingFiles(ctx); err != nil || n < 1 {
		t.Fatalf("the administrator's count: %d %v, want at least 1", n, err)
	}

	// Uploading the same content again puts the files back.
	h.upload(org, "3.0.0", words(3, nil))
	if missing(org) != nil {
		t.Fatal("still recorded as missing after the upload")
	}
	if resp, raw := h.get(key, "/packs/"+gone.Digest); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the upload: %d %s", resp.StatusCode, raw)
	}
}
