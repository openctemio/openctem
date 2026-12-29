package importmapping

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	dom "github.com/openctemio/openctem/server/pkg/domain/importmapping"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// dropVersion removes one stored version row, as a partial restore would.
func (r *memRepo) dropVersion(id shared.ID, version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.versions[id][:0]
	for _, v := range r.versions[id] {
		if v.Version != version {
			kept = append(kept, v)
		}
	}
	r.versions[id] = kept
}

// A missing latest version row does not hide the mapping: the detail falls
// back to the newest stored version and says the latest is missing, and a
// new version can still be saved.
func TestGetWithMissingLatestVersion(t *testing.T) {
	ctx := context.Background()
	repo := newMemRepo()
	svc := NewService(repo)
	tid := shared.NewID()
	m, _, err := svc.Create(ctx, CreateInput{TenantID: tid, Name: "legacy-vm", Document: json.RawMessage(csvDoc)})
	if err != nil {
		t.Fatal(err)
	}
	cosmetic := strings.Replace(csvDoc, `"description": "/note"`, `"description": "/notes"`, 1)
	if _, _, err := svc.AddVersion(ctx, AddVersionInput{TenantID: tid, ID: m.ID, Document: json.RawMessage(cosmetic)}); err != nil {
		t.Fatal(err)
	}
	repo.dropVersion(m.ID, 2)

	d, err := svc.Get(ctx, tid, m.ID, 0)
	if err != nil {
		t.Fatalf("detail with a missing latest version: %v", err)
	}
	if !d.LatestMissing || d.Version == nil || d.Version.Version != 1 || len(d.Versions) != 1 {
		t.Fatalf("want fallback to v1 flagged, got %+v", d)
	}
	// A version asked for by number stays not found.
	if _, err := svc.Get(ctx, tid, m.ID, 2); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("explicit missing version: %v", err)
	}
	// Saving continues the numbering; with nothing to compare with it is an
	// identity change to confirm.
	if _, _, err := svc.AddVersion(ctx, AddVersionInput{TenantID: tid, ID: m.ID, Document: json.RawMessage(cosmetic)}); !errors.Is(err, dom.ErrIdentityChangeUnconfirmed) {
		t.Fatalf("unconfirmed save after a missing latest: %v", err)
	}
	_, v3, err := svc.AddVersion(ctx, AddVersionInput{TenantID: tid, ID: m.ID, Document: json.RawMessage(cosmetic), ConfirmIdentityChange: true})
	if err != nil || v3.Version != 3 {
		t.Fatalf("confirmed save after a missing latest: %+v %v", v3, err)
	}
	if d, err = svc.Get(ctx, tid, m.ID, 0); err != nil || d.LatestMissing || d.Version.Version != 3 {
		t.Fatalf("after repair: %+v %v", d, err)
	}

	// No stored version at all: the mapping is still returned, flagged.
	repo.dropVersion(m.ID, 1)
	repo.dropVersion(m.ID, 3)
	if d, err = svc.Get(ctx, tid, m.ID, 0); err != nil || !d.LatestMissing || d.Version != nil || d.Mapping == nil {
		t.Fatalf("no versions: %+v %v", d, err)
	}
}
