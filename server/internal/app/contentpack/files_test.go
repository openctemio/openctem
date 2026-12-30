package contentpack

import (
	"bytes"
	"context"
	"errors"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	dom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func uploadWords(t *testing.T, svc *Service, version string) *dom.Pack {
	t.Helper()
	p, err := svc.Upload(context.Background(), UploadInput{TenantID: tenantA, Name: "words", Version: version, Kind: dom.KindWordlist,
		Archive: tarOf(t, map[string]string{"w.txt": "admin\nlogin\n"})}, auditapp.AuditContext{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A pack whose stored archive is gone is not found and recorded; the same
// content uploaded again puts the archive back for every pack that uses it.
func TestArchiveOfLostFilesIsNotFound(t *testing.T) {
	svc, repo, store, _ := newTestService(t)
	ctx := context.Background()
	p := uploadWords(t, svc, "1")
	clear(store.objects)

	if _, _, err := svc.Archive(ctx, tenantA, p.ID.String()); !errors.Is(err, dom.ErrFilesMissing) || !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("lost files: %v, want not found", err)
	}
	b, _ := repo.GetBlob(ctx, p.TenantID, p.Digest)
	if b.MissingSince == nil {
		t.Fatal("the loss is not recorded")
	}
	uploadWords(t, svc, "2")
	if _, _, err := svc.Archive(ctx, tenantA, p.ID.String()); err != nil {
		t.Fatalf("after the same content was uploaded again: %v", err)
	}
	if b, _ = repo.GetBlob(ctx, p.TenantID, p.Digest); b.MissingSince != nil {
		t.Fatal("still recorded as missing")
	}
}

// A storage that does not answer is not a lost file: the request fails and
// nothing is recorded.
func TestStorageThatDoesNotAnswerIsNotALostFile(t *testing.T) {
	svc, repo, store, _ := newTestService(t)
	ctx := context.Background()
	p := uploadWords(t, svc, "1")
	store.down = errors.New("connection refused")
	if _, _, err := svc.Archive(ctx, tenantA, p.ID.String()); err == nil || errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("storage down: %v, want an error that is not not-found", err)
	}
	if b, _ := repo.GetBlob(ctx, p.TenantID, p.Digest); b.MissingSince != nil {
		t.Fatal("a storage that is down was recorded as a lost file")
	}
}

// The administrator's count follows the storage: a lost archive counts, an
// answerless storage changes nothing, and files put back stop counting.
func TestMissingFilesFollowTheStorage(t *testing.T) {
	svc, _, store := newPlatformService(t)
	ctx := context.Background()
	p, err := svc.Upload(ctx, PlatformInput{Name: "nuclei-templates", Version: "1", Kind: dom.KindNucleiTemplates},
		bytes.NewReader(tarBytes(t, map[string]string{"http/banner.yaml": passiveTemplate})))
	if err != nil {
		t.Fatal(err)
	}
	count := func(want int64, why string) {
		t.Helper()
		if n, err := svc.MissingFiles(ctx); err != nil || n != want {
			t.Fatalf("%s: %d %v, want %d", why, n, err, want)
		}
	}
	count(0, "all there")
	kept := map[string][]byte{}
	for k, v := range store.objects {
		kept[k] = v
	}
	clear(store.objects)
	if _, _, err := svc.Archive(ctx, p.ID.String()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("lost files: %v, want not found", err)
	}
	count(1, "lost")
	store.down = errors.New("connection refused")
	count(1, "storage does not answer")
	store.down = nil
	store.objects = kept
	count(0, "put back")
	if _, _, err := svc.Archive(ctx, p.ID.String()); err != nil {
		t.Fatal(err)
	}
}
