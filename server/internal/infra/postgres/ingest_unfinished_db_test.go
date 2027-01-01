package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The one query for many waiting runs reads each source in its own tenant.
func TestUnfinishedUploadsStayInTheirOrganization(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	a, b := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	repo := NewIngestJobRepository(&DB{DB: db})
	ref := shared.NewID().String()
	job := ingestjob.NewUploadJob(shared.NewID(), a, ingestjob.KindCIResults, ref, "t", shared.NewID().String(), nil, []byte("d"))
	if _, _, err := repo.EnqueueUpload(ctx, job); err != nil {
		t.Fatal(err)
	}
	keyA := ingestjob.SourceKey{TenantID: a, SourceRef: ref}
	got, err := repo.Unfinished(ctx, ingestjob.KindCIResults, []ingestjob.SourceKey{keyA, {TenantID: b, SourceRef: ref}})
	if err != nil || len(got) != 1 || got[0].Source != keyA || got[0].ID != job.ID() {
		t.Fatalf("got %+v, %v", got, err)
	}
	got, err = repo.Unfinished(ctx, ingestjob.KindCIResults, []ingestjob.SourceKey{{TenantID: b, SourceRef: ref}})
	if err != nil || len(got) != 0 {
		t.Fatalf("another organization sees %+v, %v", got, err)
	}
}
