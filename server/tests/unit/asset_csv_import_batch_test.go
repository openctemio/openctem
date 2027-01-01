package unit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// batchingAssetRepo counts how an import writes its rows.
type batchingAssetRepo struct {
	*MockAssetRepository
	batches  []int
	single   int
	batchErr error
}

func (r *batchingAssetRepo) Create(context.Context, *assetdom.Asset) error {
	r.single++
	return nil
}

func (r *batchingAssetRepo) CreateNew(_ context.Context, assets []*assetdom.Asset) (map[shared.ID]bool, map[shared.ID]error, error) {
	r.batches = append(r.batches, len(assets))
	if r.batchErr != nil {
		return nil, nil, r.batchErr
	}
	stored := make(map[shared.ID]bool, len(assets))
	for _, a := range assets {
		stored[a.ID()] = true
	}
	return stored, nil, nil
}

func csvHosts(n int) string {
	var b strings.Builder
	b.WriteString("name,type\n")
	for i := range n {
		fmt.Fprintf(&b, "h%05d.example.com,subdomain\n", i)
	}
	return b.String()
}

func TestAssetImport_CSV_WritesInBatches(t *testing.T) {
	repo := &batchingAssetRepo{MockAssetRepository: NewMockAssetRepository()}
	svc := assetapp.NewAssetImportService(repo, logger.NewNop())

	res, err := svc.ImportCSVAssets(context.Background(), serviceTenantID.String(), strings.NewReader(csvHosts(1200)))
	if err != nil {
		t.Fatal(err)
	}
	if res.AssetsCreated != 1200 {
		t.Fatalf("created = %d, want 1200", res.AssetsCreated)
	}
	if repo.single != 0 || len(repo.batches) != 3 {
		t.Fatalf("single writes = %d, batches = %v; want 0 and 3 batches", repo.single, repo.batches)
	}
}

func TestAssetImport_CSV_BrokenUploadWritesNothing(t *testing.T) {
	repo := &batchingAssetRepo{MockAssetRepository: NewMockAssetRepository()}
	svc := assetapp.NewAssetImportService(repo, logger.NewNop())

	cause := errors.New("connection reset")
	upload := io.MultiReader(strings.NewReader(csvHosts(700)), iotest.ErrReader(cause))
	res, err := svc.ImportCSVAssets(context.Background(), serviceTenantID.String(), upload)
	if err == nil {
		t.Fatalf("no error for a broken upload: %+v", res)
	}
	// The handler looks for the cause (a body over the limit), the message
	// does not repeat it.
	if !errors.Is(err, shared.ErrValidation) || !errors.Is(err, cause) || strings.Contains(err.Error(), cause.Error()) {
		t.Fatalf("err = %v, want a validation error that keeps the cause to itself", err)
	}
	if repo.single != 0 || len(repo.batches) != 0 {
		t.Fatalf("wrote %d single and %v batched rows of a broken upload", repo.single, repo.batches)
	}
}

// With the request time almost over, the import stops between batches and says
// that it did not finish.
func TestAssetImport_CSV_StopsBeforeTheRequestDeadline(t *testing.T) {
	repo := &batchingAssetRepo{MockAssetRepository: NewMockAssetRepository()}
	svc := assetapp.NewAssetImportService(repo, logger.NewNop())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	res, err := svc.ImportCSVAssets(ctx, serviceTenantID.String(), strings.NewReader(csvHosts(1200)))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Unfinished || res.RowsRead != 0 || res.AssetsCreated != 0 || len(repo.batches) != 0 {
		t.Fatalf("result = %+v, batches = %v; want unfinished and nothing written", res, repo.batches)
	}
}

// The tag rules are asked once per set of tags, and every row still gets the
// answer.
func TestAssetImport_CSV_TagGuardPerTagSet(t *testing.T) {
	repo := &batchingAssetRepo{MockAssetRepository: NewMockAssetRepository()}
	svc := assetapp.NewAssetImportService(repo, logger.NewNop())
	asked := 0
	guard := func(tags []string) error {
		asked++
		if tags[0] == "crown-jewel" {
			return errors.New("that tag needs another permission")
		}
		return nil
	}
	csv := "name,type,tags\n" +
		"a.example.com,subdomain,web\nb.example.com,subdomain,crown-jewel\n" +
		"c.example.com,subdomain,web\nd.example.com,subdomain,crown-jewel\n"

	res, err := svc.ImportCSVAssetsGuarded(context.Background(), serviceTenantID.String(), strings.NewReader(csv), guard)
	if err != nil {
		t.Fatal(err)
	}
	if asked != 2 || res.AssetsCreated != 2 || len(res.Errors) != 2 || res.RowsRead != 4 {
		t.Fatalf("asked = %d, result = %+v; want 2 asks, 2 created, 2 refused rows", asked, res)
	}
}

// A batch the database refuses is written row by row, so one bad row does not
// cost the others.
func TestAssetImport_CSV_FailedBatchFallsBackToRows(t *testing.T) {
	repo := &batchingAssetRepo{MockAssetRepository: NewMockAssetRepository(), batchErr: errors.New("boom")}
	svc := assetapp.NewAssetImportService(repo, logger.NewNop())

	res, err := svc.ImportCSVAssets(context.Background(), serviceTenantID.String(), strings.NewReader(csvHosts(3)))
	if err != nil {
		t.Fatal(err)
	}
	if res.AssetsCreated != 3 || repo.single != 3 {
		t.Fatalf("result = %+v, single writes = %d", res, repo.single)
	}
}
