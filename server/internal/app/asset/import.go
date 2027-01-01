package asset

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tagdom "github.com/openctemio/openctem/server/pkg/domain/tag"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssetImportService handles bulk asset import from various formats.
type AssetImportService struct {
	assetRepo   assetdom.Repository
	logger      *logger.Logger
	createdHook CreatedAssetsHook
}

// NewAssetImportService creates a new AssetImportService.
func NewAssetImportService(assetRepo assetdom.Repository, log *logger.Logger) *AssetImportService {
	return &AssetImportService{
		assetRepo: assetRepo,
		logger:    log.With("service", "asset-import"),
	}
}

// newAssetBatcher is a repository that stores many new assets in one write and
// leaves the ones that are already there as they are. stored names the written
// ones, refused the new ones it may not write; on err it wrote nothing.
type newAssetBatcher interface {
	CreateNew(ctx context.Context, assets []*assetdom.Asset) (stored map[shared.ID]bool, refused map[shared.ID]error, err error)
}

const (
	// importBatchRows is how many rows are written in one transaction.
	importBatchRows = 500
	// importTimeReserve is the request time kept to finish a batch and answer.
	// An import with less left stops and says what it wrote.
	importTimeReserve = 3 * time.Second
)

// AssetImportResult contains the result of an import operation.
type AssetImportResult struct {
	// RowsRead counts the data rows handled; the counts below are about them.
	RowsRead int `json:"rows_read"`
	// Unfinished says the time ended before the last row: the rest of the
	// file was not imported.
	Unfinished    bool     `json:"unfinished,omitempty"`
	AssetsCreated int      `json:"assets_created"`
	AssetsUpdated int      `json:"assets_updated"`
	AssetsSkipped int      `json:"assets_skipped"`
	Errors        []string `json:"errors,omitempty"`
}

// ImportCSVAssets imports assets from CSV data.
// Expected columns: name, type, sub_type, description, tags, properties (JSON)
func (s *AssetImportService) ImportCSVAssets(ctx context.Context, tenantID string, reader io.Reader) (*AssetImportResult, error) {
	return s.ImportCSVAssetsGuarded(ctx, tenantID, reader, nil)
}

// TagGuard decides whether the caller may set these tags on assets; a
// non-nil error refuses the row that carries them.
type TagGuard func(tags []string) error

// ImportCSVAssetsGuarded is ImportCSVAssets with a guard for the tags of each
// row (tags that rules read need the permission of the rule).
//
// The file is read completely before the first write, so a broken upload
// writes nothing. Rows are written in batches; a row whose asset is already
// there is skipped, so sending a file again goes on where it stopped.
func (s *AssetImportService) ImportCSVAssetsGuarded(ctx context.Context, tenantID string, reader io.Reader, guard TagGuard) (*AssetImportResult, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	// The caller bounds the size of the body.
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, &brokenUploadError{cause: err}
	}
	csvReader := csv.NewReader(bytes.NewReader(data))
	header, err := csvReader.Read()
	if err != nil {
		return nil, fmt.Errorf("%w: failed to read CSV header", shared.ErrValidation)
	}

	colIndex := make(map[string]int, len(header))
	for i, col := range header {
		colIndex[strings.ToLower(strings.TrimSpace(col))] = i
	}

	nameIdx, hasName := colIndex["name"]
	typeIdx, hasType := colIndex["type"]
	if !hasName || !hasType {
		return nil, fmt.Errorf("%w: CSV must have 'name' and 'type' columns", shared.ErrValidation)
	}

	const maxRows = 100000

	run := &csvImport{
		service: s,
		tenant:  tid,
		columns: colIndex,
		nameIdx: nameIdx,
		typeIdx: typeIdx,
		guard:   rememberTagGuard(guard),
		result:  &AssetImportResult{},
	}
	for rowNum := 0; rowNum < maxRows; rowNum++ {
		record, readErr := csvReader.Read()
		if readErr == io.EOF {
			break
		}
		if len(run.batch) == 0 && outOfTime(ctx) {
			run.result.Unfinished = true
			break
		}
		if readErr != nil {
			run.result.RowsRead++
			run.rowError("row %d: %v", rowNum+2, readErr)
			continue
		}
		run.add(rowNum+2, record)
		if len(run.batch) == importBatchRows {
			run.flush(ctx)
		}
		if run.result.Unfinished {
			break
		}
	}
	if !run.result.Unfinished {
		run.flush(ctx)
	}
	result := run.result
	if s.createdHook != nil && len(run.created) > 0 {
		// What was written is enriched even when the caller has gone away.
		s.createdHook(context.WithoutCancel(ctx), tid, run.created)
	}

	s.logger.Info("CSV asset import completed",
		"tenant_id", tenantID,
		"rows", result.RowsRead,
		"created", result.AssetsCreated,
		"skipped", result.AssetsSkipped,
		"unfinished", result.Unfinished,
	)
	return result, nil
}

// brokenUploadError is a body that could not be read to its end. Its message
// is fixed; the cause stays for errors.As (a body over the limit).
type brokenUploadError struct{ cause error }

func (e *brokenUploadError) Error() string {
	return shared.ErrValidation.Error() + ": the upload did not arrive whole, nothing was imported"
}

func (e *brokenUploadError) Unwrap() []error { return []error{shared.ErrValidation, e.cause} }

// outOfTime reports whether the request has too little time left to write
// another batch and answer.
func outOfTime(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && time.Until(deadline) < importTimeReserve
}

// rememberTagGuard asks the guard once for each set of tags: the rows of one
// file mostly share their tags, and the guard reads the organization's rules.
func rememberTagGuard(guard TagGuard) TagGuard {
	if guard == nil {
		return nil
	}
	seen := map[string]error{}
	return func(tags []string) error {
		key := strings.Join(tags, "\x00")
		err, ok := seen[key]
		if !ok {
			err = guard(tags)
			seen[key] = err
		}
		return err
	}
}

// csvImport is one run of a CSV import.
type csvImport struct {
	service *AssetImportService
	tenant  shared.ID
	columns map[string]int
	nameIdx int
	typeIdx int
	guard   TagGuard
	result  *AssetImportResult
	// batch holds the built assets that are not written yet.
	batch   []*assetdom.Asset
	created []*assetdom.Asset
}

const maxImportErrors = 100

// rowError records a row's error, up to maxImportErrors of them.
func (run *csvImport) rowError(format string, args ...any) {
	if len(run.result.Errors) < maxImportErrors {
		run.result.Errors = append(run.result.Errors, fmt.Sprintf(format, args...))
	}
}

// add builds the asset of one row into the batch, or records why it cannot.
//
//nolint:gocognit,cyclop // one row, column by column
func (run *csvImport) add(row int, record []string) {
	run.result.RowsRead++
	name := strings.TrimSpace(record[run.nameIdx])
	assetType := strings.TrimSpace(record[run.typeIdx])
	if name == "" || assetType == "" {
		run.result.AssetsSkipped++
		return
	}

	subType := ""
	if idx, ok := run.columns["sub_type"]; ok && idx < len(record) {
		subType = strings.TrimSpace(record[idx])
	}
	// Resolve aliases and legacy sub-types to the stored pair
	// (RFC-042 §6.3.8); an unknown type or sub-type is a row error.
	resolved, resolveErr := assetdom.ResolveInputType(assetType, subType)
	if resolveErr != nil {
		run.rowError("row %d (%s): %v", row, name, resolveErr)
		return
	}
	// Normalize with the sub-type, as lookups do (RFC-043 section 10).
	a, createErr := assetdom.NewAssetWithSubType(name, resolved.Type, resolved.SubType, assetdom.CriticalityMedium)
	if createErr != nil {
		run.result.Errors = append(run.result.Errors, fmt.Sprintf("invalid asset %s: %v", name, createErr))
		return
	}
	a.SetTenantID(run.tenant)
	if idx, ok := run.columns["description"]; ok && idx < len(record) {
		a.UpdateDescription(strings.TrimSpace(record[idx]))
	}
	if idx, ok := run.columns["tags"]; ok && idx < len(record) {
		var raw []string
		for _, t := range strings.Split(record[idx], ";") {
			if t = strings.TrimSpace(t); t != "" {
				raw = append(raw, t)
			}
		}
		tags, tagErr := tagdom.ValidateNew(nil, raw)
		if tagErr == nil && run.guard != nil {
			tagErr = run.guard(tags)
		}
		if tagErr != nil {
			run.result.Errors = append(run.result.Errors, fmt.Sprintf("invalid tags for %s: %v", name, tagErr))
			return
		}
		for _, t := range tags {
			a.AddTag(t)
		}
	}
	if idx, ok := run.columns["properties"]; ok && idx < len(record) {
		var props map[string]any
		if json.Unmarshal([]byte(record[idx]), &props) == nil {
			assetdom.NormalizeAssetProperties(resolved.Type, resolved.SubType, props)
			err := RejectReservedProperties(props)
			if err == nil {
				err = rejectMisplacedProperties(resolved.Type, resolved.SubType, props)
			}
			if err != nil {
				run.rowError("row %d: %v", row, err)
				return
			}
			a.SetProperties(props)
		}
	}
	a.ApplyResolvedType(resolved)
	a.ClassifyService(a.Properties(), assetdom.KindSourceReported)
	run.batch = append(run.batch, a)
}

// flush writes the batch.
func (run *csvImport) flush(ctx context.Context) {
	batch := run.batch
	run.batch = run.batch[:0:0]
	if len(batch) == 0 {
		return
	}
	if batcher, ok := run.service.assetRepo.(newAssetBatcher); ok {
		stored, refused, err := batcher.CreateNew(ctx, batch)
		if err == nil {
			for _, a := range batch {
				switch {
				case stored[a.ID()]:
					run.wrote(a)
				case refused[a.ID()] != nil:
					run.createError(a, refused[a.ID()])
				default:
					run.result.AssetsSkipped++
				}
			}
			return
		}
		// Nothing of the batch was written. Row by row, one bad row does not
		// cost the others and each error names its row.
		run.service.logger.Warn("asset import batch failed, writing its rows one by one",
			"tenant_id", run.tenant.String(), "rows", len(batch), "error", err)
	}
	for i, a := range batch {
		if outOfTime(ctx) {
			run.result.Unfinished = true
			run.result.RowsRead -= len(batch) - i
			return
		}
		switch err := run.service.assetRepo.Create(ctx, a); {
		case err == nil:
			run.wrote(a)
		case errors.Is(err, shared.ErrAlreadyExists) || strings.Contains(err.Error(), "already exists"):
			run.result.AssetsSkipped++
		default:
			run.createError(a, err)
		}
	}
}

func (run *csvImport) wrote(a *assetdom.Asset) {
	run.result.AssetsCreated++
	run.created = append(run.created, a)
}

func (run *csvImport) createError(a *assetdom.Asset, err error) {
	run.result.Errors = append(run.result.Errors, fmt.Sprintf("create %s: %v", a.Name(), err))
}
