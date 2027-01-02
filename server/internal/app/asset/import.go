package asset

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	scopesvc "github.com/openctemio/openctem/server/internal/app/scope"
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
	// assets is the ordinary write path: data scope, attribute sources, owner
	// and history. Without it no existing asset is changed.
	assets     *AssetService
	exclusions ImportExclusions
}

// ImportExclusions loads the organization's scope exclusions in effect.
type ImportExclusions interface {
	LoadExclusionMatcher(ctx context.Context, tenantID shared.ID) (*scopesvc.ExclusionMatcher, error)
}

// SetAssetService wires the service that changes existing assets.
func (s *AssetImportService) SetAssetService(assets *AssetService) { s.assets = assets }

// SetExclusions wires the organization's scope exclusions: the import adds no
// asset that one of them covers.
func (s *AssetImportService) SetExclusions(exclusions ImportExclusions) { s.exclusions = exclusions }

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
	// maxImportRows bounds one file; a longer one is refused before anything
	// is written. A file sent again first goes over the rows already done
	// (about 0.5 ms each on a busy machine), so every row of the longest file
	// must fit in half of the request time, or it could never be finished.
	maxImportRows = 25000
	// importSourceName names this importer on what it records.
	importSourceName = "csv"
	// columnCriticality is the column, and the field a conflict names.
	columnCriticality = "criticality"
)

// ImportConflict is a value of a row that differs from the stored one. The
// stored value is kept.
type ImportConflict struct {
	// Row is the line of the file; the header is line 1.
	Row   int    `json:"row"`
	Field string `json:"field"`
}

// AssetImportResult contains the result of an import operation. Every handled
// row is created, updated, skipped or failed.
type AssetImportResult struct {
	// RowsRead counts the data rows handled; the counts below are about them.
	RowsRead int `json:"rows_read"`
	// Unfinished says the time ended before the last row: the rest of the
	// file was not imported.
	Unfinished    bool `json:"unfinished,omitempty"`
	AssetsCreated int  `json:"assets_created"`
	// AssetsUpdated counts the rows that filled a value or added a tag of an
	// existing asset.
	AssetsUpdated int `json:"assets_updated"`
	// AssetsSkipped counts the rows that had nothing to add to their asset.
	AssetsSkipped int `json:"assets_skipped"`
	// RowsFailed counts the rows that were not imported; Errors names them.
	RowsFailed int `json:"rows_failed"`
	// Errors lists the first 100 failed rows and warnings.
	Errors []string `json:"errors,omitempty"`
	// Conflicts lists the first 100 values that differ from the stored ones.
	Conflicts      []ImportConflict `json:"conflicts,omitempty"`
	ConflictsTotal int              `json:"conflicts_total,omitempty"`
	// ColumnsIgnored names the columns of the file that are not imported.
	ColumnsIgnored []string `json:"columns_ignored,omitempty"`
}

// ImportCSVAssets imports assets from CSV data.
// Expected columns: name, type, sub_type, description, tags, properties (JSON),
// criticality, owner
func (s *AssetImportService) ImportCSVAssets(ctx context.Context, tenantID string, reader io.Reader) (*AssetImportResult, error) {
	return s.ImportCSVAssetsGuarded(ctx, tenantID, reader, nil)
}

// TagGuard decides whether the caller may set these tags on assets; a
// non-nil error refuses the row that carries them.
type TagGuard func(tags []string) error

// ImportOptions is what the caller adds to an import.
type ImportOptions struct {
	// Guard decides about the tags of each row.
	Guard TagGuard
	// ActorID is the user who imports, for the asset history.
	ActorID string
	// Updated is told the existing assets the import changed, and what, some
	// of them at a time while the import runs.
	Updated func(changes []ImportedChange)
}

// ImportedChange is what an import changed on one existing asset.
type ImportedChange struct {
	AssetID shared.ID
	Name    string
	Fields  []string // names of the changed fields, never their values
}

// ImportCSVAssetsGuarded is ImportCSVAssets with a guard for the tags of each
// row (tags that rules read need the permission of the rule).
func (s *AssetImportService) ImportCSVAssetsGuarded(ctx context.Context, tenantID string, reader io.Reader, guard TagGuard) (*AssetImportResult, error) {
	return s.ImportCSVAssetsWith(ctx, tenantID, reader, ImportOptions{Guard: guard})
}

// ImportCSVAssetsWith imports a CSV file.
//
// The file is read completely before the first write, so a broken upload or a
// file over the row limit writes nothing. Rows are written in batches. A row
// whose asset is already there fills its empty values and adds its tags (see
// import_existing.go), so sending a file again goes on where it stopped.
func (s *AssetImportService) ImportCSVAssetsWith(ctx context.Context, tenantID string, reader io.Reader, opts ImportOptions) (*AssetImportResult, error) {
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

	if tooManyRows(data) {
		return nil, fmt.Errorf("%w: the file has more than %d rows; nothing was imported; split it into smaller files",
			shared.ErrValidation, maxImportRows)
	}

	run := &csvImport{
		service: s,
		tenant:  tid,
		columns: colIndex,
		nameIdx: nameIdx,
		typeIdx: typeIdx,
		guard:   rememberTagGuard(opts.Guard),
		opts:    opts,
		result:  &AssetImportResult{ColumnsIgnored: ignoredColumns(header)},
	}
	if id, idErr := shared.IDFromString(opts.ActorID); idErr == nil {
		run.actor = &id
	}
	// Loaded once. Without the exclusions nothing is imported (fail closed).
	if s.exclusions != nil {
		if run.excluded, err = s.exclusions.LoadExclusionMatcher(ctx, tid); err != nil {
			return nil, fmt.Errorf("import: %w", err)
		}
	}
	for rowNum := 0; ; rowNum++ {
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
			run.rowFail("row %d: not imported: %v", rowNum+2, readErr)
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
	if s.assets != nil && len(run.created) > 0 {
		s.assets.notifyGroupRules(tid)
	}

	s.logger.Info("CSV asset import completed",
		"tenant_id", tenantID,
		"rows", result.RowsRead,
		"created", result.AssetsCreated,
		"updated", result.AssetsUpdated,
		"skipped", result.AssetsSkipped,
		"failed", result.RowsFailed,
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
	opts    ImportOptions
	actor   *shared.ID
	// excluded tests the organization's scope exclusions; nil when unwired.
	excluded *scopesvc.ExclusionMatcher
	// batch holds the rows that are not written yet.
	batch   []*csvRow
	created []*assetdom.Asset
}

// csvRow is one row: the asset it describes and the values the file gave.
type csvRow struct {
	line  int
	asset *assetdom.Asset
	// properties are the row's own, as they would be stored.
	properties  map[string]any
	criticality assetdom.Criticality // "" when the row gives none
	owner       string
	excluded    bool
}

// cell is the row's trimmed value in a column, "" without that column.
func (run *csvImport) cell(record []string, column string) string {
	if idx, ok := run.columns[column]; ok && idx < len(record) {
		return strings.TrimSpace(record[idx])
	}
	return ""
}

const maxImportErrors = 100

// rowError records an error or warning, up to maxImportErrors of them.
func (run *csvImport) rowError(format string, args ...any) {
	if len(run.result.Errors) < maxImportErrors {
		run.result.Errors = append(run.result.Errors, fmt.Sprintf(format, args...))
	}
}

// rowFail counts a row that is not imported and says why.
func (run *csvImport) rowFail(format string, args ...any) {
	run.result.RowsFailed++
	run.rowError(format, args...)
}

// add builds the row into the batch, or records why it cannot.
func (run *csvImport) add(line int, record []string) {
	run.result.RowsRead++
	name := strings.TrimSpace(record[run.nameIdx])
	assetType := strings.TrimSpace(record[run.typeIdx])
	if name == "" || assetType == "" {
		run.rowFail("row %d: not imported: name and type are required", line)
		return
	}

	// Resolve aliases and legacy sub-types to the stored pair
	// (RFC-042 §6.3.8); an unknown type or sub-type is a row error.
	resolved, resolveErr := assetdom.ResolveInputType(assetType, run.cell(record, "sub_type"))
	if resolveErr != nil {
		run.rowFail("row %d (%s): not imported: %v", line, name, resolveErr)
		return
	}
	// Normalize with the sub-type, as lookups do (RFC-043 section 10).
	a, createErr := assetdom.NewAssetWithSubType(name, resolved.Type, resolved.SubType, assetdom.CriticalityMedium)
	if createErr != nil {
		run.rowFail("row %d (%s): not imported: %v", line, name, createErr)
		return
	}
	a.SetTenantID(run.tenant)
	a.UpdateDescription(run.cell(record, "description"))
	if !run.addTags(line, a, run.cell(record, "tags")) {
		return
	}
	row := &csvRow{line: line, asset: a}
	if !run.addProperties(row, resolved, run.cell(record, "properties")) {
		return
	}
	a.ApplyResolvedType(resolved)
	a.ClassifyService(a.Properties(), assetdom.KindSourceReported)
	run.addCriticalityAndOwner(row, run.cell(record, columnCriticality), run.cell(record, "owner"))
	now := time.Now().UTC()
	a.SetDiscoveryInfo("import", importSourceName, &now)
	row.excluded = run.excluded.ExcludedAsset(a)
	run.batch = append(run.batch, row)
}

// addTags puts the row's tags on the asset; false refuses the row. Tags are
// separated by ";" or, in a cell without one, by ",".
func (run *csvImport) addTags(line int, a *assetdom.Asset, cell string) bool {
	var raw []string
	sep := ";"
	if !strings.Contains(cell, sep) {
		sep = ","
	}
	for _, t := range strings.Split(cell, sep) {
		if t = strings.TrimSpace(t); t != "" {
			raw = append(raw, t)
		}
	}
	tags, err := tagdom.ValidateNew(nil, raw)
	if err == nil && run.guard != nil && len(tags) > 0 {
		err = run.guard(tags)
	}
	if err != nil {
		run.rowFail("row %d (%s): not imported: invalid tags: %v", line, a.Name(), err)
		return false
	}
	for _, t := range tags {
		a.AddTag(t)
	}
	return true
}

// addProperties puts the row's properties on the asset; false refuses the row.
// A cell that is not a JSON object is left out, and said.
func (run *csvImport) addProperties(row *csvRow, resolved assetdom.ResolvedType, cell string) bool {
	if cell == "" {
		return true
	}
	var props map[string]any
	if err := json.Unmarshal([]byte(cell), &props); err != nil {
		run.rowError("row %d (%s): imported without properties: not a JSON object", row.line, row.asset.Name())
		return true
	}
	assetdom.NormalizeAssetProperties(resolved.Type, resolved.SubType, props)
	err := RejectReservedProperties(props)
	if err == nil {
		err = rejectMisplacedProperties(resolved.Type, resolved.SubType, props)
	}
	if err != nil {
		run.rowFail("row %d (%s): not imported: %v", row.line, row.asset.Name(), err)
		return false
	}
	row.properties = maps.Clone(props)
	row.asset.SetProperties(props)
	return true
}

// addCriticalityAndOwner takes the two optional values; one that is not valid
// is left out, and said.
func (run *csvImport) addCriticalityAndOwner(row *csvRow, criticality, owner string) {
	if criticality != "" {
		c, err := assetdom.ParseCriticality(criticality)
		if err == nil {
			err = row.asset.UpdateCriticality(c)
		}
		if err != nil {
			run.rowError("row %d (%s): criticality not imported: use critical, high, medium, low or none", row.line, row.asset.Name())
		} else {
			row.criticality = c
		}
	}
	if len(owner) > assetdom.MaxOwnerRefLength {
		run.rowError("row %d (%s): owner not imported: longer than %d characters", row.line, row.asset.Name(), assetdom.MaxOwnerRefLength)
		return
	}
	if owner != "" {
		row.owner = owner
		row.asset.SetOwnerRef(owner)
	}
}

// flush writes the batch: the new assets in one write, then the rows whose
// asset was already there, in the order of the file.
func (run *csvImport) flush(ctx context.Context) {
	batch := run.batch
	run.batch = run.batch[:0:0]
	if len(batch) == 0 {
		return
	}
	create := make([]*csvRow, 0, len(batch))
	var existing []*csvRow
	for _, row := range batch {
		// A row an exclusion covers adds nothing; it may still complete an
		// asset that is already there.
		if row.excluded {
			existing = append(existing, row)
		} else {
			create = append(create, row)
		}
	}
	before := len(run.created)
	present, left := run.create(ctx, create)
	// What was created is recorded even when the caller has gone away.
	run.recordCreated(context.WithoutCancel(ctx), create, run.created[before:])
	existing = append(existing, present...)
	slices.SortFunc(existing, func(a, b *csvRow) int { return a.line - b.line })
	if left > 0 {
		run.stop(left + len(existing))
		return
	}
	run.merge(ctx, existing)
}

// stop ends the import with rows not handled.
func (run *csvImport) stop(left int) {
	run.result.Unfinished = true
	run.result.RowsRead -= left
}

// create writes the rows' new assets. present are the rows whose asset is
// already there; left counts the rows there was no time for.
func (run *csvImport) create(ctx context.Context, rows []*csvRow) (present []*csvRow, left int) {
	if len(rows) == 0 {
		return nil, 0
	}
	if batcher, ok := run.service.assetRepo.(newAssetBatcher); ok {
		assets := make([]*assetdom.Asset, len(rows))
		for i, row := range rows {
			assets[i] = row.asset
		}
		stored, refused, err := batcher.CreateNew(ctx, assets)
		if err == nil {
			for _, row := range rows {
				switch id := row.asset.ID(); {
				case stored[id]:
					run.wrote(row.asset)
				case refused[id] != nil:
					run.createError(row, refused[id])
				default:
					present = append(present, row)
				}
			}
			return present, 0
		}
		// Nothing of the batch was written. Row by row, one bad row does not
		// cost the others and each error names its row.
		run.service.logger.Warn("asset import batch failed, writing its rows one by one",
			"tenant_id", run.tenant.String(), "rows", len(rows), "error", err)
	}
	for i, row := range rows {
		if outOfTime(ctx) {
			return present, len(rows) - i
		}
		switch err := run.service.assetRepo.Create(ctx, row.asset); {
		case err == nil:
			run.wrote(row.asset)
		case errors.Is(err, shared.ErrAlreadyExists) || strings.Contains(err.Error(), "already exists"):
			present = append(present, row)
		default:
			run.createError(row, err)
		}
	}
	return present, 0
}

func (run *csvImport) wrote(a *assetdom.Asset) {
	run.result.AssetsCreated++
	run.created = append(run.created, a)
}

func (run *csvImport) createError(row *csvRow, err error) {
	run.rowFail("row %d (%s): not imported: %s", row.line, row.asset.Name(), run.reason(err))
}

// reason is what a row's answer says of a failed write. Only a refusal of the
// values is quoted; anything else stays in the log.
func (run *csvImport) reason(err error) string {
	if errors.Is(err, shared.ErrValidation) {
		return err.Error()
	}
	run.service.logger.Warn("asset import row failed", "tenant_id", run.tenant.String(), "error", logger.SanitizeError(err))
	return "could not be saved"
}

// tooManyRows reports whether the file has more data rows than one import
// takes.
func tooManyRows(data []byte) bool {
	r := csv.NewReader(bytes.NewReader(data))
	r.ReuseRecord = true
	rows := -1 // the header
	for rows <= maxImportRows {
		_, err := r.Read()
		var parseErr *csv.ParseError
		if err != nil && !errors.As(err, &parseErr) {
			break
		}
		rows++
	}
	return rows > maxImportRows
}

// ignoredColumns names the columns of the header that are not imported.
func ignoredColumns(header []string) []string {
	var ignored []string
	for _, col := range header {
		switch c := strings.ToLower(strings.TrimSpace(col)); c {
		case "name", "type", "sub_type", "description", "tags", "properties", columnCriticality, "owner", "":
		default:
			ignored = append(ignored, c)
		}
	}
	return ignored
}
