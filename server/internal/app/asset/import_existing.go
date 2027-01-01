package asset

// What an import does with a row whose asset is already there: it fills the
// values that are empty and adds the tags. It never writes over a value;
// a value that differs is reported, and one a person locked stays. The write
// is the ordinary asset edit, and only for an asset in the caller's data scope.

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/safego"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tagdom "github.com/openctemio/openctem/server/pkg/domain/tag"
)

const maxImportConflicts = 100

func (run *csvImport) conflict(row *csvRow, field string) {
	run.result.ConflictsTotal++
	if len(run.result.Conflicts) < maxImportConflicts {
		run.result.Conflicts = append(run.result.Conflicts, ImportConflict{Row: row.line, Field: field})
	}
}

// visibleByName reads the rows' assets the caller may change, by name.
func (run *csvImport) visibleByName(ctx context.Context, rows []*csvRow) (map[string]*assetdom.Asset, error) {
	assets := run.service.assets
	if assets == nil {
		return nil, nil
	}
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.asset.Name()
	}
	found, err := run.service.assetRepo.GetByNames(ctx, run.tenant, names)
	if err != nil {
		return nil, err
	}
	ids := make([]shared.ID, 0, len(found))
	for _, a := range found {
		ids = append(ids, a.ID())
	}
	visible, err := assets.dataScope.FilterAssetRefs(ctx, run.tenant, ids)
	if err != nil {
		return nil, err
	}
	maps.DeleteFunc(found, func(_ string, a *assetdom.Asset) bool { return !visible(a.ID()) })
	return found, nil
}

// Existing assets are written importWriteWorkers at a time, in waves of up to
// importWaveRows rows: one edit is several round trips to the database, too
// slow one after another for a file of changed rows.
const (
	importWriteWorkers = 8
	importWaveRows     = 64
)

// merge completes the existing assets of the rows.
func (run *csvImport) merge(ctx context.Context, rows []*csvRow) {
	if len(rows) == 0 {
		return
	}
	found, err := run.visibleByName(ctx, rows)
	if err != nil {
		reason := run.reason(err)
		for _, row := range rows {
			run.rowFail("row %d (%s): not imported: %s", row.line, row.asset.Name(), reason)
		}
		return
	}
	for next := 0; next < len(rows); {
		if outOfTime(ctx) {
			run.stop(len(rows) - next)
			return
		}
		var wave []*rowWrite
		inWave := map[string]bool{}
		for ; next < len(rows) && len(wave) < importWaveRows; next++ {
			row := rows[next]
			name := row.asset.Name()
			stored, ok := found[name]
			switch {
			case ok && inWave[name]:
				// A later row of the same asset is compared with what the
				// earlier one stored: it starts the next wave.
			case ok:
				inWave[name] = true
				wave = append(wave, &rowWrite{row: row, stored: stored, change: run.diff(row, stored)})
				continue
			case row.excluded:
				run.rowFail("row %d (%s): not imported: excluded by a scope exclusion", row.line, name)
				continue
			default:
				// Also for an asset outside the caller's data scope: the same
				// answer a refused create gives, which tells nothing more.
				run.rowFail("row %d (%s): not imported: an asset with this name already exists", row.line, name)
				continue
			}
			break
		}
		run.writeWave(ctx, wave, found)
	}
}

// rowWrite is one existing asset's write: what to add and how it went.
type rowWrite struct {
	row      *csvRow
	stored   *assetdom.Asset // as it is after the write
	change   rowChange
	err      error // the edit was refused
	ownerErr error // the owner was not recorded
	owned    bool  // the owner was stored
}

// writeWave writes the rows, each of another asset, and counts them in the
// order of the file.
func (run *csvImport) writeWave(ctx context.Context, wave []*rowWrite, found map[string]*assetdom.Asset) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, importWriteWorkers)
	for _, w := range wave {
		slots <- struct{}{}
		wg.Add(1)
		safego.Go(run.service.logger, "asset_import_write", func() {
			defer func() {
				<-slots
				wg.Done()
			}()
			if err := safego.Run(run.service.logger, "asset_import_write", func() { run.write(ctx, w) }); err != nil {
				w.err = err
			}
		})
	}
	wg.Wait()

	var changed []ImportedChange
	for _, w := range wave {
		if fields := run.count(w); len(fields) > 0 {
			changed = append(changed, ImportedChange{AssetID: w.stored.ID(), Name: w.stored.Name(), Fields: fields})
		}
		found[w.row.asset.Name()] = w.stored
	}
	if len(changed) > 0 && run.opts.Updated != nil {
		run.opts.Updated(changed)
	}
}

// rowChange is what one row adds to its stored asset.
type rowChange struct {
	input  UpdateAssetInput
	fields []string
	owner  string // set when the stored owner is empty
}

func (run *csvImport) diff(row *csvRow, stored *assetdom.Asset) rowChange {
	var c rowChange
	if d := row.asset.Description(); d != "" && d != stored.Description() {
		if stored.Description() == "" {
			c.input.Description = &d
			c.input.Expected = map[string]string{"description": ""}
			c.fields = append(c.fields, "description")
		} else {
			run.conflict(row, "description")
		}
	}
	run.diffTypeAndProperties(row, stored, &c)
	run.diffTags(row, stored, &c)
	if row.criticality != "" && row.criticality != stored.Criticality() {
		// An asset always has a criticality, so there is nothing to fill.
		run.conflict(row, columnCriticality)
	}
	if row.owner != "" && row.owner != stored.OwnerRef() {
		if stored.OwnerRef() == "" {
			c.owner = row.owner
		} else {
			run.conflict(row, "owner")
		}
	}
	return c
}

func (run *csvImport) diffTypeAndProperties(row *csvRow, stored *assetdom.Asset, c *rowChange) {
	if row.asset.Type() != stored.Type() {
		// Another kind of asset: its properties do not belong on this one.
		run.conflict(row, "type")
		if len(row.properties) > 0 {
			run.conflict(row, "properties")
		}
		return
	}
	if sub := row.asset.SubType(); sub != "" && sub != stored.SubType() {
		if stored.SubType() == "" {
			c.input.SubType = &sub
			c.fields = append(c.fields, "sub_type")
		} else {
			run.conflict(row, "sub_type")
		}
	}
	current := stored.Properties()
	add := map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(row.properties)) {
		old, ok := current[key]
		switch {
		case !ok:
			add[key] = row.properties[key]
			c.fields = append(c.fields, "properties."+key)
		case !sameJSON(old, row.properties[key]):
			run.conflict(row, "properties."+key)
		}
	}
	if len(add) > 0 {
		c.input.Properties = add
	}
}

func (run *csvImport) diffTags(row *csvRow, stored *assetdom.Asset, c *rowChange) {
	current := stored.Tags()
	var missing []string
	for _, t := range row.asset.Tags() {
		if !slices.Contains(current, t) {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return
	}
	// Refused when the asset would hold more tags than one may.
	if _, err := tagdom.ValidateNew(current, append(slices.Clone(current), missing...)); err != nil {
		run.conflict(row, "tags")
		return
	}
	c.input.TagsAdd = missing
	c.fields = append(c.fields, "tags")
}

// write stores what one row adds. It touches nothing of the run: several
// writes run at the same time.
func (run *csvImport) write(ctx context.Context, w *rowWrite) {
	assets, c := run.service.assets, &w.change
	// With attribute sources the owner is an import observation, which a
	// person's lock outranks; written as an edit it would lock the value.
	observeOwner := c.owner != "" && assets.attrSources != nil
	if c.owner != "" && !observeOwner {
		c.input.OwnerRef = &c.owner
		c.fields = append(c.fields, "owner")
	}
	if len(c.fields) > 0 {
		updated, err := assets.UpdateAsset(ctx, w.stored.ID().String(), run.tenant.String(), c.input)
		if err != nil {
			w.err = err
			return
		}
		w.stored = updated
	}
	if !observeOwner {
		return
	}
	changes, err := assets.applyAttributes(ctx, run.tenant, assetdom.AttributeApply{
		Observations: []assetdom.AttributeObservation{importObservation(w.stored.ID(), assetdom.AttrOwnerRef, c.owner)},
	}, nil)
	if err != nil {
		w.ownerErr = err
		return
	}
	if slices.ContainsFunc(changes, func(ch assetdom.AttributeChange) bool { return ch.Attribute == assetdom.AttrOwnerRef }) {
		w.stored.SetOwnerRef(c.owner)
		c.fields = append(c.fields, "owner")
		w.owned = true
	}
}

// count counts a written row and returns what it changed.
func (run *csvImport) count(w *rowWrite) []string {
	line, name := w.row.line, w.row.asset.Name()
	if w.err != nil {
		run.rowFail("row %d (%s): not imported: %s", line, name, run.reason(w.err))
		return nil
	}
	switch {
	case w.ownerErr != nil:
		run.rowError("row %d (%s): owner not imported: %s", line, name, run.reason(w.ownerErr))
	case w.change.owner != "" && run.service.assets.attrSources != nil && !w.owned:
		run.conflict(w.row, "owner")
	}
	if len(w.change.fields) == 0 {
		run.result.AssetsSkipped++
		return nil
	}
	run.result.AssetsUpdated++
	return w.change.fields
}

// recordCreated records what the file said about the new assets: the source
// of the values it gave, the owner among the members and the history.
func (run *csvImport) recordCreated(ctx context.Context, rows []*csvRow, created []*assetdom.Asset) {
	assets := run.service.assets
	if assets == nil || len(created) == 0 {
		return
	}
	given := make(map[shared.ID]*csvRow, len(rows))
	for _, row := range rows {
		given[row.asset.ID()] = row
	}
	var observations []assetdom.AttributeObservation
	changes := make([]*assetdom.AssetStateChange, 0, len(created))
	for _, a := range created {
		change := assetdom.RecordAssetAppeared(run.tenant, a.ID(), assetdom.ChangeSourceManual, "imported from CSV")
		change.SetChangedBy(run.actor)
		changes = append(changes, change)
		row := given[a.ID()]
		if row == nil {
			continue
		}
		if row.criticality != "" {
			observations = append(observations, importObservation(a.ID(), assetdom.AttrCriticality, string(row.criticality)))
		}
		if row.owner != "" {
			observations = append(observations, importObservation(a.ID(), assetdom.AttrOwnerRef, row.owner))
			if strings.Contains(row.owner, "@") {
				assets.syncOwnerRefOwner(ctx, run.tenant, a.ID(), row.owner)
			}
		}
	}
	if err := assets.ReconcileAttributes(ctx, run.tenant, observations); err != nil {
		run.service.logger.Warn("asset import: attribute sources not recorded", "tenant_id", run.tenant.String(), "error", err)
	}
	if assets.stateHistoryRepo != nil {
		if err := assets.stateHistoryRepo.CreateBatch(ctx, changes); err != nil {
			run.service.logger.Warn("asset import: history not recorded", "tenant_id", run.tenant.String(), "error", err)
		}
	}
}

func importObservation(assetID shared.ID, attr assetdom.TrackedAttribute, value string) assetdom.AttributeObservation {
	return assetdom.AttributeObservation{
		AssetID: assetID, Attribute: attr, Kind: assetdom.SourceKindImport, Name: importSourceName,
		Value: value, ObservedAt: time.Now().UTC(), Confidence: 100,
	}
}

// sameJSON compares a stored property with one read from a file.
func sameJSON(a, b any) bool {
	var na, nb any
	ra, errA := json.Marshal(a)
	rb, errB := json.Marshal(b)
	if errA != nil || errB != nil || json.Unmarshal(ra, &na) != nil || json.Unmarshal(rb, &nb) != nil {
		return false
	}
	return reflect.DeepEqual(na, nb)
}
