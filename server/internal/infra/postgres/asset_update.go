package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// assetTagChangeSQL is the stored tags with one list removed and one appended
// (first position wins, no duplicates). In an UPDATE, "tags" is the row's
// current value: under concurrent writers it is re-read after the row lock.
// The copy's own list stands in only for a NULL column.
// Arguments: the copy's list, added, removed.
const assetTagChangeSQL = `(SELECT COALESCE(array_agg(x.t ORDER BY x.o), '{}'::text[])
		FROM (SELECT u.t, min(u.o) AS o
		      FROM unnest(COALESCE(tags, %s::text[]) || COALESCE(%s::text[], '{}'::text[])) WITH ORDINALITY AS u(t, o)
		      WHERE NOT (u.t = ANY(COALESCE(%s::text[], '{}'::text[])))
		      GROUP BY u.t) x)`

// assetExpectedSQL keeps an update from overwriting a field someone else changed
// (asset.ExpectStored); the row is locked, so it compares the current values.
const assetExpectedSQL = `
		  AND jsonb_build_object(
		       'name', name, 'description', COALESCE(description, ''), 'criticality', criticality,
		       'scope', scope, 'exposure', exposure, 'owner_ref', COALESCE(owner_ref, ''),
		       'impact_confidentiality', COALESCE(impact_confidentiality, ''),
		       'impact_integrity', COALESCE(impact_integrity, ''),
		       'impact_availability', COALESCE(impact_availability, '')) @> %s::jsonb`

type assetColumn struct {
	name  string
	value any
}

// assetColumns is what Update stores of an asset, except its tags, its
// properties and updated_at.
//
//nolint:goconst // names of columns
func assetColumns(a *asset.Asset) []assetColumn {
	return []assetColumn{
		{"parent_id", nullIDPtr(a.ParentID())},
		{"owner_ref", sql.NullString{String: a.OwnerRef(), Valid: a.OwnerRef() != ""}},
		{"name", a.Name()},
		{"asset_type", a.Type().String()},
		{"sub_type", sql.NullString{String: a.SubType(), Valid: a.SubType() != ""}},
		{"criticality", a.Criticality().String()},
		{"status", a.Status().String()},
		{"scope", a.Scope().String()},
		{"exposure", a.Exposure().String()},
		{"risk_score", a.RiskScore()},
		{"description", a.Description()},
		{"provider", a.Provider().String()},
		{"external_id", nullString(a.ExternalID())},
		{"classification", nullString(a.Classification())},
		{"sync_status", a.SyncStatus().String()},
		{"last_synced_at", nullTime(a.LastSyncedAt())},
		{"sync_error", nullString(a.SyncError())},
		{"discovery_source", nullString(a.DiscoverySource())},
		{"discovery_tool", nullString(a.DiscoveryTool())},
		{"discovered_at", nullTime(a.DiscoveredAt())},
		{"compliance_scope", pq.Array(a.ComplianceScope())},
		{"data_classification", nullString(string(a.DataClassification()))},
		{"pii_data_exposed", a.PIIDataExposed()},
		{"phi_data_exposed", a.PHIDataExposed()},
		{"regulatory_owner_id", nullIDPtr(a.RegulatoryOwnerID())},
		{"is_internet_accessible", a.IsInternetAccessible()},
		{"exposure_changed_at", nullTime(a.ExposureChangedAt())},
		{"last_exposure_level", nullString(string(a.LastExposureLevel()))},
		{"last_seen", a.LastSeen()},
		{"lifecycle_paused_until", nullTime(a.LifecyclePausedUntil())},
		{"manual_status_override", a.ManualStatusOverride()},
		{"impact_confidentiality", nullString(string(a.ImpactConfidentiality()))},
		{"impact_integrity", nullString(string(a.ImpactIntegrity()))},
		{"impact_availability", nullString(string(a.ImpactAvailability()))},
	}
}

// assetChanges is the SET list of Update: the columns that differ from the copy
// the store read, every column when there is none. arg binds a value and
// returns its placeholder.
func assetChanges(a *asset.Asset, arg func(any) string) ([]string, error) {
	loaded, storedProps := a.Loaded()
	var was []assetColumn
	if loaded != nil {
		was = assetColumns(loaded)
	}
	set := []string{"updated_at = " + arg(a.UpdatedAt())}
	for i, c := range assetColumns(a) {
		if loaded == nil || !reflect.DeepEqual(c.value, was[i].value) {
			set = append(set, c.name+" = "+arg(c.value))
		}
	}

	// A tag change made with ChangeTags is applied to the stored list in the
	// statement (the row lock makes concurrent changes queue), so a tag stored
	// by another writer after this copy was loaded stays.
	if change, ok := a.PendingTagChange(); ok {
		set = append(set, "tags = "+fmt.Sprintf(assetTagChangeSQL, arg(pq.Array(a.Tags())), arg(pq.Array(change.Add)), arg(pq.Array(change.Remove))))
	} else if loaded == nil || !reflect.DeepEqual(a.Tags(), loaded.Tags()) {
		set = append(set, "tags = "+arg(pq.Array(a.Tags())))
	}

	raw, err := json.Marshal(a.Properties())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal properties: %w", err)
	}
	changed, removed, whole := propertyChanges(storedProps, raw)
	switch {
	case whole:
		set = append(set, "properties = "+arg(raw))
	case len(changed)+len(removed) > 0:
		add, err := json.Marshal(changed)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal properties: %w", err)
		}
		set = append(set, "properties = (properties - "+arg(pq.Array(removed))+"::text[]) || "+arg(add)+"::jsonb")
	}
	return set, nil
}

// propertyChanges compares two stored forms of the properties key by key. whole
// says they cannot be compared that way: nothing was read, or not an object.
func propertyChanges(stored, now []byte) (changed map[string]any, removed []string, whole bool) {
	var before, after map[string]any
	if json.Unmarshal(stored, &before) != nil || before == nil || json.Unmarshal(now, &after) != nil || after == nil {
		return nil, nil, true
	}
	changed, removed = map[string]any{}, []string{} // an empty list, not NULL
	for k, v := range after {
		if old, ok := before[k]; !ok || !reflect.DeepEqual(old, v) {
			changed[k] = v
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			removed = append(removed, k)
		}
	}
	return changed, removed, false
}

// Update stores what was changed on the asset since it was read, and leaves
// every other column to whoever wrote it in the meantime
// (docs/specs/asset-two-editors.md, R6).
func (r *AssetRepository) Update(ctx context.Context, a *asset.Asset) error {
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	id, tenant := arg(a.ID().String()), arg(a.TenantID().String())
	set, err := assetChanges(a, arg)
	if err != nil {
		return err
	}
	expected, expectedSQL := a.ExpectedStored(), ""
	if len(expected) > 0 {
		raw, err := json.Marshal(expected)
		if err != nil {
			return fmt.Errorf("marshal expected values: %w", err)
		}
		expectedSQL = fmt.Sprintf(assetExpectedSQL, arg(string(raw)))
	}
	_, renameSource, renameReason := a.Renamed()

	// The former name goes to the state history in the same statement, so a
	// rename never stays without it. "old" locks the row first and is joined:
	// the update waits for it and then sees the current row.
	query := `
		WITH old AS (
			SELECT id AS old_id, name AS old_name FROM assets
			 WHERE id = ` + id + ` AND tenant_id = ` + tenant + ` AND deleted_at IS NULL
			   FOR NO KEY UPDATE
		), done AS (
		UPDATE assets
		SET ` + strings.Join(set, ", ") + `
		FROM old
		WHERE id = old_id AND tenant_id = ` + tenant + ` AND deleted_at IS NULL` + expectedSQL + `
		RETURNING id, tenant_id, name, old_name, tags
		), history AS (
			INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source, reason)
			SELECT tenant_id, id, 'renamed', 'name', old_name, name, ` + arg(string(renameSource)) + `::text, NULLIF(` + arg(renameReason) + `::text, '')
			  FROM done WHERE name <> old_name
		)
		SELECT tags FROM done
	`
	var tags []string
	// The statement writes the history: for an AI agent or an API key WriteRow
	// gives it the transaction that carries the label.
	err = r.db.WriteRow(ctx, query, args...).Scan(pq.Array(&tags))
	if errors.Is(err, sql.ErrNoRows) {
		if len(expected) > 0 {
			// Gone, or changed by someone else since this copy was loaded.
			cur, gerr := r.GetByID(ctx, a.TenantID(), a.ID())
			if gerr != nil {
				return gerr
			}
			if cerr := cur.ExpectStored(expected); cerr != nil {
				return cerr
			}
		}
		return asset.NotFoundError(a.ID())
	}
	if err != nil {
		return fmt.Errorf("failed to update asset: %w", err)
	}
	if _, ok := a.PendingTagChange(); ok {
		a.SetStoredTags(tags)
	}
	// The next write of this copy starts from here.
	stored, err := json.Marshal(a.Properties())
	if err != nil {
		return fmt.Errorf("failed to marshal properties: %w", err)
	}
	a.RememberLoaded(stored)
	return nil
}
