package postgres

// Typed attack-surface changes and the weekly digest claim
// (docs/rfcs/RFC-080-attack-surface-changes-and-digest.md). Changes are read
// from the records the platform already keeps; nothing is written twice.

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
)

// EASMChangeRepository reads typed changes and claims weekly digests.
type EASMChangeRepository struct {
	db *DB
}

// NewEASMChangeRepository creates the repository.
func NewEASMChangeRepository(db *DB) *EASMChangeRepository {
	return &EASMChangeRepository{db: db}
}

// easmChangeSkippedExposureTypes are exposure types that are not a change of
// their own: the asset they describe already appears as host_added /
// port_opened (or its removal), or the type announces something going away.
var easmChangeSkippedExposureTypes = []string{
	"port_open", "port_closed", "service_detected", "subdomain_discovered", "subdomain_removed",
	"bucket_private", "repo_private", "api_removed",
	// Not a change of the surface: its title names an account, and it has a
	// page and permissions of its own.
	"credential_leaked",
}

// webChangeHighKeys and webChangeCriticalKeys are the catalog keys whose
// severity is high or critical, for the web change kinds.
var webChangeHighKeys, webChangeCriticalKeys = webendpoint.KeysBySeverity()

// changeAssetFilter keeps an asset that is part of the external surface (a
// surface type, or anything internet-facing), not deleted, and in the
// attributed inventory (not discovered without a claim, not waiting for
// review, not rejected).
func changeAssetFilter(ctx context.Context, alias string) string {
	return fmt.Sprintf(` AND %[1]s.deleted_at IS NULL AND (%[1]s.asset_type = ANY($4) OR %[1]s.exposure = 'public')`, alias) +
		MetricsInventorySQL(ctx, alias+".id")
}

// changeFeedColumns names the columns of every arm of the change feed.
const changeFeedColumns = `id, at, asset_id, asset_name, asset_type, kind, detail, old_value, new_value, added, removed, severity, exposure_id`

// changeArm is one source of the change feed: its SELECT and the kinds it can
// produce, so a read narrowed to some kinds leaves the other sources alone.
type changeArm struct {
	kinds []easmchange.Kind
	// unlinked marks the only source whose changes may have no asset.
	unlinked bool
	sql      string
}

// changeArms is the typed change feed: $1 tenant, $2 from, $3 to, $4 the
// surface types, $5 the skipped exposure types. Every arm is tenant-scoped on
// its own table and on the joined asset.
func changeArms(ctx context.Context) []changeArm {
	surface := changeAssetFilter(ctx, "a")
	return append([]changeArm{
		{kinds: []easmchange.Kind{easmchange.KindHostAdded, easmchange.KindHostReturned, easmchange.KindHostRemoved,
			easmchange.KindPortOpened,
			easmchange.KindPortClosed, easmchange.KindCertChanged}, sql: `
	SELECT h.id::text AS id, h.changed_at AS at, h.asset_id AS asset_id, a.name AS asset_name, a.asset_type AS asset_type,
	       CASE WHEN h.change_type IN ('appeared', 'recovered') THEN
	                 CASE a.asset_type WHEN 'certificate' THEN 'cert_changed' WHEN 'service' THEN 'port_opened'
	                      ELSE CASE h.change_type WHEN 'recovered' THEN 'host_returned' ELSE 'host_added' END END
	            ELSE CASE a.asset_type WHEN 'service' THEN 'port_closed' ELSE 'host_removed' END
	       END AS kind,
	       h.change_type::text AS detail, ''::text AS old_value, ''::text AS new_value,
	       NULL::text[] AS added, NULL::text[] AS removed, ''::text AS severity, NULL::uuid AS exposure_id
	FROM asset_state_history h
	JOIN assets a ON a.id = h.asset_id AND a.tenant_id = h.tenant_id
	WHERE h.tenant_id = $1 AND h.changed_at >= $2 AND h.changed_at < $3
	  AND h.change_type IN ('appeared', 'recovered', 'disappeared')
	  AND NOT (h.change_type = 'disappeared' AND a.asset_type = 'certificate')` + surface},
		{kinds: []easmchange.Kind{easmchange.KindDNSChanged, easmchange.KindTechChanged}, sql: `
	SELECT e.id::text, e.at, e.asset_id, a.name, a.asset_type,
	       CASE e.attribute WHEN 'ip_addresses' THEN 'dns_changed' ELSE 'tech_changed' END,
	       e.attribute, e.old_value, e.new_value, e.added, e.removed, '', NULL::uuid
	FROM asset_change_events e
	JOIN assets a ON a.id = e.asset_id AND a.tenant_id = e.tenant_id
	WHERE e.tenant_id = $1 AND e.at >= $2 AND e.at < $3
	  AND e.attribute IN ('ip_addresses', 'technologies')` + surface},
		{kinds: []easmchange.Kind{easmchange.KindPortOpened}, sql: `
	SELECT e.id::text, e.at, e.asset_id, a.name, a.asset_type, 'port_opened',
	       e.attribute, '', '', e.added, NULL::text[], '', NULL::uuid
	FROM asset_change_events e
	JOIN assets a ON a.id = e.asset_id AND a.tenant_id = e.tenant_id
	WHERE e.tenant_id = $1 AND e.at >= $2 AND e.at < $3
	  AND e.attribute = 'open_ports' AND COALESCE(cardinality(e.added), 0) > 0` + surface},
		{kinds: []easmchange.Kind{easmchange.KindPortClosed}, sql: `
	SELECT e.id::text, e.at, e.asset_id, a.name, a.asset_type, 'port_closed',
	       e.attribute, '', '', NULL::text[], e.removed, '', NULL::uuid
	FROM asset_change_events e
	JOIN assets a ON a.id = e.asset_id AND a.tenant_id = e.tenant_id
	WHERE e.tenant_id = $1 AND e.at >= $2 AND e.at < $3
	  AND e.attribute = 'open_ports' AND COALESCE(cardinality(e.removed), 0) > 0` + surface},
		{kinds: []easmchange.Kind{easmchange.KindDNSDangling, easmchange.KindCertExpiring, easmchange.KindDomainExpiring,
			easmchange.KindDNSChanged, easmchange.KindExposureNew}, unlinked: true, sql: `
	SELECT x.id::text, x.first_seen_at, x.asset_id, COALESCE(a.name, ''), COALESCE(a.asset_type, ''),
	       CASE WHEN x.event_type IN ('dangling_cname', 'dangling_ns', 'subdomain_takeover') THEN 'dns_dangling'
	            WHEN x.event_type IN ('certificate_expiring', 'certificate_expired') THEN 'cert_expiring'
	            WHEN x.event_type IN ('domain_expiring', 'domain_expired') THEN 'domain_expiring'
	            WHEN x.event_type = 'dns_change' THEN 'dns_changed'
	            ELSE 'exposure_new' END,
	       x.event_type, '', x.title, NULL::text[], NULL::text[], x.severity, x.id
	FROM exposure_events x
	LEFT JOIN assets a ON a.id = x.asset_id AND a.tenant_id = x.tenant_id
	WHERE x.tenant_id = $1 AND x.first_seen_at >= $2 AND x.first_seen_at < $3
	  AND x.state <> 'false_positive' AND NOT (x.event_type = ANY($5))
	  AND (x.asset_id IS NULL OR (a.id IS NOT NULL AND a.deleted_at IS NULL))` + MetricsInventorySQL(ctx, "x.asset_id")},
	}, webChangeArms(ctx)...)
}

// webChangeArms reads the web endpoint feed (web_endpoint_events) as
// three kinds. $6 holds the catalog keys of severity high or critical, $7
// the critical ones. Only in-scope, active endpoints count: an endpoint
// under a path exclusion is stored for visibility and never reported as a
// change. The origin asset is joined tenant-scoped and passes the same
// surface filter as every other branch.
func webChangeArms(ctx context.Context) []changeArm {
	surface := changeAssetFilter(ctx, "a")
	const base = `
	FROM web_endpoint_events ev
	JOIN web_endpoints we ON we.tenant_id = ev.tenant_id AND we.id = ev.endpoint_id
	JOIN assets a ON a.id = ev.origin_asset_id AND a.tenant_id = ev.tenant_id
	WHERE ev.tenant_id = $1 AND ev.at >= $2 AND ev.at < $3
	  AND we.in_scope AND we.state = 'active'`
	return []changeArm{
		{kinds: []easmchange.Kind{easmchange.KindWebSensitiveNew}, sql: `
	SELECT ev.id::text, ev.at, ev.origin_asset_id, a.name, a.asset_type, 'web_sensitive_new',
	       we.method || ' ' || we.path_template, '', we.path_template, NULL::text[], NULL::text[],
	       CASE WHEN we.catalog_key = ANY($7) THEN 'critical' WHEN we.catalog_key = ANY($6) THEN 'high' ELSE 'medium' END,
	       NULL::uuid` + base + `
	  AND ev.kind IN ('appeared', 'returned')
	  AND (we.catalog_key = ANY($6) OR EXISTS (SELECT 1 FROM unnest(we.labels) l WHERE l LIKE 'panel:%'))` + surface},
		{kinds: []easmchange.Kind{easmchange.KindWebAuthLost}, sql: `
	SELECT ev.id::text, ev.at, ev.origin_asset_id, a.name, a.asset_type, 'web_auth_lost',
	       we.method || ' ' || we.path_template, ev.detail->>'from', ev.detail->>'to', NULL::text[], NULL::text[],
	       'high', NULL::uuid` + base + `
	  AND ev.kind = 'auth_changed' AND ev.detail->>'to' = 'none' AND ev.detail->>'from' IN ('required', 'redirect_login')
	  AND (we.catalog_key IS NOT NULL OR we.kind IN ('api', 'graphql'))` + surface},
		{kinds: []easmchange.Kind{easmchange.KindWebParamAddedSensitive}, sql: `
	SELECT ev.id::text, ev.at, ev.origin_asset_id, a.name, a.asset_type, 'web_param_added_sensitive',
	       we.method || ' ' || we.path_template, '', we.path_template, NULL::text[], NULL::text[],
	       CASE WHEN we.catalog_key = ANY($7) THEN 'high' ELSE 'medium' END, NULL::uuid` + base + `
	  AND ev.kind = 'param_added'
	  AND (we.catalog_key = ANY($6) OR EXISTS (SELECT 1 FROM web_endpoint_params p
	         WHERE p.tenant_id = ev.tenant_id AND p.endpoint_id = ev.endpoint_id AND p.sensitive = 'credential'
	           AND p.first_seen_at BETWEEN ev.at - interval '1 second' AND ev.at + interval '1 second'))` + surface},
	}
}

// changeCursor is the keyset position of the last row of a page.
type changeCursor struct {
	At   time.Time `json:"a"`
	ID   string    `json:"i"`
	Kind string    `json:"k"`
}

func encodeChangeCursor(c changeCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeChangeCursor(s string) (changeCursor, error) {
	var c changeCursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &c) != nil || c.At.IsZero() || c.ID == "" {
		return c, fmt.Errorf("%w: bad cursor", easmchange.ErrInvalidQuery)
	}
	return c, nil
}

func (r *EASMChangeRepository) baseArgs(tenantID shared.ID, from, to time.Time) []any {
	return []any{tenantID.String(), from, to, pq.Array(EASMSurfaceTypes), pq.Array(easmChangeSkippedExposureTypes),
		pq.Array(webChangeHighKeys), pq.Array(webChangeCriticalKeys)}
}

// changeFilter narrows the feed inside each source, so a page reads only the
// rows it returns.
type changeFilter struct {
	kinds []easmchange.Kind
	// group keeps the changes of one group (kind, detail, asset).
	group *easmchange.GroupKey
	// after keeps the rows older than this position.
	after *changeCursor
	// assets keeps the changes of these assets; unlinked also those of none.
	assets   []string
	unlinked bool
}

// changeSQL builds the UNION of the sources that can match f. Each source is
// filtered on its own, and with limit > 0 returns its newest rows only.
func changeSQL(ctx context.Context, f changeFilter, scope *shared.DataScope, args []any, limit int) (string, []any) {
	scopeSQL, args := scopeClause("c.asset_id", scope, args)
	bind := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	kinds := f.kinds
	if f.group != nil {
		kinds = []easmchange.Kind{f.group.Kind}
	}
	// $4 to $7 are named here: a source left out below would leave them unused.
	where := "cardinality($4::text[]) >= 0 AND cardinality($5::text[]) >= 0 AND cardinality($6::text[]) >= 0 AND cardinality($7::text[]) >= 0"
	if len(kinds) > 0 {
		names := make([]string, 0, len(kinds))
		for _, k := range kinds {
			names = append(names, string(k))
		}
		where += " AND c.kind = ANY(" + bind(pq.Array(names)) + ")"
	}
	if g := f.group; g != nil {
		where += " AND c.detail = " + bind(g.Detail)
		if g.AssetID == "" {
			where += " AND c.asset_id IS NULL"
		} else {
			where += " AND c.asset_id = " + bind(g.AssetID) + "::uuid"
		}
	}
	if cur := f.after; cur != nil {
		at := bind(cur.At)
		where += fmt.Sprintf(" AND c.at <= %s AND (c.at, c.id, c.kind) < (%s, %s, %s)", at, at, bind(cur.ID), bind(cur.Kind))
	}
	order := ""
	if limit > 0 {
		order = " ORDER BY c.at DESC, c.id DESC, c.kind DESC LIMIT " + bind(limit)
	}
	linked, unlinked := "", ""
	if f.assets != nil {
		linked = " AND c.asset_id = ANY(" + bind(pq.Array(f.assets)) + "::uuid[])"
		if f.unlinked {
			unlinked = " AND c.asset_id IS NULL"
		}
	}
	var parts []string
	add := func(arm changeArm, assets string) {
		parts = append(parts, fmt.Sprintf("(SELECT * FROM (%s) AS c(%s) WHERE %s%s%s%s)",
			arm.sql, changeFeedColumns, where, assets, scopeSQL, order))
	}
	for _, arm := range changeArms(ctx) {
		if len(kinds) > 0 && !slices.ContainsFunc(arm.kinds, func(k easmchange.Kind) bool { return slices.Contains(kinds, k) }) {
			continue
		}
		add(arm, linked)
		if arm.unlinked && unlinked != "" {
			add(arm, unlinked)
		}
	}
	return strings.Join(parts, "\n	UNION ALL\n"), args
}

func positionOf(c easmchange.Change) changeCursor {
	return changeCursor{At: c.At, ID: c.ID, Kind: string(c.Kind)}
}

func utcDay(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// newestChanges returns the newest limit changes in [from, to) that match f.
func (r *EASMChangeRepository) newestChanges(ctx context.Context, tx *sql.Tx, tenantID shared.ID, scope *shared.DataScope,
	from, to time.Time, f changeFilter, limit int) ([]easmchange.Change, error) {
	union, args := changeSQL(ctx, f, scope, r.baseArgs(tenantID, from, to), limit)
	if union == "" {
		return nil, nil
	}
	args = append(args, limit)
	//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
	rows, err := tx.QueryContext(ctx, `SELECT c.* FROM (`+union+`) AS c
		ORDER BY c.at DESC, c.id DESC, c.kind DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("easm changes: %w", err)
	}
	defer rows.Close()
	out := []easmchange.Change{}
	for rows.Next() {
		var c easmchange.Change
		var assetID, exposureID sql.NullString
		var kind string
		var added, removed pq.StringArray
		if err := rows.Scan(&c.ID, &c.At, &assetID, &c.AssetName, &c.AssetType, &kind, &c.Detail, &c.Old, &c.New,
			&added, &removed, &c.Severity, &exposureID); err != nil {
			return nil, fmt.Errorf("easm changes scan: %w", err)
		}
		c.Kind = easmchange.Kind(kind)
		c.Added, c.Removed = added, removed
		if assetID.Valid {
			c.AssetID = &assetID.String
		}
		if exposureID.Valid {
			c.ExposureID = &exposureID.String
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// groupOf is the group a change belongs to: its UTC day, kind, detail and asset.
func groupOf(c easmchange.Change) easmchange.GroupKey {
	key := easmchange.GroupKey{Kind: c.Kind, Detail: c.Detail, Day: c.At.UTC().Format(time.DateOnly)}
	if c.AssetID != nil {
		key.AssetID = *c.AssetID
	}
	return key
}

type foldedGroup struct {
	newestID string
	count    int
}

// foldGroups counts the changes of each of the given groups and names the
// newest one. Only the assets and days of these groups are read.
func (r *EASMChangeRepository) foldGroups(ctx context.Context, tx *sql.Tx, tenantID shared.ID, scope *shared.DataScope,
	from, to time.Time, groups []easmchange.Change) (map[easmchange.GroupKey]foldedGroup, error) {
	f := changeFilter{assets: []string{}}
	lo, hi := to, from
	for _, c := range groups {
		day := utcDay(c.At)
		if day.Before(lo) {
			lo = day
		}
		if end := day.AddDate(0, 0, 1); end.After(hi) {
			hi = end
		}
		if !slices.Contains(f.kinds, c.Kind) {
			f.kinds = append(f.kinds, c.Kind)
		}
		if c.AssetID == nil {
			f.unlinked = true
		} else {
			f.assets = append(f.assets, *c.AssetID)
		}
	}
	if lo.Before(from) {
		lo = from
	}
	if hi.After(to) {
		hi = to
	}
	union, args := changeSQL(ctx, f, scope, r.baseArgs(tenantID, lo, hi), 0)
	//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
	rows, err := tx.QueryContext(ctx, `
		SELECT x.day, x.kind, x.detail, x.asset_id, x.id, x.n FROM (
			SELECT (c.at AT TIME ZONE 'UTC')::date::text AS day, c.kind, c.detail, c.asset_id, c.id,
			       count(*) OVER (PARTITION BY (c.at AT TIME ZONE 'UTC')::date, c.kind, c.detail, c.asset_id) AS n,
			       row_number() OVER (PARTITION BY (c.at AT TIME ZONE 'UTC')::date, c.kind, c.detail, c.asset_id
			                          ORDER BY c.at DESC, c.id DESC) AS rn
			FROM (`+union+`) AS c) x
		WHERE x.rn = 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("easm change groups: %w", err)
	}
	defer rows.Close()
	out := map[easmchange.GroupKey]foldedGroup{}
	for rows.Next() {
		var key easmchange.GroupKey
		var kind, id string
		var assetID sql.NullString
		var n int
		if err := rows.Scan(&key.Day, &kind, &key.Detail, &assetID, &id, &n); err != nil {
			return nil, fmt.Errorf("easm change groups scan: %w", err)
		}
		key.Kind, key.AssetID = easmchange.Kind(kind), assetID.String
		out[key] = foldedGroup{newestID: id, count: n}
	}
	return out, rows.Err()
}

// changeGroups walks the feed back from f.after until it has more than limit
// groups. A group stands at its newest change, so one whose newest change is
// not the row reached here was returned by an earlier page.
func (r *EASMChangeRepository) changeGroups(ctx context.Context, tx *sql.Tx, tenantID shared.ID, scope *shared.DataScope,
	from, to time.Time, f changeFilter, limit int) ([]easmchange.Group, error) {
	const maxBatch = 5000
	batch := max(limit*4, easmchange.MaxPageSize)
	seen := map[easmchange.GroupKey]bool{}
	out := []easmchange.Group{}
	for len(out) <= limit {
		rows, err := r.newestChanges(ctx, tx, tenantID, scope, from, to, f, batch)
		if err != nil {
			return nil, err
		}
		var first []easmchange.Change
		for _, c := range rows {
			if key := groupOf(c); !seen[key] {
				seen[key] = true
				first = append(first, c)
			}
		}
		if len(first) > 0 {
			folded, err := r.foldGroups(ctx, tx, tenantID, scope, from, to, first)
			if err != nil {
				return nil, err
			}
			for _, c := range first {
				key := groupOf(c)
				if g, ok := folded[key]; ok && g.newestID == c.ID && len(out) <= limit {
					out = append(out, easmchange.Group{Key: key, Count: g.count, Latest: c})
				}
			}
		}
		if len(rows) < batch {
			break
		}
		last := positionOf(rows[len(rows)-1])
		f.after = &last
		batch = min(batch*2, maxBatch)
	}
	return out, nil
}

// ListChanges returns one page of typed changes in [q.From, q.To), newest
// first, narrowed to the data scope (nil = unrestricted), plus the count of
// every kind in the window. Each statement is bounded; one that runs out of
// time answers easmchange.ErrTooSlow.
func (r *EASMChangeRepository) ListChanges(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, q easmchange.Query) (*easmchange.Page, error) {
	var after *changeCursor
	if q.Cursor != "" {
		cur, err := decodeChangeCursor(q.Cursor)
		if err != nil {
			return nil, err
		}
		after = &cur
	}
	page, err := r.readPage(ctx, tenantID, scope, q, after)
	if err != nil {
		return nil, readTimeout(ctx, readSurfaceChanges, easmchange.ErrTooSlow, err)
	}
	return page, nil
}

func (r *EASMChangeRepository) readPage(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, q easmchange.Query,
	after *changeCursor) (*easmchange.Page, error) {
	tx, err := beginRead(ctx, r.db.DB, interactiveReadTimeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	page := &easmchange.Page{From: q.From, To: q.To, Items: []easmchange.Change{}}
	from, to := q.From, q.To
	// A group of one day is read on that day only.
	if g := q.Group; g != nil && g.Day != "" {
		day, err := time.Parse(time.DateOnly, g.Day)
		if err != nil {
			return nil, fmt.Errorf("%w: group day must be YYYY-MM-DD", easmchange.ErrInvalidQuery)
		}
		if day.After(from) {
			from = day
		}
		if end := day.AddDate(0, 0, 1); end.Before(to) {
			to = end
		}
	}
	f := changeFilter{kinds: q.Kinds, group: q.Group, after: after}
	switch {
	case !from.Before(to): // the group's day is outside the window
	case q.Grouped:
		groups, err := r.changeGroups(ctx, tx, tenantID, scope, from, to, f, q.Limit)
		if err != nil {
			return nil, err
		}
		if len(groups) > q.Limit {
			groups = groups[:q.Limit]
			page.NextCursor = encodeChangeCursor(positionOf(groups[q.Limit-1].Latest))
		}
		page.Groups = groups
	default:
		items, err := r.newestChanges(ctx, tx, tenantID, scope, from, to, f, q.Limit+1)
		if err != nil {
			return nil, err
		}
		if len(items) > q.Limit {
			items = items[:q.Limit]
			page.NextCursor = encodeChangeCursor(positionOf(items[q.Limit-1]))
		}
		page.Items = append(page.Items, items...)
	}
	if !q.NoCounts {
		if page.Counts, page.Total, err = r.windowCounts(ctx, tx, tenantID, scope, q.From, q.To); err != nil {
			return nil, err
		}
	}
	return page, nil
}

// windowCounts counts the changes of [from, to) by kind. The totals stored per
// day are of the whole organization and its attributed inventory, so only a
// reader without a data scope asking for that gets them; days not stored, today
// and the parts of a day at the ends of the window are counted now. Everybody
// else is counted now, over their own assets.
func (r *EASMChangeRepository) windowCounts(ctx context.Context, tx *sql.Tx, tenantID shared.ID, scope *shared.DataScope,
	from, to time.Time) (map[easmchange.Kind]int, int, error) {
	counts := newKindCounts()
	live := [][2]time.Time{{from, to}}
	if scope == nil && !shared.DiscoveredAssetsIncluded(ctx) {
		var err error
		if live, err = addStoredDays(ctx, tx, tenantID, from, to, counts); err != nil {
			return nil, 0, err
		}
	}
	for _, part := range live {
		if err := r.addLiveCounts(ctx, tx, tenantID, scope, part[0], part[1], counts); err != nil {
			return nil, 0, err
		}
	}
	return counts, sumKindCounts(counts), nil
}

func newKindCounts() map[easmchange.Kind]int {
	counts := map[easmchange.Kind]int{}
	for _, k := range easmchange.AllKinds() {
		counts[k] = 0
	}
	return counts
}

func sumKindCounts(counts map[easmchange.Kind]int) int {
	total := 0
	for _, n := range counts {
		total += n
	}
	return total
}

// addStoredDays adds the stored totals of the whole days inside [from, to) and
// returns the parts of the window they do not cover.
func addStoredDays(ctx context.Context, tx *sql.Tx, tenantID shared.ID, from, to time.Time,
	counts map[easmchange.Kind]int) ([][2]time.Time, error) {
	first := utcDay(from)
	if first.Before(from) {
		first = first.AddDate(0, 0, 1)
	}
	last := utcDay(to) // exclusive
	rows, err := tx.QueryContext(ctx, `SELECT day, kind, count FROM surface_change_days
		WHERE tenant_id = $1 AND day >= $2::date AND day < $3::date`,
		tenantID.String(), first.Format(time.DateOnly), last.Format(time.DateOnly))
	if err != nil {
		return nil, fmt.Errorf("easm change days: %w", err)
	}
	defer rows.Close()
	stored := map[string]bool{}
	for rows.Next() {
		var day time.Time
		var kind string
		var n int
		if err := rows.Scan(&day, &kind, &n); err != nil {
			return nil, fmt.Errorf("easm change days scan: %w", err)
		}
		stored[day.Format(time.DateOnly)] = true
		counts[easmchange.Kind(kind)] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var live [][2]time.Time
	at := from
	for day := first; day.Before(last); day = day.AddDate(0, 0, 1) {
		if !stored[day.Format(time.DateOnly)] {
			continue
		}
		if at.Before(day) {
			live = append(live, [2]time.Time{at, day})
		}
		at = day.AddDate(0, 0, 1)
	}
	if at.Before(to) {
		live = append(live, [2]time.Time{at, to})
	}
	return live, nil
}

type rowsQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func (r *EASMChangeRepository) addLiveCounts(ctx context.Context, db rowsQueryer, tenantID shared.ID, scope *shared.DataScope,
	from, to time.Time, counts map[easmchange.Kind]int) error {
	union, args := changeSQL(ctx, changeFilter{}, scope, r.baseArgs(tenantID, from, to), 0)
	rows, err := db.QueryContext(ctx, `SELECT c.kind, count(*) FROM (`+union+`) AS c GROUP BY c.kind`, args...)
	if err != nil {
		return fmt.Errorf("easm change counts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		counts[easmchange.Kind(k)] += n
	}
	return rows.Err()
}

// CountChanges counts the typed changes in [from, to) by kind, reading every
// one of them.
func (r *EASMChangeRepository) CountChanges(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, from, to time.Time) (map[easmchange.Kind]int, int, error) {
	counts := newKindCounts()
	if err := r.addLiveCounts(ctx, r.db, tenantID, scope, from, to, counts); err != nil {
		return nil, 0, err
	}
	return counts, sumKindCounts(counts), nil
}

// changeDaysKept is how many days before today are stored: the longest window
// of the page.
const changeDaysKept = 31

// ChangeDaysDueForPlatform lists the organizations whose totals of the day
// before at are not stored yet.
func (r *EASMChangeRepository) ChangeDaysDueForPlatform(ctx context.Context, at time.Time) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.id FROM tenants t
		WHERE NOT EXISTS (SELECT 1 FROM surface_change_days d WHERE d.tenant_id = t.id AND d.day = $1::date)
		ORDER BY t.id`, utcDay(at).AddDate(0, 0, -1).Format(time.DateOnly))
	if err != nil {
		return nil, fmt.Errorf("list due surface change days: %w", err)
	}
	defer rows.Close()
	return scanFactIDs(rows)
}

// WriteChangeDays counts the organization's changes of the days before at's
// UTC day and replaces what is stored. All of them are counted again, so a
// later decision (an asset rejected, an exposure marked as a false positive)
// reaches the totals within a day.
func (r *EASMChangeRepository) WriteChangeDays(ctx context.Context, tenantID shared.ID, at time.Time) error {
	to := utcDay(at)
	from := to.AddDate(0, 0, -changeDaysKept)
	kinds := make([]string, 0, len(easmchange.AllKinds()))
	for _, k := range easmchange.AllKinds() {
		kinds = append(kinds, string(k))
	}
	union, args := changeSQL(ctx, changeFilter{}, nil, r.baseArgs(tenantID, from, to), 0)
	n := len(args)
	args = append(args, from.Format(time.DateOnly), to.Format(time.DateOnly), pq.Array(kinds))
	//nolint:gosec // G201: only placeholder numbers are formatted in
	insert := fmt.Sprintf(`
		INSERT INTO surface_change_days (tenant_id, day, kind, count)
		SELECT $1, d.day::date, k.kind, COALESCE(n.n, 0)
		FROM generate_series($%d::date, $%d::date - 1, interval '1 day') AS d(day)
		CROSS JOIN unnest($%d::text[]) AS k(kind)
		LEFT JOIN (SELECT (c.at AT TIME ZONE 'UTC')::date AS day, c.kind, count(*) AS n
		           FROM (%s) AS c GROUP BY 1, 2) n ON n.day = d.day::date AND n.kind = k.kind`,
		n+1, n+2, n+3, union)
	err := withStatementTimeout(ctx, r.db.DB, changeDaysTimeout, func(tx *sql.Tx) error {
		// Held against an organization purge until commit.
		if ok, err := shareOrganization(ctx, tx, tenantID.String()); err != nil || !ok {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM surface_change_days WHERE tenant_id = $1`, tenantID.String()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, insert, args...)
		return err
	})
	if err != nil {
		return fmt.Errorf("write surface change days: %w", err)
	}
	return nil
}

// ClaimDigest records the digest of one slot for the tenant. It reports
// false when the slot was already claimed (another replica, or an earlier
// tick), and then nothing must be sent.
func (r *EASMChangeRepository) ClaimDigest(ctx context.Context, tenantID shared.ID, slot, from time.Time, counts map[easmchange.Kind]int, total int) (bool, error) {
	b, err := json.Marshal(counts)
	if err != nil {
		return false, err
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO easm_weekly_digests (tenant_id, slot, window_from, total, counts)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, slot) DO NOTHING`, tenantID.String(), slot, from, total, b)
	if err != nil {
		return false, fmt.Errorf("claim easm digest: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseDigest gives a claimed slot back so the next tick retries it (the
// digest could not be delivered).
func (r *EASMChangeRepository) ReleaseDigest(ctx context.Context, tenantID shared.ID, slot time.Time) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM easm_weekly_digests WHERE tenant_id = $1 AND slot = $2`, tenantID.String(), slot)
	return err
}

// LastDigestAt returns when the tenant's latest digest was recorded.
func (r *EASMChangeRepository) LastDigestAt(ctx context.Context, tenantID shared.ID) (*time.Time, error) {
	var t sql.NullTime
	if err := r.db.QueryRowContext(ctx, `SELECT max(sent_at) FROM easm_weekly_digests WHERE tenant_id = $1`, tenantID.String()).Scan(&t); err != nil {
		return nil, fmt.Errorf("last easm digest: %w", err)
	}
	return nullTimeValue(t), nil
}
