package postgres

// Reads for the attack surface suggestion cards (research/117). Every query
// is tenant-scoped; a non-nil data scope narrows the rows (and the names
// shown with them) to the caller's assets exactly as the asset list does.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/easm"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ easm.SuggestionStore = (*AttributionRepository)(nil)

// AddressesBehindNames lists the tenant's address assets that domain or
// subdomain assets resolve to (resolves_to), in the caller's data scope,
// unless a person decided the address is anything but confirmed (rejected,
// dependency, monitor only, sent back to review). AllNames are every
// resolving name of the tenant (used only to tell shared hosting);
// VisibleNames those in the caller's data scope.
func (r *AttributionRepository) AddressesBehindNames(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]easm.AddressBehindNames, error) {
	if limit <= 0 {
		return nil, nil
	}
	args := []any{tenantID.String()}
	visible := "TRUE"
	if scope != nil {
		var sargs []any
		visible, sargs = dataScopeCondAt("src.id", scope, len(args)+1)
		args = append(args, sargs...)
	}
	sc, args := scopeClause("ip.id", scope, args)
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, `
		SELECT ip.id, ip.name, COALESCE(ip.properties, '{}'::jsonb), ip.first_seen,
		       array_agg(DISTINCT lower(src.name)),
		       COALESCE(array_agg(DISTINCT lower(src.name)) FILTER (WHERE `+visible+`), '{}'),
		       COALESCE(array_agg(DISTINCT src.id::text) FILTER (WHERE `+visible+`), '{}')
		FROM assets ip
		JOIN asset_relationships rel ON rel.tenant_id = ip.tenant_id AND rel.target_asset_id = ip.id
			AND rel.relationship_type = 'resolves_to'
		JOIN assets src ON src.id = rel.source_asset_id AND src.tenant_id = ip.tenant_id AND src.deleted_at IS NULL
			AND src.asset_type IN ('domain', 'subdomain')
		LEFT JOIN asset_attributions aa ON aa.asset_id = ip.id AND aa.tenant_id = ip.tenant_id
		WHERE ip.tenant_id = $1 AND ip.asset_type = 'ip_address' AND ip.deleted_at IS NULL
		  AND (aa.asset_id IS NULL OR aa.state = 'confirmed'
		       OR (aa.state IN ('discovered', 'needs_review', 'candidate') AND aa.decided_at IS NULL))`+sc+fmt.Sprintf(`
		GROUP BY ip.id, ip.name, ip.properties, ip.first_seen
		ORDER BY ip.name
		LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("list addresses behind names: %w", err)
	}
	defer rows.Close()
	var out []easm.AddressBehindNames
	nameIDs := map[string][]string{} // address asset id -> its visible names' ids
	for rows.Next() {
		var (
			a   easm.AddressBehindNames
			raw []byte
			ids []string
		)
		if err := rows.Scan(&a.AssetID, &a.Address, &raw, &a.FirstSeen, pq.Array(&a.AllNames), pq.Array(&a.VisibleNames), pq.Array(&ids)); err != nil {
			return nil, err
		}
		a.Props = map[string]any{}
		_ = json.Unmarshal(raw, &a.Props)
		nameIDs[a.AssetID] = ids
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := r.fillAddressPorts(ctx, tenantID, out, nameIDs); err != nil {
		return nil, err
	}
	if err := r.fillNetworkLookup(ctx, tenantID, out); err != nil {
		return nil, err
	}
	return out, nil
}

// networkLookupCapability is the coverage capability that finds an
// address's network (run by sensors).
const networkLookupCapability = "lookup.asn"

// fillNetworkLookup sets each row's Lookup from the coverage ledger,
// tenant-scoped (no row: the lookup is not planned yet).
func (r *AttributionRepository) fillNetworkLookup(ctx context.Context, tenantID shared.ID, rows []easm.AddressBehindNames) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]string, 0, len(rows))
	for _, a := range rows {
		ids = append(ids, a.AssetID)
	}
	q, err := r.db.QueryContext(ctx, `
		SELECT asset_id::text, state, COALESCE(NULLIF(reason, ''), last_outcome), last_error, last_attempt_at
		FROM asset_coverage
		WHERE tenant_id = $1 AND capability = $2 AND vantage = '' AND asset_id::text = ANY($3)`,
		tenantID.String(), networkLookupCapability, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("network lookups of addresses: %w", err)
	}
	defer q.Close()
	byID := map[string]easm.LedgerLookup{}
	for q.Next() {
		var (
			id string
			l  easm.LedgerLookup
			at sql.NullTime
		)
		if err := q.Scan(&id, &l.State, &l.Reason, &l.LastError, &at); err != nil {
			return err
		}
		if at.Valid {
			t := at.Time
			l.LastAttemptAt = &t
		}
		byID[id] = l
	}
	if err := q.Err(); err != nil {
		return err
	}
	for i := range rows {
		rows[i].Lookup = byID[rows[i].AssetID]
	}
	return nil
}

// RequeueNetworkLookup makes the network lookup of the tenant's address
// assets due now (a pair already queued is left alone; a missing pair is
// created due). Only active, not deleted address assets of the tenant are
// touched.
func (r *AttributionRepository) RequeueNetworkLookup(ctx context.Context, tenantID shared.ID, assetIDs []string) (int, error) {
	if len(assetIDs) == 0 {
		return 0, nil
	}
	var n int
	err := r.db.QueryRowContext(ctx, `
		WITH a AS (
			SELECT id FROM assets
			WHERE tenant_id = $1 AND id::text = ANY($3) AND asset_type = 'ip_address'
			  AND deleted_at IS NULL AND status = 'active'
		), up AS (
			INSERT INTO asset_coverage (tenant_id, asset_id, capability, vantage, state, next_due_at)
			SELECT $1, a.id, $2, '', 'due', now() FROM a
			ON CONFLICT (tenant_id, asset_id, capability, vantage) DO UPDATE
			SET state = 'due', reason = '', next_due_at = now(), fail_streak = 0, updated_at = now()
			WHERE asset_coverage.state <> 'queued'
			RETURNING 1
		)
		SELECT count(*) FROM up`, tenantID.String(), networkLookupCapability, pq.Array(assetIDs)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("requeue network lookups: %w", err)
	}
	return n, nil
}

// fillAddressPorts sets each row's Ports: the ports asset_services records
// on the address asset or on its visible names, tenant-scoped.
func (r *AttributionRepository) fillAddressPorts(ctx context.Context, tenantID shared.ID, rows []easm.AddressBehindNames, nameIDs map[string][]string) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]string, 0, len(rows)*2)
	for _, a := range rows {
		ids = append(ids, a.AssetID)
		ids = append(ids, nameIDs[a.AssetID]...)
	}
	q, err := r.db.QueryContext(ctx, `
		SELECT asset_id::text, array_agg(DISTINCT port)
		FROM asset_services
		WHERE tenant_id = $1 AND asset_id::text = ANY($2)
		GROUP BY asset_id`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("ports behind addresses: %w", err)
	}
	defer q.Close()
	ports := map[string][]int64{}
	for q.Next() {
		var (
			id string
			ps []int64
		)
		if err := q.Scan(&id, pq.Array(&ps)); err != nil {
			return err
		}
		ports[id] = ps
	}
	if err := q.Err(); err != nil {
		return err
	}
	for i := range rows {
		seen := map[int]bool{}
		for _, id := range append([]string{rows[i].AssetID}, nameIDs[rows[i].AssetID]...) {
			for _, p := range ports[id] {
				if p > 0 && p <= 65535 && !seen[int(p)] {
					seen[int(p)] = true
					rows[i].Ports = append(rows[i].Ports, int(p))
				}
			}
		}
		slices.Sort(rows[i].Ports)
	}
	return nil
}

// ConfirmedByPerson lists the tenant's domain, subdomain and address assets
// a person confirmed, in the caller's data scope, most recent decision
// first.
func (r *AttributionRepository) ConfirmedByPerson(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]easm.SuggestionAsset, error) {
	if limit <= 0 {
		return nil, nil
	}
	args := []any{tenantID.String()}
	sc, args := scopeClause("a.id", scope, args)
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.id, a.name, a.asset_type
		FROM asset_attributions aa
		JOIN assets a ON a.id = aa.asset_id AND a.tenant_id = aa.tenant_id AND a.deleted_at IS NULL
		WHERE aa.tenant_id = $1 AND aa.state = 'confirmed' AND aa.decided_at IS NOT NULL
		  AND a.asset_type IN ('domain', 'subdomain', 'ip_address')`+sc+fmt.Sprintf(`
		ORDER BY aa.decided_at DESC, a.id
		LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("list confirmed assets: %w", err)
	}
	defer rows.Close()
	var out []easm.SuggestionAsset
	for rows.Next() {
		var (
			a   easm.SuggestionAsset
			typ string
		)
		if err := rows.Scan(&a.AssetID, &a.Name, &typ); err != nil {
			return nil, err
		}
		a.TargetType = easm.SuggestionTargetType(typ)
		out = append(out, a)
	}
	return out, rows.Err()
}

// NamesResolvingTo maps each of the tenant's address assets among
// addressIDs to the lower-cased names of the tenant's live domain and
// subdomain assets that resolve to it (resolves_to). Tenant-scoped on every
// table; ids of another tenant or unknown ids are absent. For the
// shared-hosting guardrail (RFC-054 §16).
func (r *AttributionRepository) NamesResolvingTo(ctx context.Context, tenantID shared.ID, addressIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(addressIDs) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT rel.target_asset_id::text, array_agg(DISTINCT lower(src.name))
		FROM asset_relationships rel
		JOIN assets src ON src.id = rel.source_asset_id AND src.tenant_id = rel.tenant_id AND src.deleted_at IS NULL
			AND src.asset_type IN ('domain', 'subdomain')
		WHERE rel.tenant_id = $1 AND rel.relationship_type = 'resolves_to'
		  AND rel.target_asset_id::text = ANY($2)
		GROUP BY rel.target_asset_id`, tenantID.String(), pq.Array(addressIDs))
	if err != nil {
		return nil, fmt.Errorf("names resolving to addresses: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id    string
			names []string
		)
		if err := rows.Scan(&id, pq.Array(&names)); err != nil {
			return nil, err
		}
		out[id] = names
	}
	return out, rows.Err()
}

var _ scopeapp.RecordedAddressReader = (*AttributionRepository)(nil)

// RecordedAddresses returns the addresses the inventory records for the
// tenant's live assets named in names, or under one of parents: the address
// assets they resolve to (resolves_to), the addresses a machine has
// (asset_ip_addresses, kept by triggers) and ip_addresses of every type: the
// table leaves out names and services. An address may come more than once.
// For exclusions only (AddressesOf serves the web-port cap). Both lists are in
// lower case without a trailing dot. Most names are stored in that form and
// are compared as they are, exact ones through the name index; the few others
// (not every asset type stores its name in lower case) come from
// idx_assets_name_other_form.
//
// A parent is matched by the end of the name, one test per length: LIKE with
// a list of patterns reads the trigram index once per pattern, which took
// minutes for 50 of them on 250,000 assets.
//
// An asset is also read for its other names (otherNamesSQL), with the name that
// was asked for and its kind.
//
// The ids are given to the joins as an array: the planner cannot estimate the
// names in another form and would read every link of the tenant for a few names.
func (r *AttributionRepository) RecordedAddresses(ctx context.Context, tenantID shared.ID, names, parents []string) ([]scopedom.RecordedAddress, error) {
	if len(names) == 0 && len(parents) == 0 {
		return nil, nil
	}
	args := []any{tenantID.String(), pq.Array(names), pq.Array(asset.AddressPropertyKeys())}
	byLen := map[int][]string{}
	for _, p := range parents {
		p = "." + p
		n := utf8.RuneCountInString(p)
		byLen[n] = append(byLen[n], p)
	}
	lens := slices.Sorted(maps.Keys(byLen))
	under := ""
	for _, n := range lens {
		args = append(args, pq.Array(byLen[n]))
		under += fmt.Sprintf(" OR right(n, %d) = ANY($%d::text[])", n, len(args))
	}
	//nolint:gosec // G202: built from constants, lengths and placeholders; every value is bound
	rows, err := r.db.QueryContext(ctx, `
		WITH src AS MATERIALIZED (
			SELECT id, name, CASE WHEN properties ?| $3::text[] THEN properties END AS props, '' AS other
			  FROM (SELECT * FROM (SELECT id, name, properties, name AS n FROM assets
			                        WHERE tenant_id = $1 AND deleted_at IS NULL) stored
			         WHERE n = ANY($2::text[])`+under+`
			        UNION ALL
			        SELECT * FROM (SELECT id, name, properties, rtrim(lower(name), '.') AS n FROM assets
			                        WHERE tenant_id = $1 AND deleted_at IS NULL AND name <> rtrim(lower(name), '.')) other
			         WHERE n = ANY($2::text[])`+under+`) a
			UNION ALL
			SELECT a.id, o.n, CASE WHEN a.properties ?| $3::text[] THEN a.properties END, o.kind
			  FROM (SELECT * FROM (`+otherNamesSQL+`) x WHERE n = ANY($2::text[])`+under+`) o
			  JOIN assets a ON a.tenant_id = $1 AND a.id = o.asset_id AND a.deleted_at IS NULL)
		SELECT s.name, s.other, ip.name, COALESCE(rel.last_verified, rel.created_at), NULL
		  FROM src s
		  JOIN asset_relationships rel ON rel.tenant_id = $1 AND rel.source_asset_id = s.id AND rel.relationship_type = 'resolves_to'
		       AND rel.source_asset_id = ANY(ARRAY(SELECT id FROM src))
		  JOIN assets ip ON ip.tenant_id = $1 AND ip.id = rel.target_asset_id AND ip.asset_type = 'ip_address' AND ip.deleted_at IS NULL
		UNION ALL
		SELECT s.name, s.other, host(x.addr), NULL, NULL
		  FROM src s JOIN asset_ip_addresses x ON x.tenant_id = $1 AND x.asset_id = s.id
		       AND x.asset_id = ANY(ARRAY(SELECT id FROM src))
		UNION ALL
		SELECT s.name, s.other, NULL, NULL, (SELECT jsonb_object_agg(k, s.props->k) FROM unnest($3::text[]) k WHERE s.props ? k)::text
		  FROM src s WHERE s.props IS NOT NULL`, args...)
	if err != nil {
		return nil, fmt.Errorf("recorded addresses of names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []scopedom.RecordedAddress
	for rows.Next() {
		var (
			name       string
			other      scopedom.OtherNameKind
			addr, prop sql.NullString
			seen       sql.NullTime
		)
		if err := rows.Scan(&name, &other, &addr, &seen, &prop); err != nil {
			return nil, fmt.Errorf("recorded addresses of names: %w", err)
		}
		if addr.Valid {
			out = append(out, scopedom.RecordedAddress{Name: name, Address: addr.String, SeenAt: seen.Time, Other: other})
			continue
		}
		var props map[string]any
		if err := json.Unmarshal([]byte(prop.String), &props); err != nil {
			return nil, fmt.Errorf("recorded addresses of %q: %w", name, err)
		}
		for _, a := range asset.IPAddresses(props) {
			out = append(out, scopedom.RecordedAddress{Name: name, Address: a, Other: other})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("recorded addresses of names: %w", err)
	}
	return out, nil
}

// AddressesOf maps each of the given names (matched case-insensitively) to
// the names of the tenant's live address assets the tenant's live domain or
// subdomain asset of that name resolves to (resolves_to). Tenant-scoped on
// every table; a name with no such asset or relation is absent. For the
// web-port cap of a name's port scan (RFC-054 §16).
//
// An address inside a shared provider range has no asset and no edge
// (research/531: it is recorded on the name), so the name's current
// ip_addresses are read too and the shared ones among them are added: a
// name served by a provider stays capped to the web ports even when it also
// resolves to a dedicated address. Other addresses come from the edges
// only, as before.
func (r *AttributionRepository) AddressesOf(ctx context.Context, tenantID shared.ID, names []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(names) == 0 {
		return out, nil
	}
	lower := make([]string, 0, len(names))
	for _, n := range names {
		lower = append(lower, strings.ToLower(strings.TrimSpace(n)))
	}
	// Names are stored normalized (lower case, asset.NormalizeName): an exact
	// match uses idx_assets_name_tenant_unique instead of scanning every asset.
	rows, err := r.db.QueryContext(ctx, `
		SELECT src.name,
		       COALESCE((SELECT array_agg(DISTINCT ip.name)
		                   FROM asset_relationships rel
		                   JOIN assets ip ON ip.id = rel.target_asset_id AND ip.tenant_id = src.tenant_id
		                        AND ip.deleted_at IS NULL AND ip.asset_type = 'ip_address'
		                  WHERE rel.tenant_id = src.tenant_id AND rel.source_asset_id = src.id
		                    AND rel.relationship_type = 'resolves_to'), '{}'),
		       COALESCE((SELECT array_agg(DISTINCT e)
		                   FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(src.properties->'ip_addresses') = 'array'
		                        THEN src.properties->'ip_addresses' ELSE '[]'::jsonb END) e), '{}')
		FROM assets src
		WHERE src.tenant_id = $1 AND src.deleted_at IS NULL AND src.asset_type IN ('domain', 'subdomain')
		  AND src.name = ANY($2)`, tenantID.String(), pq.Array(lower))
	if err != nil {
		return nil, fmt.Errorf("addresses of names: %w", err)
	}
	defer rows.Close()
	c := edgeaddr.Default()
	for rows.Next() {
		var (
			name         string
			linked, prop []string
		)
		if err := rows.Scan(&name, pq.Array(&linked), pq.Array(&prop)); err != nil {
			return nil, err
		}
		addrs := linked
		for _, a := range prop {
			if _, ok := c.SharedFrontEnd(a); ok && !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) > 0 {
			out[name] = append(out[name], addrs...)
		}
	}
	return out, rows.Err()
}

// OpenPortsOfNames maps each of the given names (matched case-insensitively,
// keyed lower-case) to the port numbers of the live open TCP ports of the
// live addresses the tenant's live domain or subdomain asset of that name
// resolves to (name resolves_to address exposes open_port). Tenant-scoped on
// every table; a name with none is absent. For the coverage HTTP probe of a
// name (scan.NamePortReader).
func (r *AttributionRepository) OpenPortsOfNames(ctx context.Context, tenantID shared.ID, names []string) (map[string][]int, error) {
	out := map[string][]int{}
	if len(names) == 0 {
		return out, nil
	}
	lower := make([]string, 0, len(names))
	for _, n := range names {
		lower = append(lower, strings.ToLower(strings.TrimSpace(n)))
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT lower(src.name), array_agg(DISTINCT (p.properties->>'port')::int)
		FROM assets src
		JOIN asset_relationships rel ON rel.tenant_id = src.tenant_id AND rel.source_asset_id = src.id
			AND rel.relationship_type = 'resolves_to'
		JOIN assets ip ON ip.id = rel.target_asset_id AND ip.tenant_id = src.tenant_id AND ip.deleted_at IS NULL
			AND ip.asset_type = 'ip_address'
		JOIN asset_relationships rp ON rp.tenant_id = src.tenant_id AND rp.source_asset_id = ip.id
			AND rp.relationship_type = 'exposes'
		JOIN assets p ON p.id = rp.target_asset_id AND p.tenant_id = src.tenant_id AND p.deleted_at IS NULL
			AND p.status = 'active' AND p.asset_type = 'service' AND p.sub_type = 'open_port'
		WHERE src.tenant_id = $1 AND src.deleted_at IS NULL AND src.asset_type IN ('domain', 'subdomain')
		  AND lower(src.name) = ANY($2)
		  AND COALESCE(p.properties->>'port', '') ~ '^[0-9]{1,5}$'
		  AND COALESCE(NULLIF(p.properties->>'transport', ''), NULLIF(p.properties->>'protocol', ''), 'tcp') = 'tcp'
		GROUP BY lower(src.name)`, tenantID.String(), pq.Array(lower))
	if err != nil {
		return nil, fmt.Errorf("open ports of names: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			name  string
			ports []int64
		)
		if err := rows.Scan(&name, pq.Array(&ports)); err != nil {
			return nil, err
		}
		for _, p := range ports {
			out[name] = append(out[name], int(p))
		}
	}
	return out, rows.Err()
}
