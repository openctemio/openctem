package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vulncatalog"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
)

// SoftwareMatchRepository is the storage of the inventory vulnerability
// matcher (RFC-066). Version evaluation touches global rows only; every
// tenant method filters on the tenant.
type SoftwareMatchRepository struct {
	db *DB
	// catalog answers the product ranges; vulncatalog.ErrUnavailable from
	// it stops the matcher's unit of work.
	catalog vulncatalog.Reader
}

// NewSoftwareMatchRepository creates a SoftwareMatchRepository that reads
// ranges through the Postgres vulnerability catalog reader.
func NewSoftwareMatchRepository(db *DB) *SoftwareMatchRepository {
	return &SoftwareMatchRepository{db: db, catalog: NewVulnCatalogReader(db)}
}

// WithVulnCatalog sets the vulnerability catalog reader (the configured
// mode's reader).
func (r *SoftwareMatchRepository) WithVulnCatalog(c vulncatalog.Reader) *SoftwareMatchRepository {
	r.catalog = c
	return r
}

var _ softwarematch.Store = (*SoftwareMatchRepository)(nil)

// matcherOwnedSQL selects findings the matcher created and no scanner has
// reported since: only these does it close or reopen.
const matcherOwnedSQL = `f.tool_name = '` + softwarematch.ToolName + `'
	AND COALESCE(f.last_seen_tool, f.tool_name) = '` + softwarematch.ToolName + `'`

// PendingVersions (see softwarematch.Store).
func (r *SoftwareMatchRepository) PendingVersions(ctx context.Context, limit int) ([]softwarematch.Version, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, product_id, raw, scheme, edition FROM software_versions
		WHERE matched_at IS NULL AND tenant_id IS NULL AND normalized IS NOT NULL
		ORDER BY created_at LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("pending versions: %w", err)
	}
	defer rows.Close()
	var out []softwarematch.Version
	for rows.Next() {
		var v softwarematch.Version
		var id, pid, scheme string
		if err := rows.Scan(&id, &pid, &v.Raw, &scheme, &v.Edition); err != nil {
			return nil, fmt.Errorf("pending versions: %w", err)
		}
		v.ID, v.ProductID, v.Scheme = shared.MustIDFromString(id), shared.MustIDFromString(pid), vulnmatch.Scheme(scheme)
		out = append(out, v)
	}
	return out, rows.Err()
}

// RangesForProduct (see softwarematch.Store) reads the vulnerability
// catalog.
func (r *SoftwareMatchRepository) RangesForProduct(ctx context.Context, productID shared.ID) ([]softwarematch.AffectedRange, error) {
	stored, err := r.catalog.Ranges(ctx, productID)
	if err != nil {
		return nil, fmt.Errorf("product ranges: %w", err)
	}
	out := make([]softwarematch.AffectedRange, len(stored))
	for i, a := range stored {
		out[i] = softwarematch.AffectedRange{ID: a.LegacyID, Range: a.Range}
	}
	return out, nil
}

// ReplaceVersionVulns (see softwarematch.Store).
func (r *SoftwareMatchRepository) ReplaceVersionVulns(ctx context.Context, versionID shared.ID, vulns []softwarematch.VersionVuln) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return false, err
	}
	before, err := versionVulnKeys(ctx, tx, versionID)
	if err != nil {
		return false, err
	}
	after := make([]string, 0, len(vulns))
	cves := make([]string, 0, len(vulns))
	affected := make([]int64, 0, len(vulns))
	texts := make([]string, 0, len(vulns))
	all := make([]bool, 0, len(vulns))
	adj := make([]int, 0, len(vulns))
	reasons := make([]string, 0, len(vulns))
	conds := make([]sql.NullString, 0, len(vulns))
	for _, v := range vulns {
		after = append(after, fmt.Sprintf("%s|%t|%d", v.CVEID, v.AllVersions, v.Adjustment))
		cves = append(cves, v.CVEID)
		affected = append(affected, v.AffectedID)
		texts = append(texts, clipStr(v.RangeText, 200))
		all = append(all, v.AllVersions)
		adj = append(adj, v.Adjustment)
		reasons = append(reasons, strings.Join(v.Reasons, ","))
		var c sql.NullString
		if v.ConditionProductID != nil {
			c = sql.NullString{String: v.ConditionProductID.String(), Valid: true}
		}
		conds = append(conds, c)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM software_version_vulns WHERE software_version_id = $1`, versionID.String()); err != nil {
		return false, fmt.Errorf("version vulns: %w", err)
	}
	if len(vulns) > 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO software_version_vulns (software_version_id, cve_id, affected_id, range_text,
				all_versions, adjustment, reasons, condition_product_id)
			SELECT $1, c, a, t, al, ad, CASE WHEN rs = '' THEN '{}'::text[] ELSE string_to_array(rs, ',') END, cp
			FROM unnest($2::text[], $3::bigint[], $4::text[], $5::bool[], $6::int[], $7::text[], $8::uuid[])
				AS u(c, a, t, al, ad, rs, cp)
			ON CONFLICT (software_version_id, cve_id) DO NOTHING`,
			versionID.String(), pq.Array(cves), pq.Array(affected), pq.Array(texts), pq.Array(all),
			pq.Array(adj), pq.Array(reasons), pq.Array(conds)); err != nil {
			return false, fmt.Errorf("version vulns: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE software_versions SET matched_at = now()
		WHERE id = $1 AND tenant_id IS NULL`, versionID.String()); err != nil {
		return false, fmt.Errorf("version evaluated: %w", err)
	}
	sort.Strings(before)
	sort.Strings(after)
	changed := strings.Join(before, ";") != strings.Join(after, ";")
	if changed {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO vuln_match_queue (tenant_id)
			SELECT DISTINCT tenant_id FROM asset_software WHERE software_version_id = $1
			ON CONFLICT (tenant_id) DO NOTHING`, versionID.String()); err != nil {
			return false, fmt.Errorf("queue tenants: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit: %w", err)
	}
	return changed, nil
}

// versionVulnKeys reads the stored results of a version as comparable keys.
func versionVulnKeys(ctx context.Context, tx *sql.Tx, versionID shared.ID) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT cve_id || '|' || all_versions::text || '|' || adjustment::text
		FROM software_version_vulns WHERE software_version_id = $1`, versionID.String())
	if err != nil {
		return nil, fmt.Errorf("version vulns: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("version vulns: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ResetVersionsForCVEsSince (see softwarematch.Store). A feed page writes
// many CVEs with the same synced_at, so the batch always ends on a whole
// timestamp: every CVE synced at the boundary is included.
func (r *SoftwareMatchRepository) ResetVersionsForCVEsSince(ctx context.Context, since time.Time, limit int) (time.Time, int, error) {
	var boundary sql.NullTime
	if err := r.db.QueryRowContext(ctx, `
		SELECT max(synced_at) FROM (
			SELECT synced_at FROM cve_records WHERE synced_at > $1 ORDER BY synced_at LIMIT $2
		) b`, since, limit).Scan(&boundary); err != nil {
		return since, 0, fmt.Errorf("feed delta: %w", err)
	}
	if !boundary.Valid {
		return since, 0, nil
	}
	res, err := execWithTimeout(ctx, r.db.DB, timeoutBatch, `
		WITH c AS (SELECT cve_id FROM cve_records WHERE synced_at > $1 AND synced_at <= $2)
		UPDATE software_versions v SET matched_at = NULL
		WHERE v.tenant_id IS NULL AND v.normalized IS NOT NULL AND v.matched_at IS NOT NULL
		  AND (v.product_id IN (SELECT a.product_id FROM vulnerability_affected a JOIN c ON c.cve_id = a.cve_id)
		    OR v.id IN (SELECT m.software_version_id FROM software_version_vulns m JOIN c ON c.cve_id = m.cve_id))`,
		since, boundary.Time)
	if err != nil {
		return since, 0, fmt.Errorf("feed delta: %w", err)
	}
	n, _ := res.RowsAffected()
	return boundary.Time, int(n), nil
}

// State (see softwarematch.Store); the zero time when unset.
func (r *SoftwareMatchRepository) State(ctx context.Context, name string) (time.Time, error) {
	var at time.Time
	err := r.db.QueryRowContext(ctx, `SELECT at FROM vuln_match_state WHERE name = $1`, name).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("matcher state: %w", err)
	}
	return at, nil
}

// SetState (see softwarematch.Store).
func (r *SoftwareMatchRepository) SetState(ctx context.Context, name string, at time.Time) error {
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO vuln_match_state (name, at) VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET at = EXCLUDED.at, updated_at = now()`, name, at); err != nil {
		return fmt.Errorf("matcher state: %w", err)
	}
	return nil
}

// QueueTenants (see softwarematch.Store).
func (r *SoftwareMatchRepository) QueueTenants(ctx context.Context, tenantIDs []shared.ID) error {
	if len(tenantIDs) == 0 {
		return nil
	}
	ids := make([]string, len(tenantIDs))
	for i, id := range tenantIDs {
		ids[i] = id.String()
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO vuln_match_queue (tenant_id) SELECT DISTINCT unnest($1::uuid[])
		ON CONFLICT (tenant_id) DO NOTHING`, pq.Array(ids)); err != nil {
		return fmt.Errorf("queue tenants: %w", err)
	}
	return nil
}

// QueueAllTenantsWithSoftware (see softwarematch.Store).
func (r *SoftwareMatchRepository) QueueAllTenantsWithSoftware(ctx context.Context) (int, error) {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO vuln_match_queue (tenant_id) SELECT DISTINCT tenant_id FROM asset_software
		ON CONFLICT (tenant_id) DO NOTHING`)
	if err != nil {
		return 0, fmt.Errorf("queue tenants: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// DequeueTenants (see softwarematch.Store).
func (r *SoftwareMatchRepository) DequeueTenants(ctx context.Context, limit int) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS MATERIALIZED (
			SELECT tenant_id FROM vuln_match_queue ORDER BY queued_at LIMIT $1 FOR UPDATE SKIP LOCKED)
		DELETE FROM vuln_match_queue WHERE tenant_id IN (SELECT tenant_id FROM due)
		RETURNING tenant_id::text`, limit)
	if err != nil {
		return nil, fmt.Errorf("dequeue tenants: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("dequeue tenants: %w", err)
		}
		out = append(out, shared.MustIDFromString(s))
	}
	return out, rows.Err()
}

// TenantMatches (see softwarematch.Store).
func (r *SoftwareMatchRepository) TenantMatches(ctx context.Context, tenantID shared.ID, currentSince time.Time, limit int) ([]softwarematch.Match, error) {
	return r.matches(ctx, `s.tenant_id = $1 AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established' AND s.last_seen_at >= $2`, limit,
		tenantID.String(), currentSince)
}

// AssetMatches (see softwarematch.Store).
func (r *SoftwareMatchRepository) AssetMatches(ctx context.Context, tenantID, assetID shared.ID) ([]softwarematch.Match, error) {
	return r.matches(ctx, `s.tenant_id = $1 AND s.asset_id = $2 AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established'`, 10_000,
		tenantID.String(), assetID.String())
}

// matches reads current links joined with their versions' matches; where
// must filter on the tenant ($1) and uses $2; $3 is the limit.
func (r *SoftwareMatchRepository) matches(ctx context.Context, where string, limit int, a1, a2 any) ([]softwarematch.Match, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.asset_id, `+assetdom.InternetFacingSQL("a")+`,
			s.confidence, s.location, COALESCE(s.port, 0), COALESCE(s.transport, ''), s.evidence,
			p.id, p.name, p.vendor, v.id, v.raw, v.qualifier,
			m.cve_id, COALESCE(m.affected_id, 0), m.range_text, m.all_versions, m.adjustment, m.reasons,
			m.condition_product_id::text,
			(m.condition_product_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM asset_software c
				WHERE c.tenant_id = s.tenant_id AND c.asset_id = s.asset_id
				  AND c.product_id = m.condition_product_id AND c.superseded_at IS NULL AND c.gone_at IS NULL)),
			r.description, COALESCE(r.severity, ''), r.cvss_score, COALESCE(r.cvss_vector, ''), r.cwes,
			(k.cve_id IS NOT NULL), COALESCE(e.epss_score, 0),
			s.source = 'package', COALESCE(v.purl, ''),
			a.name, a.asset_type, a.created_at,
			s.source, COALESCE(p.cpe_vendor, ''), COALESCE(p.cpe_product, '')
		FROM asset_software s
		JOIN assets a ON a.id = s.asset_id AND a.tenant_id = s.tenant_id
		JOIN software_products p ON p.id = s.product_id
		JOIN software_versions v ON v.id = s.software_version_id
		JOIN software_version_vulns m ON m.software_version_id = s.software_version_id
		JOIN cve_records r ON r.cve_id = m.cve_id AND r.status <> 'Rejected'
		LEFT JOIN kev_catalog k ON k.cve_id = m.cve_id
		LEFT JOIN epss_scores e ON e.cve_id = m.cve_id
		WHERE `+where+`
		ORDER BY s.asset_id, m.cve_id
		LIMIT $3`, a1, a2, limit)
	if err != nil {
		return nil, fmt.Errorf("tenant matches: %w", err)
	}
	defer rows.Close()
	var out []softwarematch.Match
	for rows.Next() {
		var m softwarematch.Match
		var asset, pid, vid string
		var cond sql.NullString
		var desc sql.NullString
		var score sql.NullFloat64
		var reasons, cwes []string
		var source, cpeVendor, cpeProduct string
		if err := rows.Scan(&asset, &m.InternetFacing, &m.LinkConfidence, &m.Location, &m.Port, &m.Transport, &m.Evidence,
			&pid, &m.Product, &m.Vendor, &vid, &m.Version, &m.Qualifier,
			&m.Result.CVEID, &m.Result.AffectedID, &m.Result.RangeText, &m.Result.AllVersions, &m.Result.Adjustment,
			pq.Array(&reasons), &cond, &m.ConditionMet,
			&desc, &m.CVE.Severity, &score, &m.CVE.CVSSVector, pq.Array(&cwes),
			&m.CVE.InKEV, &m.CVE.EPSS, &m.Package, &m.PURL,
			&m.AssetName, &m.AssetType, &m.AssetCreatedAt,
			&source, &cpeVendor, &cpeProduct); err != nil {
			return nil, fmt.Errorf("tenant matches: %w", err)
		}
		if !osLinkMatchable(source, cpeVendor, cpeProduct, m.Version, m.Qualifier) {
			// An operating system build its vendor patches in place: its
			// CVEs come from the scanner's checks, not from the version.
			continue
		}
		m.AssetID, m.ProductID, m.VersionID = shared.MustIDFromString(asset), shared.MustIDFromString(pid), shared.MustIDFromString(vid)
		m.Result.Reasons = reasons
		if cond.Valid {
			id := shared.MustIDFromString(cond.String)
			m.Result.ConditionProductID = &id
		}
		m.CVE.ID = m.Result.CVEID
		m.CVE.Description = desc.String
		if score.Valid {
			s := score.Float64
			m.CVE.CVSSScore = &s
		}
		m.CVE.CWEs = cwes
		out = append(out, m)
	}
	return out, rows.Err()
}

// MatcherFindings (see softwarematch.Store).
func (r *SoftwareMatchRepository) MatcherFindings(ctx context.Context, tenantID shared.ID) ([]softwarematch.MatcherFinding, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id, f.asset_id, COALESCE(f.cve_id, ''), f.fingerprint, f.status, f.observation_state = 'stale',
			f.metadata->'version_match'->>'product_id', f.metadata->'version_match'->>'version_id',
			COALESCE(f.metadata->'version_match'->>'location', ''), COALESCE(r.status = 'Rejected', false), f.created_at
		FROM findings f
		LEFT JOIN cve_records r ON r.cve_id = f.cve_id
		WHERE f.tenant_id = $1 AND `+matcherOwnedSQL+` AND f.asset_id IS NOT NULL
		LIMIT 200000`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("matcher findings: %w", err)
	}
	defer rows.Close()
	var out []softwarematch.MatcherFinding
	for rows.Next() {
		var f softwarematch.MatcherFinding
		var id, asset string
		var pid, vid sql.NullString
		if err := rows.Scan(&id, &asset, &f.CVEID, &f.Fingerprint, &f.Status, &f.Stale, &pid, &vid, &f.Location, &f.CVERejected, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("matcher findings: %w", err)
		}
		f.ID, f.AssetID = shared.MustIDFromString(id), shared.MustIDFromString(asset)
		if p, err := shared.IDFromString(pid.String); pid.Valid && err == nil {
			f.ProductID = &p
		}
		if v, err := shared.IDFromString(vid.String); vid.Valid && err == nil {
			f.VersionID = &v
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// RekeyMatcherFinding (see softwarematch.Store). The fingerprint alias
// trigger keeps From as an alias of the finding; the unique index and the
// NOT EXISTS guard decide a race, and losing it is not an error.
func (r *SoftwareMatchRepository) RekeyMatcherFinding(ctx context.Context, tenantID shared.ID, k softwarematch.Rekey) (bool, error) {
	if k.From == "" || k.To == "" || k.From == k.To || len(k.IdentityKey) == 0 || k.FindingID.IsZero() || k.ComponentID.IsZero() {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE findings f
		SET fingerprint = $3, fingerprint_version = $4, identity_key = $5::jsonb, component_id = $6, updated_at = NOW()
		WHERE f.tenant_id = $1 AND f.id = $7 AND f.fingerprint = $2 AND `+matcherOwnedSQL+`
		  AND NOT EXISTS (SELECT 1 FROM findings c WHERE c.tenant_id = $1 AND c.fingerprint = $3)`,
		tenantID.String(), k.From, k.To, k.Version, string(k.IdentityKey), k.ComponentID.String(), k.FindingID.String())
	if err != nil {
		if isUniqueViolation(err) {
			return false, nil
		}
		return false, fmt.Errorf("rekey matcher finding: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// OpenCVEsOnAssets (see softwarematch.Store).
func (r *SoftwareMatchRepository) OpenCVEsOnAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID]map[string]bool, error) {
	out := map[shared.ID]map[string]bool{}
	if len(assetIDs) == 0 {
		return out, nil
	}
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.asset_id, upper(f.cve_id) FROM findings f
		WHERE f.tenant_id = $1 AND f.asset_id = ANY($2::uuid[]) AND f.cve_id IS NOT NULL AND f.cve_id <> ''
		  AND `+vulnerability.OpenStatusSQL("f.status"), tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("open cves: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var asset, cve string
		if err := rows.Scan(&asset, &cve); err != nil {
			return nil, fmt.Errorf("open cves: %w", err)
		}
		a := shared.MustIDFromString(asset)
		if out[a] == nil {
			out[a] = map[string]bool{}
		}
		out[a][cve] = true
	}
	return out, rows.Err()
}

// ExistingFingerprints (see softwarematch.Store).
func (r *SoftwareMatchRepository) ExistingFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(fingerprints) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT fingerprint FROM findings WHERE tenant_id = $1 AND fingerprint = ANY($2)`,
		tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("existing fingerprints: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("existing fingerprints: %w", err)
		}
		out[fp] = true
	}
	return out, rows.Err()
}

// osLinkMatchable reports whether a link's version may be matched against
// version ranges: every link but an operating system build its vendor
// patches in place (software.OSVersionMatchable).
func osLinkMatchable(source, cpeVendor, cpeProduct, version, qualifier string) bool {
	return source != software.SourceOS || software.OSVersionMatchable(cpeVendor, cpeProduct, version, qualifier)
}

// LinkStates (see softwarematch.Store).
func (r *SoftwareMatchRepository) LinkStates(ctx context.Context, tenantID shared.ID, keys []softwarematch.LinkKey, currentSince time.Time) (map[softwarematch.LinkKey]softwarematch.LinkInfo, error) {
	out := make(map[softwarematch.LinkKey]softwarematch.LinkInfo, len(keys))
	for _, k := range keys {
		var evaluated sql.NullBool
		var currentSource, product, from, qualifier, cpeVendor, cpeProduct sql.NullString
		// The finding's own version still counts as current while it is
		// not superseded, established or candidate: a version seen
		// recently and not displaced is not disproven.
		err := r.db.QueryRowContext(ctx, `
			SELECT
				(SELECT source FROM asset_software WHERE tenant_id = $1 AND asset_id = $2 AND product_id = $3
					AND software_version_id = $4 AND location = $5 AND superseded_at IS NULL AND gone_at IS NULL AND last_seen_at >= $6
					ORDER BY last_seen_at DESC LIMIT 1),
				(SELECT matched_at IS NOT NULL FROM software_versions WHERE id = $4 AND (tenant_id IS NULL OR tenant_id = $1)),
				(SELECT name FROM software_products WHERE id = $3 AND (tenant_id IS NULL OR tenant_id = $1)),
				(SELECT raw FROM software_versions WHERE id = $4 AND (tenant_id IS NULL OR tenant_id = $1)),
				(SELECT qualifier FROM software_versions WHERE id = $4 AND (tenant_id IS NULL OR tenant_id = $1)),
				(SELECT cpe_vendor FROM software_products WHERE id = $3 AND (tenant_id IS NULL OR tenant_id = $1)),
				(SELECT cpe_product FROM software_products WHERE id = $3 AND (tenant_id IS NULL OR tenant_id = $1))`,
			tenantID.String(), k.AssetID.String(), k.ProductID.String(), k.VersionID.String(), k.Location, currentSince).
			Scan(&currentSource, &evaluated, &product, &from, &qualifier, &cpeVendor, &cpeProduct)
		if err != nil {
			return nil, fmt.Errorf("link state: %w", err)
		}
		current := currentSource.Valid
		info := softwarematch.LinkInfo{State: softwarematch.LinkGone, VersionEvaluated: evaluated.Valid && evaluated.Bool,
			Product: product.String, FromVersion: from.String}
		if current {
			info.State = softwarematch.LinkCurrent
			if !osLinkMatchable(currentSource.String, cpeVendor.String, cpeProduct.String, from.String, qualifier.String) {
				// The matcher no longer reads this build's version: its
				// missing match says nothing about the CVE, so a finding
				// made before stays as it is (never closed as fixed).
				info.VersionEvaluated = false
			}
			out[k] = info
			continue
		}
		// Only an established version displaces the finding's one; a
		// candidate (seen, not yet trusted) never does.
		var now softwarematch.VersionSighting
		var vid string
		err = r.db.QueryRowContext(ctx, `
			SELECT s.software_version_id, v.raw, s.source, s.evidence_class, s.confidence, s.sightings,
				s.first_seen_at, s.last_seen_at, v.matched_at IS NOT NULL
			FROM asset_software s
			JOIN software_versions v ON v.id = s.software_version_id AND (v.tenant_id IS NULL OR v.tenant_id = s.tenant_id)
			WHERE s.tenant_id = $1 AND s.asset_id = $2 AND s.product_id = $3 AND s.software_version_id <> $4
			  AND s.location = $5 AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established' AND s.last_seen_at >= $6
			ORDER BY s.last_seen_at DESC
			LIMIT 1`,
			tenantID.String(), k.AssetID.String(), k.ProductID.String(), k.VersionID.String(), k.Location, currentSince).
			Scan(&vid, &now.Version, &now.Source, &now.Class, &now.Confidence, &now.Sightings, &now.FirstSeen, &now.LastSeen, &now.Evaluated)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return nil, fmt.Errorf("link state: %w", err)
		default:
			now.VersionID = shared.MustIDFromString(vid)
			info.State, info.Now = softwarematch.LinkUpgraded, &now
		}
		out[k] = info
	}
	return out, nil
}

// UpdateObservedVersion (see softwarematch.Store). Only the version fields
// of the finding's version_match evidence, its component and (when it is
// still the matcher's own) the version in its title change; the status,
// closure and timestamps of the finding do not.
func (r *SoftwareMatchRepository) UpdateObservedVersion(ctx context.Context, tenantID shared.ID, refs []softwarematch.ObservedVersionRef) (int, error) {
	total := 0
	for _, ref := range refs {
		if ref.FindingID.IsZero() || ref.ProductID.IsZero() || ref.VersionID.IsZero() {
			continue
		}
		patch, err := json.Marshal(map[string]string{
			"product_id": ref.ProductID.String(), "version_id": ref.VersionID.String(),
			"version": ref.Version, "qualifier": ref.Qualifier,
		})
		if err != nil {
			return total, fmt.Errorf("observed version: %w", err)
		}
		res, err := r.db.ExecContext(ctx, `
			UPDATE findings f
			SET metadata = jsonb_set(f.metadata, '{version_match}', COALESCE(f.metadata->'version_match', '{}'::jsonb) || $3::jsonb),
			    -- The title names the version it is observed on now, when it is
			    -- still the matcher's own ("CVE in Product version").
			    title = CASE WHEN f.title = f.rule_id || ' in ' || (f.metadata->'version_match'->>'product') || ' ' || (f.metadata->'version_match'->>'version')
			                 THEN f.rule_id || ' in ' || (f.metadata->'version_match'->>'product') || ' ' || $6::text ELSE f.title END,
			    component_id = $4, updated_at = NOW()
			WHERE f.tenant_id = $1 AND f.id = $2 AND `+matcherOwnedSQL+`
			  AND `+vulnerability.OpenStatusSQL("f.status")+`
			  AND f.metadata->'version_match'->>'version_id' IS DISTINCT FROM $5`,
			tenantID.String(), ref.FindingID.String(), string(patch), ref.VersionID.String(), ref.VersionID.String(), ref.Version)
		if err != nil {
			return total, fmt.Errorf("observed version: %w", err)
		}
		n, _ := res.RowsAffected()
		total += int(n)
	}
	return total, nil
}

// CancelVersionProposals (see softwarematch.Store).
func (r *SoftwareMatchRepository) CancelVersionProposals(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (int, error) {
	if len(findingIDs) == 0 {
		return 0, nil
	}
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE finding_closure_proposals
		SET state = 'canceled', reason = 'seen_again', decided_at = now()
		WHERE tenant_id = $1 AND state = 'pending' AND method = 'source_reported'
		  AND evidence->>'source' = 'software_inventory' AND finding_id = ANY($2::uuid[])`,
		tenantID.String(), pq.Array(ids))
	if err != nil {
		return 0, fmt.Errorf("cancel version proposals: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// softwarematchVerification is how a matcher close is proven: the inventory
// (the source) reports another installed version, or the advisory changed.
const softwarematchVerification = string(vulnerability.VerificationSourceReported)

// CloseFindings (see softwarematch.Store). The status re-check in the
// UPDATE leaves alone a finding someone triaged, or a scanner reported,
// since it was read.
func (r *SoftwareMatchRepository) CloseFindings(ctx context.Context, tenantID shared.ID, ids []shared.ID, kind softwarematch.CloseKind) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var set, from string
	switch kind {
	case softwarematch.CloseVersionChanged:
		set, from = `status = 'resolved', resolution = 'auto_fixed', closure_reason = 'fixed', verification = '`+softwarematchVerification+`', resolved_at = NOW()`, autoCloseableSQL("f")
	case softwarematch.CloseNotObserved:
		// Not seen lately is stale, not fixed: the status stays.
		set, from = `observation_state = 'stale'`, `f.status IN `+staleFromSQL
	case softwarematch.CloseAdvisoryUpdated:
		set, from = `status = 'false_positive', resolution = 'advisory_updated', closure_reason = 'detection_error', verification = '`+softwarematchVerification+`', resolved_at = NOW()`, autoCloseableSQL("f")
	default:
		return nil, fmt.Errorf("unknown close kind %q", kind)
	}
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	still := ` AND NOT ` + severalToolsSeeSQL("f")
	if kind == softwarematch.CloseNotObserved {
		still = "" // the status stays
	}
	return r.updateFindings(ctx, findingTransition{
		Source: "vulnmatch", Reason: string(kind), ActorName: "system: software vulnerability matcher",
		Message: "The software vulnerability matcher re-evaluated the installed version",
	}, `
		UPDATE findings f SET `+set+`, updated_at = NOW()
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND `+matcherOwnedSQL+`
		  AND `+from+still+`
		RETURNING f.id::text`, tenantID, ids)
}

// ReopenFindings (see softwarematch.Store): only findings the matcher itself
// closed as fixed (the version changed) reopen; an open finding it marked
// stale becomes present again.
func (r *SoftwareMatchRepository) ReopenFindings(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return r.updateFindings(ctx, findingTransition{
		Source: "vulnmatch", Reason: "matched_again", ActorName: "system: software vulnerability matcher",
		Message: "The software vulnerability matcher matched it again",
	}, `
		UPDATE findings f SET
			status = CASE WHEN f.status IN `+regressionReopenFromSQL+` THEN 'confirmed' ELSE f.status END,
			resolution = CASE WHEN f.status IN `+regressionReopenFromSQL+` THEN NULL ELSE f.resolution END,
			resolved_at = CASE WHEN f.status IN `+regressionReopenFromSQL+` THEN NULL ELSE f.resolved_at END,
			observation_state = 'present', updated_at = NOW()
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND `+matcherOwnedSQL+`
		  AND ((f.status IN `+regressionReopenFromSQL+` AND f.closure_reason = 'fixed' AND f.verification = '`+softwarematchVerification+`')
		       OR (f.status IN `+staleFromSQL+` AND f.observation_state = 'stale'))
		RETURNING f.id::text`, tenantID, ids)
}

func (r *SoftwareMatchRepository) updateFindings(ctx context.Context, t findingTransition, query string, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	out, err := r.db.queryIDsWithTransition(ctx, t, query, tenantID.String(), pq.Array(strs))
	if err != nil {
		return nil, fmt.Errorf("matcher findings update: %w", err)
	}
	return out, nil
}

// EnsureDefinitions (see softwarematch.Store): a CVE nobody reported yet
// gets its global catalog row from the corpus (origin nvd); an identity stub
// a report created is filled from the corpus; any other existing row is left
// as it is.
func (r *SoftwareMatchRepository) EnsureDefinitions(ctx context.Context, cves []softwarematch.CVEInfo) (map[string]shared.ID, error) {
	out := map[string]shared.ID{}
	if len(cves) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(cves))
	for _, c := range cves {
		ids = append(ids, c.ID)
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO vulnerabilities (cve_id, external_id, namespace, kind, title, description, severity,
			cvss_score, cvss_vector, cvss_version, published_at, modified_at, origin,
			epss_score, epss_percentile, cisa_kev_date_added, cisa_kev_due_date, exploit_available)
		SELECT c.cve_id, c.cve_id, 'CVE', 'vulnerability', LEFT(c.cve_id, 500), c.description,
			`+corpusSeveritySQL+`,
			c.cvss_score, c.cvss_vector, c.cvss_version, c.published_at, c.last_modified_at, 'nvd',
			e.epss_score, ec.percentile, k.date_added::timestamptz, k.due_date::timestamptz, (k.cve_id IS NOT NULL)
		FROM cve_records c
		LEFT JOIN epss_scores e ON e.cve_id = c.cve_id
		LEFT JOIN epss_percentile_curve ec ON ec.score = e.epss_score
		LEFT JOIN kev_catalog k ON k.cve_id = c.cve_id
		WHERE c.cve_id = ANY($1)
		ON CONFLICT (cve_id) DO NOTHING`, pq.Array(ids)); err != nil {
		return nil, fmt.Errorf("ensure definitions: %w", err)
	}
	if _, err := fillCatalogStubsFromCorpus(ctx, r.db, ids); err != nil {
		return nil, fmt.Errorf("ensure definitions: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id, cve_id FROM vulnerabilities WHERE cve_id = ANY($1) AND tenant_id IS NULL`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("ensure definitions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, cve string
		if err := rows.Scan(&id, &cve); err != nil {
			return nil, fmt.Errorf("ensure definitions: %w", err)
		}
		out[cve] = shared.MustIDFromString(id)
	}
	return out, rows.Err()
}

// FindingLink returns the software link a version-match finding of the
// tenant was built on (nil when the finding is not one, or records no
// product and version). The link's source and port come from asset_software
// when the link still exists; LastSeenTool says whether a scanner has
// reported the finding since.
func (r *SoftwareMatchRepository) FindingLink(ctx context.Context, tenantID, findingID shared.ID) (*softwarematch.FindingLink, error) {
	var asset, pid, vid, loc, product, version, source, lastTool sql.NullString
	var port sql.NullInt64
	err := r.db.QueryRowContext(ctx, `
		SELECT f.asset_id, f.metadata->'version_match'->>'product_id', f.metadata->'version_match'->>'version_id',
			COALESCE(f.metadata->'version_match'->>'location', ''), COALESCE(f.metadata->'version_match'->>'product', ''),
			COALESCE(f.metadata->'version_match'->>'version', ''), s.source, s.port,
			COALESCE(f.last_seen_tool, f.tool_name)
		FROM findings f
		LEFT JOIN asset_software s ON s.tenant_id = f.tenant_id AND s.asset_id = f.asset_id
			AND s.product_id::text = f.metadata->'version_match'->>'product_id'
			AND s.software_version_id::text = f.metadata->'version_match'->>'version_id'
			AND s.location = COALESCE(f.metadata->'version_match'->>'location', '')
		WHERE f.tenant_id = $1 AND f.id = $2 AND f.tool_name = '`+softwarematch.ToolName+`' AND f.asset_id IS NOT NULL
		LIMIT 1`, tenantID.String(), findingID.String()).
		Scan(&asset, &pid, &vid, &loc, &product, &version, &source, &port, &lastTool)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("finding software link: %w", err)
	}
	link := &softwarematch.FindingLink{LastSeenTool: lastTool.String}
	a, aok := parseOptionalID(asset.String)
	p, pok := parseOptionalID(pid.String)
	v, vok := parseOptionalID(vid.String)
	if !aok || !pok || !vok {
		// No usable software link; the latest sighting still tells whether
		// a scanner reported the finding since.
		return link, nil
	}
	link.AssetID, link.ProductID, link.VersionID = a, p, v
	link.Location, link.Product, link.Version = loc.String, product.String, version.String
	link.Source, link.Port = source.String, int(port.Int64)
	return link, nil
}

// parseOptionalID parses an id stored as text; ok is false when it is not one.
func parseOptionalID(s string) (shared.ID, bool) {
	id, err := shared.IDFromString(s)
	return id, err == nil
}

// ObservedSince returns the versions of a product the tenant's asset was
// seen running at a location since the given time, the current one first.
func (r *SoftwareMatchRepository) ObservedSince(ctx context.Context, tenantID, assetID, productID shared.ID, location string, since time.Time) ([]softwarematch.ObservedVersion, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.software_version_id, v.raw, v.scheme, v.edition, v.normalized IS NOT NULL, s.last_seen_at, s.superseded_at IS NOT NULL
		FROM asset_software s
		JOIN software_versions v ON v.id = s.software_version_id AND (v.tenant_id IS NULL OR v.tenant_id = s.tenant_id)
		WHERE s.tenant_id = $1 AND s.asset_id = $2 AND s.product_id = $3 AND s.location = $4 AND s.last_seen_at >= $5
		ORDER BY (s.superseded_at IS NULL) DESC, s.last_seen_at DESC
		LIMIT 5`, tenantID.String(), assetID.String(), productID.String(), location, since)
	if err != nil {
		return nil, fmt.Errorf("observed versions: %w", err)
	}
	defer rows.Close()
	var out []softwarematch.ObservedVersion
	for rows.Next() {
		var o softwarematch.ObservedVersion
		var id, scheme string
		if err := rows.Scan(&id, &o.Raw, &scheme, &o.Edition, &o.Comparable, &o.LastSeenAt, &o.Superseded); err != nil {
			return nil, fmt.Errorf("observed versions: %w", err)
		}
		o.VersionID, o.Scheme = shared.MustIDFromString(id), vulnmatch.Scheme(scheme)
		out = append(out, o)
	}
	return out, rows.Err()
}

// jsonTextArraySQL reads a JSONB property that should be an array of strings
// as text[] (anything else reads as empty).
func jsonTextArraySQL(expr string) string {
	return `ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(` + expr + `) = 'array' THEN ` + expr + ` ELSE '[]'::jsonb END))`
}

// HostingFacts returns, for the tenant's assets among ids, what the inventory
// holds about where each is served from (softwarematch.HostFacts): its name,
// host, CNAME target, addresses, network holder and CDN, and for an address
// the CNAME targets of the tenant's names that resolve to it. Tenant-scoped:
// names of another tenant never attribute an address.
func (r *SoftwareMatchRepository) HostingFacts(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]softwarematch.HostFacts, error) {
	out := make(map[shared.ID]softwarematch.HostFacts, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	strs := make([]string, 0, len(ids))
	for _, id := range ids {
		strs = append(strs, id.String())
	}
	addrs, err := r.hostingAssets(ctx, tenantID, strs, out)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return out, nil
	}
	keys := make([]string, 0, len(addrs))
	for k := range addrs {
		keys = append(keys, k)
	}
	nrows, err := r.db.QueryContext(ctx, `
		SELECT ip, COALESCE(n.properties->>'cname_target', '')
		FROM assets n, unnest(`+jsonTextArraySQL("n.properties->'ip_addresses'")+`) AS ip
		WHERE n.tenant_id = $1 AND n.deleted_at IS NULL AND n.asset_type IN ('domain', 'subdomain')
		  AND ip = ANY($2)
		LIMIT 10000`, tenantID.String(), pq.Array(keys))
	if err != nil {
		return nil, fmt.Errorf("hosting names: %w", err)
	}
	defer nrows.Close()
	for nrows.Next() {
		var ip, cname string
		if err := nrows.Scan(&ip, &cname); err != nil {
			return nil, fmt.Errorf("hosting names: %w", err)
		}
		for _, aid := range addrs[ip] {
			f := out[aid]
			f.NameCNAMEs = append(f.NameCNAMEs, cname)
			out[aid] = f
		}
	}
	return out, nrows.Err()
}

// hostingAssets fills out with the facts of the tenant's assets among ids and
// returns, per address an asset names as its host, the assets naming it.
func (r *SoftwareMatchRepository) hostingAssets(ctx context.Context, tenantID shared.ID, ids []string,
	out map[shared.ID]softwarematch.HostFacts,
) (map[string][]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.id, a.name, COALESCE(a.properties->>'host', ''), COALESCE(a.properties->>'cname_target', ''),
			`+jsonTextArraySQL("a.properties->'ip_addresses'")+`,
			COALESCE(a.properties->>'asn_org', a.properties->'ip_address'->>'asn_org', ''),
			COALESCE(a.properties->>'cdn', '')
		FROM assets a
		WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("hosting facts: %w", err)
	}
	defer rows.Close()
	addrs := map[string][]shared.ID{}
	for rows.Next() {
		var (
			id string
			f  softwarematch.HostFacts
		)
		if err := rows.Scan(&id, &f.Name, &f.Host, &f.CNAME, pq.Array(&f.Addresses), &f.ASNOrg, &f.CDN); err != nil {
			return nil, fmt.Errorf("hosting facts: %w", err)
		}
		aid := shared.MustIDFromString(id)
		out[aid] = f
		host := f.Host
		if host == "" {
			host = f.Name
		}
		if ip := hostAddress(host); ip != "" {
			addrs[ip] = append(addrs[ip], aid)
		}
	}
	return addrs, rows.Err()
}

// hostAddress returns the address a "host[:port][/transport]" value names,
// or "" when it names a host name.
func hostAddress(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.Index(v, "/"); i >= 0 {
		v = v[:i]
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	a, err := netip.ParseAddr(strings.Trim(v, "[]"))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}
