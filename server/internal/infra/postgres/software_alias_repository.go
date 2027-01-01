package postgres

// Feed product aliases and product merges. Design:
// docs/rfcs/RFC-066-inventory-vulnerability-matching.md (§5.5).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/software"
)

const (
	aliasSourceCurated = "curated"
	aliasSourceFeed    = "feed"
)

var _ software.AliasWriter = (*CVECorpusRepository)(nil)

// aliasLocks serializes every writer that can fold catalog products: the
// alias dictionary, the curated list and (through the vulnfeed checkpoint
// row, which every chunk transaction locks) the bundle importer of any
// replica. A fold that ran beside a chunk could delete a product the chunk
// is attaching new ranges to.
func aliasLocks(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('software:aliases', 66))`); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM feed_checkpoints WHERE feed = $1 FOR UPDATE`, FeedVulnFeed); err != nil {
		return fmt.Errorf("lock feed checkpoint: %w", err)
	}
	return nil
}

// pendingMerge is a fold planned by the first pass.
type pendingMerge struct {
	from, into string
	reason     mergeReason
}

// mergeReason says which entry folded a product (for the journal).
type mergeReason struct{ kind, value, basis string }

// ApplyFeedAliases (see software.AliasWriter). Two passes in one
// transaction: the first writes the aliases and plans the folds (so a
// dictionary over the fold limit is refused before any tenant row is
// touched), the second folds. Tenant rows (links, findings, VEX) are
// therefore locked only for the folds at the end. It drops the importer's
// product cache (a folded product no longer exists).
func (r *CVECorpusRepository) ApplyFeedAliases(ctx context.Context, aliases []software.FeedAlias, maxMerges int) (software.AliasResult, error) {
	var res software.AliasResult
	if len(aliases) > software.MaxFeedAliases {
		return res, fmt.Errorf("%w: %d aliases, at most %d", software.ErrInvalidAlias, len(aliases), software.MaxFeedAliases)
	}
	if len(aliases) == 0 {
		// An empty dictionary would remove every feed alias.
		return res, fmt.Errorf("%w: empty dictionary", software.ErrInvalidAlias)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := aliasLocks(ctx, tx); err != nil {
		return res, err
	}
	var merges []pendingMerge
	keepKinds, keepValues := make([]string, 0, len(aliases)), make([]string, 0, len(aliases))
	for _, a := range aliases {
		if a.Validate() != nil {
			// A malformed entry is skipped, never fatal: the rest of the
			// dictionary still applies.
			res.Skipped++
			continue
		}
		keepKinds, keepValues = append(keepKinds, a.Kind), append(keepValues, a.Value)
		m, err := applyFeedAlias(ctx, tx, a, &res)
		if err != nil {
			return res, err
		}
		if m != nil {
			merges = append(merges, *m)
			if len(merges) > maxMerges {
				return res, fmt.Errorf("%w: more than %d", software.ErrMergeLimit, maxMerges)
			}
		}
	}
	removed, err := tx.ExecContext(ctx, `
		DELETE FROM software_product_aliases a
		WHERE a.tenant_id IS NULL AND a.source = 'feed'
		  AND NOT EXISTS (SELECT 1 FROM unnest($1::text[], $2::text[]) AS k(kind, value)
		                  WHERE k.kind = a.kind AND k.value = a.value)`, pq.Array(keepKinds), pq.Array(keepValues))
	if err != nil {
		return res, fmt.Errorf("remove feed aliases: %w", err)
	}
	if n, err := removed.RowsAffected(); err == nil {
		res.Removed = int(n)
	}
	requeue := map[string]bool{}
	folded := map[string]string{} // folded product → the product it went into
	for _, m := range merges {
		if _, done := folded[m.from]; done {
			continue
		}
		into := m.into
		for hops := 0; folded[into] != "" && hops < len(folded); hops++ {
			into = folded[into]
		}
		if into == m.from {
			continue
		}
		cves, err := mergeGlobalProduct(ctx, tx, m.from, into, m.reason)
		if err != nil {
			return res, err
		}
		folded[m.from] = into
		res.Merged++
		for _, c := range cves {
			requeue[c] = true
		}
	}
	if err := requeueCVEs(ctx, tx, requeue); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit: %w", err)
	}
	res.Requeued = len(requeue)
	r.resetProductCache()
	return res, nil
}

// resetProductCache drops the importer's product id cache.
func (r *CVECorpusRepository) resetProductCache() {
	r.mu.Lock()
	r.products = map[string]string{}
	r.mu.Unlock()
}

// applyFeedAlias writes one valid alias and returns the fold it calls for
// (nil: none).
func applyFeedAlias(ctx context.Context, tx *sql.Tx, a software.FeedAlias, res *software.AliasResult) (*pendingMerge, error) {
	target, _ := software.SplitCPEAlias(a.Target)
	var curSource, curProduct string
	err := tx.QueryRowContext(ctx, `SELECT source, product_id FROM software_product_aliases
		WHERE tenant_id IS NULL AND kind = $1 AND value = $2`, a.Kind, a.Value).Scan(&curSource, &curProduct)
	switch {
	case err == nil && curSource == aliasSourceCurated:
		res.Skipped++
		return nil, nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("alias %s: %w", a.Value, err)
	}
	// The product the value names today (kind cpe: a product with that CPE
	// identity; kind purl: a global product with that package identity).
	from, fromSource, err := productNamedBy(ctx, tx, a)
	if err != nil {
		return nil, err
	}
	if from != "" && fromSource == aliasSourceCurated {
		res.Skipped++
		return nil, nil
	}
	into, err := findCanonicalProduct(ctx, tx, target)
	if err != nil {
		return nil, err
	}
	if from != "" && from != into && !a.Reviewed() {
		// Folding is irreversible for tenant links and findings, and the
		// entry is only evidence. It may fold a product whose ranges all
		// come from CNA names (the feed re-ships those ranges under the
		// canonical product anyway); a product with data of its own
		// (NVD/OSV ranges, range conditions, no ranges at all) waits for a
		// reviewed entry, and its resolution stays as it is.
		ok, err := nameDerivedOnly(ctx, tx, from)
		if err != nil {
			return nil, err
		}
		if !ok {
			res.Held++
			if len(res.HeldValues) < software.MaxHeldValues {
				res.HeldValues = append(res.HeldValues, a.Value+" -> "+a.Target)
			}
			return nil, nil
		}
	}
	if into == "" {
		if into, err = canonicalProduct(ctx, tx, target); err != nil {
			return nil, err
		}
	}
	switch {
	case curProduct == "":
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO software_product_aliases (product_id, tenant_id, kind, value, source)
			VALUES ($1, NULL, $2, $3, 'feed')`, into, a.Kind, a.Value); err != nil {
			return nil, fmt.Errorf("alias %s: %w", a.Value, err)
		}
		res.Written++
	case curProduct != into:
		if _, err := tx.ExecContext(ctx, `UPDATE software_product_aliases SET product_id = $1
			WHERE tenant_id IS NULL AND kind = $2 AND value = $3 AND source = 'feed'`, into, a.Kind, a.Value); err != nil {
			return nil, fmt.Errorf("alias %s: %w", a.Value, err)
		}
		res.Repointed++
	default:
		res.Unchanged++
	}
	if from == "" || from == into {
		return nil, nil
	}
	return &pendingMerge{from: from, into: into, reason: mergeReason{kind: a.Kind, value: a.Value, basis: a.Basis}}, nil
}

// nameDerivedOnly reports whether every range that names the product
// (directly or as a condition) comes from a CNA name (source cve5), and
// it has at least one.
func nameDerivedOnly(ctx context.Context, tx *sql.Tx, product string) (bool, error) {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM vulnerability_affected WHERE product_id = $1 AND source = 'cve5')
		AND NOT EXISTS (SELECT 1 FROM vulnerability_affected WHERE product_id = $1 AND source <> 'cve5')
		AND NOT EXISTS (SELECT 1 FROM vulnerability_affected WHERE condition_product_id = $1)`, product).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("product %s ranges: %w", product, err)
	}
	return ok, nil
}

// productNamedBy returns the global product whose own identity is the
// alias value, and its source.
func productNamedBy(ctx context.Context, tx *sql.Tx, a software.FeedAlias) (string, string, error) {
	var id, source string
	var err error
	switch a.Kind {
	case software.AliasKindCPE:
		k, _ := software.SplitCPEAlias(a.Value)
		err = tx.QueryRowContext(ctx, `SELECT id, source FROM software_products
			WHERE tenant_id IS NULL AND part = $1 AND cpe_vendor = $2 AND cpe_product = $3`,
			k.Part, k.Vendor, k.Product).Scan(&id, &source)
	default:
		err = tx.QueryRowContext(ctx, `SELECT id, source FROM software_products
			WHERE tenant_id IS NULL AND purl_type IS NOT NULL
			  AND lower('pkg:' || purl_type || '/' || CASE WHEN purl_namespace = '' THEN '' ELSE purl_namespace || '/' END || purl_name) = $1
			LIMIT 1`, a.Value).Scan(&id, &source)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("alias %s product: %w", a.Value, err)
	}
	return id, source, nil
}

// findCanonicalProduct resolves a CPE identity to its global product (a
// global CPE alias, then the product with that CPE) without creating one
// ("" when none exists).
func findCanonicalProduct(ctx context.Context, tx *sql.Tx, k software.CPEKey) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `
		SELECT id FROM (
			SELECT product_id AS id, 0 AS prio FROM software_product_aliases
			WHERE tenant_id IS NULL AND kind = 'cpe' AND value = $1
			UNION ALL
			SELECT id, 1 FROM software_products
			WHERE tenant_id IS NULL AND part = $2 AND cpe_vendor = $3 AND cpe_product = $4) c
		ORDER BY prio LIMIT 1`, k.String(), k.Part, k.Vendor, k.Product).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("product %s: %w", k, err)
	}
	return id, nil
}

// canonicalProduct resolves a CPE identity to its global product the way
// the importer does (a global CPE alias, then the product with that CPE),
// creating it (source nvd: the feed is a public source) when none exists.
func canonicalProduct(ctx context.Context, tx *sql.Tx, k software.CPEKey) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT product_id FROM software_product_aliases
		WHERE tenant_id IS NULL AND kind = 'cpe' AND value = $1`, k.String()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO software_products (part, vendor, name, cpe_vendor, cpe_product, source)
			VALUES ($1, $2, $3, $2, $4, 'nvd')
			ON CONFLICT (part, cpe_vendor, cpe_product) WHERE tenant_id IS NULL AND cpe_vendor IS NOT NULL
			DO UPDATE SET updated_at = software_products.updated_at
			RETURNING id`, k.Part, k.Vendor, displayName(k.Product), k.Product).Scan(&id)
	}
	if err != nil {
		return "", fmt.Errorf("product %s: %w", k, err)
	}
	return id, nil
}

// mergeGlobalProduct folds the global, feed-created product from into the
// global product into: its versions move (or fold into the equal version
// of into), with the links and findings that name them; its ranges, VEX
// statements, bundle keys and aliases move; from is deleted. Versions are
// evaluated again and the tenants that run into are queued. Every fold is
// journaled in software_product_merges (the folded identity, the moved
// version ids and CVEs), so an operator can split a wrong fold. It returns
// the CVEs whose ranges moved. Every row it touches keeps its tenant: a
// link or finding is repointed between two global rows, never to another
// tenant (the catalog scope triggers enforce it as well).
func mergeGlobalProduct(ctx context.Context, tx *sql.Tx, from, into string, why mergeReason) ([]string, error) {
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT count(*) = 2 FROM software_products
		WHERE id IN ($1, $2) AND tenant_id IS NULL`, from, into).Scan(&ok); err != nil {
		return nil, fmt.Errorf("merge: %w", err)
	}
	if !ok {
		return nil, errors.New("merge: both products must be global")
	}
	moved, err := unmatchedVersions(ctx, tx, from, into)
	if err != nil {
		return nil, err
	}
	steps := []struct{ name, query string }{
		// An asset can have the same version of both at one place: one row
		// stays, with what both knew and every dependency link.
		{"lock links", mergeLockLinks},
		{"link facts", mergeLinkFacts},
		{"dependency links", mergeLinkEdges},
		{"technologies", `UPDATE asset_technologies t SET product_id = $2, updated_at = now()
			FROM (SELECT DISTINCT tenant_id, asset_id FROM asset_software WHERE product_id = $1) s
			WHERE t.tenant_id = s.tenant_id AND t.asset_id = s.asset_id AND t.product_id = $1`},
		{"duplicate links", `DELETE FROM asset_software WHERE id IN (SELECT old_id FROM ` + mergeLinkMap + ` d)`},
		{"current versions", mergeCurrentVersions},
		// Versions equal to one of into's (mergeVersionMap): links and
		// findings move to it.
		{"links", `UPDATE asset_software a SET product_id = $2, software_version_id = m.new_id, updated_at = now()
			FROM ` + mergeVersionMap + ` m WHERE a.software_version_id = m.old_id`},
		{"findings", `UPDATE findings f SET component_id = m.new_id FROM ` + mergeVersionMap + ` m WHERE f.component_id = m.old_id`},
		{"versions", `DELETE FROM software_versions WHERE id IN (SELECT old_id FROM ` + mergeVersionMap + ` m)`},
		// The other versions move as they are.
		{"versions", `UPDATE software_versions SET product_id = $2, matched_at = NULL WHERE product_id = $1`},
		{"links", `UPDATE asset_software SET product_id = $2, updated_at = now() WHERE product_id = $1`},
		// into gains ranges: every version of it is evaluated again.
		{"versions", `UPDATE software_versions SET matched_at = NULL WHERE product_id = $2 AND matched_at IS NOT NULL`},
		{"version conditions", `UPDATE software_version_vulns SET condition_product_id = $2 WHERE condition_product_id = $1`},
		// A tenant's statement on into for the same subject wins over the
		// one on from (one statement per subject).
		{"duplicate vex statements", `DELETE FROM vex_statements v USING vex_statements w
			WHERE v.product_id = $1 AND w.product_id = $2 AND w.tenant_id = v.tenant_id AND w.vuln_id = v.vuln_id
			  AND COALESCE(w.asset_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE(v.asset_id, '00000000-0000-0000-0000-000000000000'::uuid)
			  AND w.versions = v.versions AND COALESCE(w.version_range, '') = COALESCE(v.version_range, '')`},
		{"vex statements", `UPDATE vex_statements SET product_id = $2, updated_at = now() WHERE product_id = $1`},
		{"bundle keys", `UPDATE cve_feed_products SET product_id = $2 WHERE product_id = $1`},
		{"aliases", `UPDATE software_product_aliases SET product_id = $2 WHERE product_id = $1 AND tenant_id IS NULL`},
		{"tenants", `INSERT INTO vuln_match_queue (tenant_id)
			SELECT DISTINCT tenant_id FROM asset_software WHERE product_id = $2
			ON CONFLICT (tenant_id) DO NOTHING`},
	}
	for _, s := range steps {
		q, args := mergeStep(s.query, from, into)
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return nil, fmt.Errorf("merge %s: %w", s.name, err)
		}
	}
	cves, err := moveRanges(ctx, tx, from, into)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO software_product_merges (from_product_id, into_product_id, from_identity, from_name, from_source,
			alias_kind, alias_value, basis, moved_version_ids, cve_ids)
		SELECT id, $2, COALESCE(part || ':' || cpe_vendor || ':' || cpe_product,
			'pkg:' || purl_type || '/' || CASE WHEN purl_namespace = '' THEN '' ELSE purl_namespace || '/' END || purl_name, ''),
			name, source, $3, $4, $5, $6, $7
		FROM software_products WHERE id = $1`,
		from, into, why.kind, why.value, why.basis, pq.Array(moved), pq.Array(append([]string{}, cves...))); err != nil {
		return nil, fmt.Errorf("merge journal: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM software_products WHERE id = $1 AND tenant_id IS NULL AND source <> 'curated'`, from); err != nil {
		return nil, fmt.Errorf("merge delete: %w", err)
	}
	return cves, nil
}

// unmatchedVersions returns the versions of from that have no equal
// version in into (they move as they are).
func unmatchedVersions(ctx context.Context, tx *sql.Tx, from, into string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM software_versions v WHERE v.product_id = $1
		AND NOT EXISTS (SELECT 1 FROM `+mergeVersionMap+` m WHERE m.old_id = v.id)`, from, into)
	if err != nil {
		return nil, fmt.Errorf("merge versions: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("merge versions: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("merge versions: %w", err)
	}
	return ids, nil
}

// requeueCVEs moves the feed cursor of the CVEs whose ranges moved, so the
// matcher evaluates the versions of their products again.
func requeueCVEs(ctx context.Context, tx *sql.Tx, set map[string]bool) error {
	if len(set) == 0 {
		return nil
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE cve_records SET synced_at = clock_timestamp() WHERE cve_id = ANY($1)`, pq.Array(ids)); err != nil {
		return fmt.Errorf("requeue cves: %w", err)
	}
	return nil
}

// mergeVersionMap pairs each version of from ($1) with the equal version of
// into ($2): same scheme, normalized (or raw) version, qualifier and
// edition.
const mergeVersionMap = `(SELECT v.id AS old_id, w.id AS new_id FROM software_versions v
	JOIN software_versions w ON w.product_id = $2 AND w.scheme = v.scheme
	 AND COALESCE(w.normalized, 'raw:' || w.raw) = COALESCE(v.normalized, 'raw:' || v.raw)
	 AND w.qualifier = v.qualifier AND w.edition = v.edition
	WHERE v.product_id = $1)`

// mergeLinkMap pairs each link of from ($1) with the link of into ($2) for
// the same version at the same place of the same asset.
const mergeLinkMap = `(SELECT a.id AS old_id, b.id AS new_id FROM ` + mergeVersionMap + ` m
	JOIN asset_software a ON a.software_version_id = m.old_id
	JOIN asset_software b ON b.software_version_id = m.new_id AND b.tenant_id = a.tenant_id
	 AND b.asset_id = a.asset_id AND b.location = a.location)`

// mergeLockLinks makes a report that is writing one of the paired links, or
// a dependency link of it, finish first.
const mergeLockLinks = `SELECT 1 FROM asset_software WHERE id IN (
		SELECT old_id FROM ` + mergeLinkMap + ` d UNION ALL SELECT new_id FROM ` + mergeLinkMap + ` d)
	ORDER BY id FOR UPDATE`

// linkStateRank orders links by how current they are, evidenceRank by how
// well the version is known (software.EvidenceClass.Rank; a package list
// first, only it has the package fields).
const (
	linkStateRank = `CASE WHEN %[1]s.superseded_at IS NOT NULL THEN 3 WHEN %[1]s.version_state = 'established' THEN 1 ELSE 2 END`
	evidenceRank  = `CASE WHEN %[1]s.source = 'package' THEN 0 ELSE
		COALESCE(array_position(ARRAY['inventory', 'sbom', 'probe', 'banner', 'heuristic'], %[1]s.evidence_class), 6) END`
)

// mergeLinkFacts gives the link that stays what both knew: the earliest
// first and the latest last sighting, the sightings of both, the state of the
// more current one and the evidence of the stronger one.
var mergeLinkFacts = `UPDATE asset_software k SET
		created_at = LEAST(o.created_at, n.created_at),
		first_seen_at = LEAST(o.first_seen_at, n.first_seen_at),
		last_seen_at = GREATEST(o.last_seen_at, n.last_seen_at),
		observed_at = CASE WHEN o.last_seen_at > n.last_seen_at THEN o.observed_at ELSE n.observed_at END,
		sightings = LEAST(o.sightings::bigint + n.sightings, 2147483647)::integer,
		gone_at = CASE WHEN o.gone_at IS NULL OR n.gone_at IS NULL THEN NULL ELSE GREATEST(o.gone_at, n.gone_at) END,
		version_state = CASE WHEN x.old_state THEN o.version_state ELSE n.version_state END,
		superseded_at = CASE WHEN x.old_state THEN o.superseded_at ELSE n.superseded_at END,
		streak = CASE WHEN x.old_state THEN o.streak ELSE n.streak END,
		streak_since = CASE WHEN x.old_state THEN o.streak_since ELSE n.streak_since END,
		source = CASE WHEN x.old_known THEN o.source ELSE n.source END,
		evidence = CASE WHEN x.old_known THEN o.evidence ELSE n.evidence END,
		evidence_class = CASE WHEN x.old_known THEN o.evidence_class ELSE n.evidence_class END,
		confidence = CASE WHEN x.old_known THEN o.confidence ELSE n.confidence END,
		port = COALESCE(n.port, o.port), transport = COALESCE(n.transport, o.transport),
		channel = CASE WHEN x.old_known THEN COALESCE(o.channel, n.channel) ELSE COALESCE(n.channel, o.channel) END,
		relationship = COALESCE(NULLIF(n.relationship, 'unknown'), NULLIF(o.relationship, 'unknown'), n.relationship, o.relationship),
		dep_scope = COALESCE(n.dep_scope, o.dep_scope), depth = COALESCE(n.depth, o.depth),
		licenses = CASE WHEN cardinality(n.licenses) > 0 THEN n.licenses ELSE o.licenses END,
		license_verdict = CASE WHEN cardinality(n.licenses) > 0 THEN n.license_verdict ELSE o.license_verdict END,
		license_rule = CASE WHEN cardinality(n.licenses) > 0 THEN n.license_rule ELSE o.license_rule END,
		updated_at = now()
	FROM ` + mergeLinkMap + ` d
	JOIN asset_software o ON o.id = d.old_id
	JOIN asset_software n ON n.id = d.new_id
	CROSS JOIN LATERAL (SELECT
		(` + fmt.Sprintf(linkStateRank, "o") + `, n.last_seen_at) < (` + fmt.Sprintf(linkStateRank, "n") + `, o.last_seen_at) AS old_state,
		(` + fmt.Sprintf(evidenceRank, "o") + `, -o.confidence) < (` + fmt.Sprintf(evidenceRank, "n") + `, -n.confidence) AS old_known) x
	WHERE k.id = d.new_id`

// mergeLinkEdges repeats the dependency links of a link that goes on the one
// that stays; a link both had is there once.
const mergeLinkEdges = `INSERT INTO asset_software_edges (tenant_id, asset_id, parent_id, child_id)
	SELECT e.tenant_id, e.asset_id, COALESCE(p.new_id, e.parent_id), COALESCE(c.new_id, e.child_id)
	FROM ` + mergeLinkMap + ` d
	JOIN asset_software_edges e ON e.parent_id = d.old_id OR e.child_id = d.old_id
	LEFT JOIN ` + mergeLinkMap + ` p ON p.old_id = e.parent_id
	LEFT JOIN ` + mergeLinkMap + ` c ON c.old_id = e.child_id
	WHERE COALESCE(p.new_id, e.parent_id) <> COALESCE(c.new_id, e.child_id)
	ON CONFLICT DO NOTHING`

// mergeCurrentVersions keeps one current version at each place where both
// products had one: the one seen last. The other becomes history. Packages
// keep both, two versions of a package can be installed.
const mergeCurrentVersions = `UPDATE asset_software k SET superseded_at = c.seen, updated_at = now()
	FROM (SELECT id, first_value(id) OVER w AS winner, first_value(last_seen_at) OVER w AS seen
		FROM asset_software
		WHERE product_id IN ($1, $2) AND source <> 'package' AND version_state = 'established'
		  AND superseded_at IS NULL AND gone_at IS NULL
		WINDOW w AS (PARTITION BY tenant_id, asset_id, location ORDER BY last_seen_at DESC, confidence DESC, id)) c
	WHERE k.id = c.id AND c.id <> c.winner`

// mergeStep returns a merge step with only the parameters it names ($1
// from, $2 into): PostgreSQL cannot type a parameter a statement does not
// use.
func mergeStep(query, from, into string) (string, []any) {
	hasFrom, hasInto := strings.Contains(query, "$1"), strings.Contains(query, "$2")
	switch {
	case hasFrom && hasInto:
		return query, []any{from, into}
	case hasInto:
		return strings.ReplaceAll(query, "$2", "$1"), []any{into}
	case hasFrom:
		return query, []any{from}
	}
	return query, nil
}

func setOf(ids []string) map[string]bool {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// moveRanges repoints the ranges (and range conditions) of from to into and
// returns the CVEs they belong to.
func moveRanges(ctx context.Context, tx *sql.Tx, from, into string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH p AS (UPDATE vulnerability_affected SET product_id = $2 WHERE product_id = $1 RETURNING cve_id),
		     c AS (UPDATE vulnerability_affected SET condition_product_id = $2 WHERE condition_product_id = $1 RETURNING cve_id)
		SELECT cve_id FROM p UNION SELECT cve_id FROM c`, from, into)
	if err != nil {
		return nil, fmt.Errorf("merge ranges: %w", err)
	}
	defer rows.Close()
	var cves []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("merge ranges: %w", err)
		}
		cves = append(cves, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("merge ranges: %w", err)
	}
	return cves, nil
}
