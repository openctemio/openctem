package postgres

// Asset technologies and the software links that made findings
// (docs/architecture/asset-technologies.md, "Software and findings").
//
// Every current, established, non-package software link of an asset is
// named by one of its technologies (product_id). A link no reconciled set
// shows keeps its technology with in_set = false, so the asset never has
// version-match findings about a product its technologies lack. Every
// statement is pinned to the tenant.

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
)

// currentSoftwareLinkSQL is "a current link backs the technology row t":
// the link the version matcher reads (not superseded, established) and not
// a package (packages are components, not technologies).
const currentSoftwareLinkSQL = `EXISTS (SELECT 1 FROM asset_software s
	WHERE s.tenant_id = t.tenant_id AND s.asset_id = t.asset_id AND s.product_id = t.product_id
	  AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established' AND s.source <> 'package')`

// softwareLinkRow is one product's current links on an asset, folded.
type softwareLinkRow struct {
	link  assettech.SoftwareLink
	first time.Time
	last  time.Time
	// cpeKey is the product's "vendor:product" ("" without a CPE) and
	// qualifier the vendor build of the shown version.
	cpeKey    string
	qualifier string
}

// SyncSoftwareTechnologies makes the technologies of the tenant's assets
// name their current software links, in its own transaction. It locks the
// asset rows in id order first, as set reconciliation does, so the two
// never deadlock on the same asset.
func SyncSoftwareTechnologies(ctx context.Context, db *sql.DB, tenantID shared.ID, assetIDs []shared.ID) error {
	ids := uniqueIDStrings(assetIDs)
	if len(ids) == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin technology sync: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		SELECT 1 FROM assets WHERE tenant_id = $1 AND id = ANY($2::uuid[]) ORDER BY id FOR UPDATE`,
		tenantID.String(), pq.Array(ids)); err != nil {
		return fmt.Errorf("lock assets for technology sync: %w", err)
	}
	if err := syncSoftwareTechnologiesTx(ctx, tx, tenantID, ids); err != nil {
		return err
	}
	return tx.Commit()
}

func uniqueIDStrings(in []shared.ID) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, id := range in {
		if id.IsZero() {
			continue
		}
		if s := id.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

type techRowRef struct {
	key     string
	product string
	// cpeKey is the "vendor:product" of the row's CPE, "" without one.
	cpeKey string
	inSet  bool
}

// syncSoftwareTechnologiesTx links, adds and removes the software-backed
// technologies of the assets (ids, the tenant's), in tx:
//   - a row that already names a link's product, or whose name is the
//     link's technology name, gets the product (and, when no reconciled set
//     shows it, the link's version; a set's own version is never replaced);
//   - a link no row names adds a row (in_set false) with the link's
//     version, confidence and sightings, up to MaxPerAsset rows an asset;
//   - a row only a link kept goes when no current link backs it.
func syncSoftwareTechnologiesTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []string) error {
	links, err := loadSoftwareLinks(ctx, tx, tenantID, ids)
	if err != nil {
		return err
	}
	rows, err := loadTechRowRefs(ctx, tx, tenantID, ids)
	if err != nil {
		return err
	}
	sources, err := loadTechSetSources(ctx, tx, tenantID, ids)
	if err != nil {
		return err
	}
	var up, ins techWrites
	var extra extraRows
	// Two passes, so the outcome does not depend on the links' order: first
	// every link takes a row that names its product, carries its CPE
	// identity or its name; only then may a link take the row of the
	// reading it was read from, or add a row.
	matched := make([]bool, len(links))
	for i, l := range links {
		a, pid := l.link.AssetID.String(), l.link.ProductID.String()
		name := assettech.SoftwareName(l.link.Source, l.link.Evidence, l.link.Product, l.link.Version)
		if hit := pickTechRow(rows[a], pid, assettech.Key(name), l.cpeKey, ""); hit != nil {
			hit.product = pid
			up.add(a, hit.key, name, linkTechVersion(l), string(assettech.Classify(hit.key, linkTechCategory(l))), pid, l)
			extra.collect(a, pid, hit, rows[a])
			matched[i] = true
		}
	}
	for i, l := range links {
		if matched[i] {
			continue
		}
		a := l.link.AssetID.String()
		pid := l.link.ProductID.String()
		version := linkTechVersion(l)
		name := assettech.SoftwareName(l.link.Source, l.link.Evidence, l.link.Product, l.link.Version)
		key := assettech.Key(name)
		cat := linkTechCategory(l)
		if hit := pickTechRow(rows[a], pid, key, l.cpeKey, osEvidenceKey(l)); hit != nil {
			hit.product = pid
			up.add(a, hit.key, name, version, string(assettech.Classify(hit.key, cat)), pid, l)
			extra.collect(a, pid, hit, rows[a])
			continue
		}
		if key == "" || len(rows[a]) >= assettech.MaxPerAsset || hasTechKey(rows[a], key) {
			continue
		}
		w := l
		w.link.Source = sources[a+"\x00"+key]
		if w.link.Source == "" {
			w.link.Source = assettech.SoftwareSource(l.link.Source)
		}
		ins.add(a, key, name, version, string(assettech.Classify(key, cat)), pid, w)
		rows[a] = append(rows[a], &techRowRef{key: key, product: pid, cpeKey: l.cpeKey})
	}
	if err := up.update(ctx, tx, tenantID); err != nil {
		return err
	}
	if err := ins.insert(ctx, tx, tenantID); err != nil {
		return err
	}
	if err := extra.apply(ctx, tx, tenantID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM asset_technologies t
		 WHERE t.tenant_id = $1 AND t.asset_id = ANY($2::uuid[]) AND NOT t.in_set AND NOT `+currentSoftwareLinkSQL,
		tenantID.String(), pq.Array(ids)); err != nil {
		return fmt.Errorf("remove technologies no link backs: %w", err)
	}
	return nil
}

// pickTechRow is the row that stands for a link's product: one fact about
// one thing is one row, whichever source saw it. A row the reconciled set
// shows beats a row only a link kept; then a row that already names the
// product, one with the product's CPE identity, one named like the link,
// and (an operating system link) the row of the reading the link was read
// from. A row that names another product is never taken.
func pickTechRow(rows []*techRowRef, pid, key, cpeKey, evidenceKey string) *techRowRef {
	score := func(r *techRowRef) int {
		free := r.product == "" || r.product == pid
		switch {
		case r.product == pid:
			return 4
		case free && cpeKey != "" && r.cpeKey == cpeKey:
			return 3
		case free && key != "" && techKeyFold(r.key) == techKeyFold(key):
			return 2
		case free && evidenceKey != "" && r.key == evidenceKey:
			return 1
		}
		return 0
	}
	var best *techRowRef
	bestScore := 0
	for _, r := range rows {
		sc := score(r)
		if sc == 0 {
			continue
		}
		if r.inSet {
			sc += 10
		}
		if sc > bestScore {
			best, bestScore = r, sc
		}
	}
	return best
}

// techKeyFold compares names the way catalogs spell them: "linux_kernel"
// and "Linux Kernel" are one name.
func techKeyFold(k string) string { return strings.ReplaceAll(k, "_", " ") }

// osEvidenceKey is, for an operating system link, the key of the reading it
// was read from when the link is the reading's first component (the row a
// scanner named with the whole reading stands for that component); "".
func osEvidenceKey(l softwareLinkRow) string {
	if l.link.Source != software.SourceOS {
		return ""
	}
	comps := software.OSComponentsOf(l.link.Evidence)
	if len(comps) == 0 || comps[0].Vendor+":"+comps[0].Product != l.cpeKey {
		return ""
	}
	return assettech.Key(l.link.Evidence)
}

// linkTechVersion is the version a technology shows for a link: an
// operating system build as its vendor writes it ("5.14.0-570.22.1.el9_6").
func linkTechVersion(l softwareLinkRow) string {
	if l.link.Source == software.SourceOS && l.qualifier != "" && l.link.Version != "" &&
		l.cpeKey == "linux:linux_kernel" {
		return assettech.CleanVersion(l.link.Version + "-" + l.qualifier)
	}
	return assettech.CleanVersion(l.link.Version)
}

// linkTechCategory is the tool category a link's technology gets when the
// curated list does not know its name.
func linkTechCategory(l softwareLinkRow) []string {
	if l.link.Source == software.SourceOS {
		return []string{string(assettech.CategoryOperatingSystem)}
	}
	return nil
}

// extraRows are the other rows that named a product a link's row now
// stands for: a row only a link kept goes (the chosen row shows the same
// link), a set row stops naming the product (its own observation stays).
type extraRows struct {
	delAssets, delKeys, clrAssets, clrKeys []string
}

func (e *extraRows) collect(asset, pid string, hit *techRowRef, rows []*techRowRef) {
	for _, r := range rows {
		if r == hit || r.product != pid {
			continue
		}
		r.product = ""
		if r.inSet {
			e.clrAssets, e.clrKeys = append(e.clrAssets, asset), append(e.clrKeys, r.key)
		} else {
			e.delAssets, e.delKeys = append(e.delAssets, asset), append(e.delKeys, r.key)
		}
	}
}

func (e *extraRows) apply(ctx context.Context, tx *sql.Tx, tenantID shared.ID) error {
	if len(e.delAssets) > 0 {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM asset_technologies t
			 USING unnest($2::uuid[], $3::text[]) AS v(asset_id, name_key)
			 WHERE t.tenant_id = $1 AND t.asset_id = v.asset_id AND t.name_key = v.name_key AND NOT t.in_set`,
			tenantID.String(), pq.Array(e.delAssets), pq.Array(e.delKeys)); err != nil {
			return fmt.Errorf("remove duplicate software technologies: %w", err)
		}
	}
	if len(e.clrAssets) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE asset_technologies t SET product_id = NULL, updated_at = now()
			  FROM unnest($2::uuid[], $3::text[]) AS v(asset_id, name_key)
			 WHERE t.tenant_id = $1 AND t.asset_id = v.asset_id AND t.name_key = v.name_key AND t.in_set`,
			tenantID.String(), pq.Array(e.clrAssets), pq.Array(e.clrKeys)); err != nil {
			return fmt.Errorf("unlink duplicate software technologies: %w", err)
		}
	}
	return nil
}

func hasTechKey(rows []*techRowRef, key string) bool {
	for _, r := range rows {
		if r.key == key {
			return true
		}
	}
	return false
}

func loadSoftwareLinks(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []string) ([]softwareLinkRow, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT ON (s.asset_id, s.product_id)
		       s.asset_id, s.product_id, s.source, s.evidence, p.name, v.raw, v.qualifier,
		       COALESCE(p.cpe_vendor || ':' || p.cpe_product, ''),
		       max(s.confidence) OVER w, min(s.first_seen_at) OVER w, max(s.last_seen_at) OVER w
		  FROM asset_software s
		  JOIN software_products p ON p.id = s.product_id
		  JOIN software_versions v ON v.id = s.software_version_id
		 WHERE s.tenant_id = $1 AND s.asset_id = ANY($2::uuid[])
		   AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established' AND s.source <> 'package'
		WINDOW w AS (PARTITION BY s.asset_id, s.product_id)
		 ORDER BY s.asset_id, s.product_id, s.last_seen_at DESC
		 LIMIT $3`, tenantID.String(), pq.Array(ids), len(ids)*assettech.MaxListed)
	if err != nil {
		return nil, fmt.Errorf("software links of assets: %w", err)
	}
	defer rows.Close()
	var out []softwareLinkRow
	for rows.Next() {
		var a, p string
		var r softwareLinkRow
		if err := rows.Scan(&a, &p, &r.link.Source, &r.link.Evidence, &r.link.Product, &r.link.Version, &r.qualifier,
			&r.cpeKey, &r.link.Confidence, &r.first, &r.last); err != nil {
			return nil, fmt.Errorf("scan software link: %w", err)
		}
		var errA, errP error
		r.link.AssetID, errA = shared.IDFromString(a)
		r.link.ProductID, errP = shared.IDFromString(p)
		if errA != nil || errP != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func loadTechRowRefs(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []string) (map[string][]*techRowRef, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT asset_id, name_key, COALESCE(product_id::text, ''), COALESCE(cpe, ''), in_set
		  FROM asset_technologies WHERE tenant_id = $1 AND asset_id = ANY($2::uuid[])`,
		tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("technologies of assets: %w", err)
	}
	defer rows.Close()
	out := map[string][]*techRowRef{}
	for rows.Next() {
		var a, cpe string
		r := &techRowRef{}
		if err := rows.Scan(&a, &r.key, &r.product, &cpe, &r.inSet); err != nil {
			return nil, fmt.Errorf("scan technology: %w", err)
		}
		if c, err := vulnmatch.ParseCPE(cpe); err == nil && c.Vendor != vulnmatch.Any && c.Product != vulnmatch.Any {
			r.cpeKey = c.Vendor + ":" + c.Product
		}
		out[a] = append(out[a], r)
	}
	return out, rows.Err()
}

// loadTechSetSources is, per asset and technology key, the tool whose set
// element last named it: the source a row the sync adds back keeps.
func loadTechSetSources(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT asset_id, element, source_name FROM asset_attribute_set_elements
		 WHERE tenant_id = $1 AND asset_id = ANY($2::uuid[]) AND attribute = 'technologies' AND source_name <> ''
		 ORDER BY last_seen DESC
		 LIMIT $3`, tenantID.String(), pq.Array(ids), len(ids)*assettech.MaxListed)
	if err != nil {
		return nil, fmt.Errorf("technology set sources: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var a, el, src string
		if err := rows.Scan(&a, &el, &src); err != nil {
			return nil, fmt.Errorf("scan technology set source: %w", err)
		}
		k := a + "\x00" + assettech.ElementKey(el)
		if _, ok := out[k]; !ok {
			out[k] = assettech.CleanSource(src)
		}
	}
	return out, rows.Err()
}

// techWrites is a batch of technology rows for one statement.
type techWrites struct {
	assets, keys, names, versions, cats, products, sources []string
	confs                                                  []int64
	firsts, lasts                                          []time.Time
}

func (w *techWrites) add(asset, key, name, version, cat, product string, l softwareLinkRow) {
	w.assets = append(w.assets, asset)
	w.keys = append(w.keys, key)
	w.names = append(w.names, name)
	w.versions = append(w.versions, version)
	w.cats = append(w.cats, cat)
	w.products = append(w.products, product)
	w.sources = append(w.sources, l.link.Source)
	c := min(max(l.link.Confidence, 0), 100)
	w.confs = append(w.confs, int64(c))
	first, last := l.first.UTC(), l.last.UTC()
	if last.Before(first) {
		last = first
	}
	w.firsts = append(w.firsts, first)
	w.lasts = append(w.lasts, last)
}

// update links existing rows: the product always; the link's version only
// on a row no reconciled set shows, or one whose version is unknown; a
// known category is kept; the sightings widen.
func (w *techWrites) update(ctx context.Context, tx *sql.Tx, tenantID shared.ID) error {
	if len(w.assets) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE asset_technologies t SET
		       product_id = v.product_id,
		       version    = CASE WHEN t.in_set AND t.version <> '' THEN t.version ELSE v.version END,
		       category   = CASE WHEN t.category = 'other' THEN v.category ELSE t.category END,
		       first_seen = LEAST(t.first_seen, v.first_seen),
		       last_seen  = GREATEST(t.last_seen, v.last_seen),
		       updated_at = now()
		  FROM unnest($2::uuid[], $3::text[], $4::uuid[], $5::text[], $6::text[], $7::timestamptz[], $8::timestamptz[])
		       AS v(asset_id, name_key, product_id, version, category, first_seen, last_seen)
		 WHERE t.tenant_id = $1 AND t.asset_id = v.asset_id AND t.name_key = v.name_key
		   AND (t.product_id IS DISTINCT FROM v.product_id
		        OR (NOT (t.in_set AND t.version <> '') AND t.version <> v.version)
		        OR (t.category = 'other' AND v.category <> 'other')
		        OR t.first_seen > v.first_seen OR t.last_seen < v.last_seen)`,
		tenantID.String(), pq.Array(w.assets), pq.Array(w.keys), pq.Array(w.products), pq.Array(w.versions),
		pq.Array(w.cats), pq.Array(w.firsts), pq.Array(w.lasts)); err != nil {
		return fmt.Errorf("link technologies to software: %w", err)
	}
	return nil
}

// insert adds the rows only a link names (in_set false), on the tenant's
// own assets.
func (w *techWrites) insert(ctx context.Context, tx *sql.Tx, tenantID shared.ID) error {
	if len(w.assets) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, version, category, confidence, source,
		                                first_seen, last_seen, product_id, in_set)
		SELECT a.tenant_id, a.id, v.name_key, v.name, v.version, v.category, v.confidence, v.source,
		       v.first_seen, v.last_seen, v.product_id, false
		  FROM unnest($2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[], $7::int[], $8::text[],
		              $9::timestamptz[], $10::timestamptz[], $11::uuid[])
		       AS v(asset_id, name_key, name, version, category, confidence, source, first_seen, last_seen, product_id)
		  JOIN assets a ON a.tenant_id = $1 AND a.id = v.asset_id
		ON CONFLICT ON CONSTRAINT pk_asset_technologies DO NOTHING`,
		tenantID.String(), pq.Array(w.assets), pq.Array(w.keys), pq.Array(w.names), pq.Array(w.versions),
		pq.Array(w.cats), pq.Array(w.confs), pq.Array(w.sources), pq.Array(w.firsts), pq.Array(w.lasts),
		pq.Array(w.products)); err != nil {
		return fmt.Errorf("add technologies of software: %w", err)
	}
	return nil
}

// openSoftwareFindingsSQL counts, per current software link of the asset,
// the open findings on its catalog version (findings.component_id is the
// version a version-match finding was built on). Same open set as the
// asset's own figure: open status, not branch-only, not held. %s is the
// member visibility rule (or nothing for an administrator).
const openSoftwareFindingsSQL = `
	SELECT s.product_id, s.software_version_id, v.raw, COUNT(f.id)
	  FROM asset_software s
	  JOIN software_versions v ON v.id = s.software_version_id
	  LEFT JOIN findings f ON f.tenant_id = s.tenant_id AND f.asset_id = s.asset_id
	       AND f.component_id = s.software_version_id AND NOT f.branch_only AND %s%s
	 WHERE s.tenant_id = $1 AND s.asset_id = $2 AND s.source <> 'package'
	   AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established'
	 GROUP BY s.product_id, s.software_version_id, v.raw
	 ORDER BY s.product_id, v.raw
	 LIMIT $3`

// OpenSoftwareFindings (see assettech.Repository).
func (r *AssetTechnologyRepository) OpenSoftwareFindings(ctx context.Context, tenantID, assetID shared.ID, v assettech.FindingViewer) ([]assettech.SoftwareFindings, error) {
	args := []any{tenantID.String(), assetID.String(), assettech.MaxListed}
	member := ""
	if v.MemberUserID != "" {
		if _, err := shared.IDFromString(v.MemberUserID); err != nil {
			return nil, fmt.Errorf("%w: viewer", shared.ErrValidation)
		}
		member = ` AND ` + vulnerability.FindingMemberVisibilitySQL("f", "$1::uuid", "$4::uuid")
		args = append(args, v.MemberUserID)
	}
	open := vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state")
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(openSoftwareFindingsSQL, open, member), args...)
	if err != nil {
		return nil, fmt.Errorf("open findings of software: %w", err)
	}
	defer rows.Close()
	byProduct := map[string]*assettech.SoftwareFindings{}
	var order []string
	for rows.Next() {
		var p, vid, raw string
		var n int
		if err := rows.Scan(&p, &vid, &raw, &n); err != nil {
			return nil, fmt.Errorf("scan open findings of software: %w", err)
		}
		pid, errP := shared.IDFromString(p)
		version, errV := shared.IDFromString(vid)
		if errP != nil || errV != nil {
			continue
		}
		sf, ok := byProduct[p]
		if !ok {
			sf = &assettech.SoftwareFindings{ProductID: pid}
			byProduct[p] = sf
			order = append(order, p)
		}
		sf.Open += n
		sf.ComponentIDs = append(sf.ComponentIDs, version)
		sf.Versions = append(sf.Versions, raw)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]assettech.SoftwareFindings, 0, len(order))
	for _, p := range order {
		out = append(out, *byProduct[p])
	}
	return out, nil
}

// endRemovedTechnologyLinksTx marks gone (gone_at = observedAt) the current
// software links a technology made on the asset when an observation removed
// that technology from the asset's set: its source looked again and did not
// see it, and no other source still shows it (kept: the resolved set). Only
// a technology that left the set by name ends its links: a version change
// (PHP 7.4 to 8.3) keeps the old link, which the new version supersedes,
// so the matcher closes its findings as fixed by the upgrade, not as gone. A
// link seen after observedAt is left alone (an older report arriving late).
// It returns how many links it ended.
func endRemovedTechnologyLinksTx(ctx context.Context, tx *sql.Tx, tenantID, assetID shared.ID, removed, kept []string, observedAt time.Time) (int, error) {
	still := make(map[string]bool, len(kept))
	for _, e := range kept {
		still[assettech.ElementKey(e)] = true
	}
	gone := map[string]bool{}
	for _, e := range removed {
		if k := assettech.ElementKey(e); k != "" && !still[k] {
			gone[k] = true
		}
	}
	if len(gone) == 0 || observedAt.IsZero() {
		return 0, nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT s.id, s.evidence, p.name, v.raw
		  FROM asset_software s
		  JOIN software_products p ON p.id = s.product_id
		  JOIN software_versions v ON v.id = s.software_version_id
		 WHERE s.tenant_id = $1 AND s.asset_id = $2 AND s.source = 'technology'
		   AND s.superseded_at IS NULL AND s.gone_at IS NULL AND s.last_seen_at <= $3
		 LIMIT $4`, tenantID.String(), assetID.String(), observedAt.UTC(), assettech.MaxListed)
	if err != nil {
		return 0, fmt.Errorf("technology links: %w", err)
	}
	ids, err := goneLinkIDs(rows, gone)
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE asset_software SET gone_at = $3, updated_at = now()
		 WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND gone_at IS NULL`,
		tenantID.String(), pq.Array(ids), observedAt.UTC())
	if err != nil {
		return 0, fmt.Errorf("end technology links: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		// The organization's version-match findings are re-evaluated on the
		// matcher's next pass: those built on these links lose their basis
		// (observation stale), and none is created from them again.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO vuln_match_queue (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING`,
			tenantID.String()); err != nil {
			return 0, fmt.Errorf("queue the version matcher: %w", err)
		}
	}
	return int(n), nil
}

// goneLinkIDs reads the technology links and keeps the ids of those whose
// technology name is in gone. It closes rows.
func goneLinkIDs(rows *sql.Rows, gone map[string]bool) ([]string, error) {
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id, evidence, product, raw string
		if err := rows.Scan(&id, &evidence, &product, &raw); err != nil {
			return nil, fmt.Errorf("scan technology link: %w", err)
		}
		if gone[assettech.Key(assettech.SoftwareName("technology", evidence, product, raw))] {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}
