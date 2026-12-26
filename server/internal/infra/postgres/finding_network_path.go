package postgres

// The network path of a scan is part of the place it looked at: 10.0.0.5
// through a proxy pool and 10.0.0.5 without one may be two machines
// (docs/specs/proxy-pool-destination.md). Only internal targets are compared:
// a public address is the same machine on every path.

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"

	"github.com/lib/pq"
	"github.com/openctemio/contract/addrscope"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// sourcePathAssumed is the timeline source of NoteAssumedPath.
const sourcePathAssumed = "path_assumed"

// jobPathSQL is the network path of the last claim of command row c, NULL
// when that claim has none.
func jobPathSQL(c string) string {
	return `CASE WHEN ` + c + `.network_path_epoch = ` + c + `.lease_epoch THEN ` + c + `.network_path END`
}

// hostScope says where a host is, as far as the platform knows.
type hostScope int

const (
	hostUnplaced hostScope = iota // a name without a known address
	hostInternal
	hostPublic
)

// pathJudge compares the path of one run with the paths of earlier jobs.
type pathJudge struct {
	hadPool bool
	run     string // path of the run, "" when not recorded
}

// route is how a job reached an internal target. A job without a recorded
// path went directly when the organization never had a proxy pool (assumed);
// otherwise its route is not known ("").
func (j *pathJudge) route(path string) (route string, assumed bool) {
	if path == "" && !j.hadPool {
		return command.NetworkPathDirect, true
	}
	return command.InternalRoute(path), false
}

// sameRoute reports whether the run goes to an internal target the way the
// earlier job did, and whether that rests on an earlier path that was taken as
// direct. Where the target is does not matter then: no address is needed.
func (j *pathJudge) sameRoute(earlier string) (same, assumed bool) {
	was, assumed := j.route(earlier)
	is, _ := j.route(j.run)
	return was != "" && was == is, assumed
}

func (r *FindingRepository) newPathJudge(ctx context.Context, tenantID, commandID shared.ID) (*pathJudge, error) {
	j := &pathJudge{}
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM tenants_with_proxy_pools p WHERE p.tenant_id = $1),
			COALESCE((SELECT `+jobPathSQL("c")+` FROM commands c WHERE c.tenant_id = $1 AND c.id = $2), '')`,
		tenantID.String(), commandID.String()).Scan(&j.hadPool, &j.run)
	if err != nil {
		return nil, fmt.Errorf("network path of the run: %w", err)
	}
	return j, nil
}

// hostScopes says of each finding where its host is: by the host's own
// address, or by every address known for the finding's asset and for an asset
// of that name. One internal or unreadable address makes a name internal; it
// is public only when every known address is.
func (r *FindingRepository) hostScopes(ctx context.Context, tenantID shared.ID, seen []coverageCandidate) (map[shared.ID]hostScope, error) {
	out := make(map[shared.ID]hostScope, len(seen))
	var ids, hosts []string
	for _, c := range seen {
		h := c.place.Host()
		if a, err := netip.ParseAddr(h); err == nil {
			out[c.id] = addrHostScope(a, hostUnplaced)
			continue
		}
		ids, hosts = append(ids, c.id.String()), append(hosts, h)
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT k.ids, ARRAY(
			SELECT x.addr FROM assets a CROSS JOIN LATERAL (
				SELECT t.name AS addr FROM asset_relationships e JOIN assets t ON t.tenant_id = e.tenant_id AND t.id = e.target_asset_id
					WHERE e.tenant_id = a.tenant_id AND e.source_asset_id = a.id AND e.relationship_type = 'resolves_to'
				UNION SELECT jsonb_path_query(a.properties, '$.dns_records[*] ? (@.type == "A" || @.type == "AAAA").value') #>> '{}'
				UNION SELECT jsonb_path_query(a.properties, '$.ip_addresses[*]') #>> '{}'
				UNION SELECT host(p.addr) FROM (`+resolvedAddressesSQL("a")+`) p
				UNION SELECT host(i.addr) FROM asset_ip_addresses i WHERE i.tenant_id = a.tenant_id AND i.asset_id = a.id
				UNION SELECT a.name WHERE a.asset_type = 'ip_address') x
			WHERE a.tenant_id = $1 AND (a.id = k.asset_id OR (a.name = k.host AND a.deleted_at IS NULL)))
		FROM (SELECT f.asset_id, s.host, array_agg(f.id::text) AS ids
			FROM unnest($2::uuid[], $3::text[]) s(id, host) JOIN findings f ON f.tenant_id = $1 AND f.id = s.id
			GROUP BY f.asset_id, s.host) k`, tenantID.String(), pq.Array(ids), pq.Array(hosts))
	if err != nil {
		return nil, fmt.Errorf("addresses of the findings' hosts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			of    []string
			addrs []sql.NullString
		)
		if err := rows.Scan(pq.Array(&of), pq.Array(&addrs)); err != nil {
			return nil, fmt.Errorf("scan the addresses of a finding's host: %w", err)
		}
		where := hostUnplaced
		for _, s := range addrs {
			a, _ := netip.ParseAddr(s.String) // unreadable: the zero address, which is internal
			where = addrHostScope(a, where)
		}
		for _, s := range of {
			id, err := shared.IDFromString(s)
			if err != nil {
				return nil, fmt.Errorf("read a finding id: %w", err)
			}
			out[id] = where
		}
	}
	return out, rows.Err()
}

// addrHostScope is the scope of a host known as was that also has address a.
func addrHostScope(a netip.Addr, was hostScope) hostScope {
	if was == hostInternal || addrscope.IsInternal(a) {
		return hostInternal
	}
	return hostPublic
}

// NoteAssumedPath writes on the timeline of the given findings, which the run
// closed or proposed to close, that the path of the earlier scan was taken as
// direct, where that is so. Once per finding and last sighting.
func (r *FindingRepository) NoteAssumedPath(ctx context.Context, tenantID, commandID shared.ID, ids []shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	judge, err := r.newPathJudge(ctx, tenantID, commandID)
	if err != nil {
		return err
	}
	// Only a path that is not recorded is ever taken as direct.
	if same, assumed := judge.sameRoute(""); !same || !assumed {
		return nil
	}
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text, COALESCE(f.file_path, ''), COALESCE(f.network_port, 0), COALESCE(a.name, ''), COALESCE((
			SELECT `+jobPathSQL("jc")+`
			FROM ingest_reports jr JOIN commands jc ON jc.tenant_id = jr.tenant_id AND jc.id = jr.command_id
			WHERE jr.tenant_id = f.tenant_id AND jr.report_id::text = f.scan_id
			ORDER BY jr.received_at DESC LIMIT 1), '')
		FROM findings f
		LEFT JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(strs))
	if err != nil {
		return fmt.Errorf("network paths of the last sightings: %w", err)
	}
	defer rows.Close()
	var seen []coverageCandidate
	for rows.Next() {
		var (
			id, path string
			c        coverageCandidate
		)
		if err := rows.Scan(&id, &c.place.Location, &c.place.Port, &c.place.Asset, &path); err != nil {
			return fmt.Errorf("scan the network path of a last sighting: %w", err)
		}
		if path != "" {
			continue
		}
		if c.id, err = shared.IDFromString(id); err != nil {
			return fmt.Errorf("read a finding id: %w", err)
		}
		seen = append(seen, c)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	where, err := r.hostScopes(ctx, tenantID, seen)
	if err != nil {
		return err
	}
	var assumed []string
	for _, c := range seen {
		if where[c.id] == hostInternal {
			assumed = append(assumed, c.id.String())
		}
	}
	if len(assumed) == 0 {
		return nil
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
		SELECT f.tenant_id, f.id, 'metadata_updated', 'scanner', 'system: covered scan',
			jsonb_build_object('reason', $3::text, 'last_sighting', f.scan_id), $3::text,
			'The earlier scan did not record its network path. It was taken as direct, because no proxy pool is known for this organization.'
		FROM findings f
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])
			AND NOT EXISTS (SELECT 1 FROM finding_activities a
				WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id AND a.source = $3::text
					AND a.changes->>'last_sighting' IS NOT DISTINCT FROM f.scan_id)`,
		tenantID.String(), pq.Array(assumed), sourcePathAssumed)
	if err != nil {
		return fmt.Errorf("note findings whose earlier network path was assumed: %w", err)
	}
	return nil
}
