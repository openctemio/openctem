package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
)

// VAEvidenceRepository stores what a network scanner said about each machine
// it scanned (host checks), what the platform remembers of each finding's
// last sighting (finding keys), and every closing evaluation
// (docs/architecture/tenable-sc-connector.md, "Closing by evidence").
// Every query is tenant-scoped.
type VAEvidenceRepository struct {
	db *DB
}

// vaActorIntegration is the actor type of a close its source asserted.
const vaActorIntegration = "integration"

// NewVAEvidenceRepository creates the repository.
func NewVAEvidenceRepository(db *DB) *VAEvidenceRepository { return &VAEvidenceRepository{db: db} }

// vaEvidenceLimit bounds one lookup: a coverage batch names at most a few
// thousand hosts, and their open findings of one tool.
const vaEvidenceLimit = 20000

func vaTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

func vaStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// RecordFindingKeys upserts the keys of findings sighted (or reported
// mitigated) by tool. A key is replaced only by a sighting at least as new
// as the stored one, so an old report re-ingested never moves a finding to
// another machine.
func (r *VAEvidenceRepository) RecordFindingKeys(ctx context.Context, tenantID shared.ID, tool string, keys []vaevidence.Key) error {
	for start := 0; start < len(keys); start += 500 {
		end := min(start+500, len(keys))
		if err := r.recordKeys(ctx, tenantID, tool, keys[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (r *VAEvidenceRepository) recordKeys(ctx context.Context, tenantID shared.ID, tool string, keys []vaevidence.Key) error {
	if len(keys) == 0 {
		return nil
	}
	var b strings.Builder
	args := []any{tenantID.String(), tool}
	b.WriteString(`INSERT INTO va_finding_keys (tenant_id, tool_name, fingerprint, ip, repository_id, host_uuid, macs,
		fqdn, netbios, plugin_id, port, proto, plugin_type, plugin_family, plugin_mod_date, source_last_seen, updated_at) VALUES `)
	seen := make(map[string]bool, len(keys))
	n := 0
	for _, k := range keys {
		if k.Fingerprint == "" || seen[k.Fingerprint] {
			continue
		}
		seen[k.Fingerprint] = true
		if n > 0 {
			b.WriteString(",")
		}
		p := len(args)
		fmt.Fprintf(&b, "($1, $2, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, now())",
			p+1, p+2, p+3, p+4, p+5, p+6, p+7, p+8, p+9, p+10, p+11, p+12, p+13, p+14)
		args = append(args, k.Fingerprint, k.Identity.IP, k.Identity.Repository, k.Identity.HostUUID, pq.Array(vaStrings(k.Identity.MACs)),
			k.Identity.FQDN, k.Identity.NetBIOS, k.PluginID, k.Port, k.Proto, k.PluginType, k.PluginFamily,
			vaTime(k.PluginModDate), vaTime(k.SourceLastSeen))
		n++
	}
	if n == 0 {
		return nil
	}
	b.WriteString(`
		ON CONFLICT (tenant_id, tool_name, fingerprint) DO UPDATE SET
			ip = EXCLUDED.ip, repository_id = EXCLUDED.repository_id, host_uuid = EXCLUDED.host_uuid,
			macs = EXCLUDED.macs, fqdn = EXCLUDED.fqdn, netbios = EXCLUDED.netbios,
			plugin_id = EXCLUDED.plugin_id, port = EXCLUDED.port, proto = EXCLUDED.proto,
			plugin_type = COALESCE(NULLIF(EXCLUDED.plugin_type, ''), va_finding_keys.plugin_type),
			plugin_family = COALESCE(NULLIF(EXCLUDED.plugin_family, ''), va_finding_keys.plugin_family),
			plugin_mod_date = COALESCE(EXCLUDED.plugin_mod_date, va_finding_keys.plugin_mod_date),
			source_last_seen = GREATEST(EXCLUDED.source_last_seen, va_finding_keys.source_last_seen),
			updated_at = now()
		WHERE va_finding_keys.source_last_seen IS NULL OR EXCLUDED.source_last_seen IS NULL
			OR EXCLUDED.source_last_seen >= va_finding_keys.source_last_seen`)
	if _, err := r.db.ExecContext(ctx, b.String(), args...); err != nil {
		return fmt.Errorf("record va finding keys: %w", err)
	}
	return nil
}

// RecordHostChecks stores host checks reported under a command (nil: none).
// The same scan of the same machine is stored once.
func (r *VAEvidenceRepository) RecordHostChecks(ctx context.Context, tenantID shared.ID, tool string, commandID *shared.ID, checks []vaevidence.HostCheck) error {
	var cmd any
	if commandID != nil && !commandID.IsZero() {
		cmd = commandID.String()
	}
	for _, c := range checks {
		if c.CheckedAt.IsZero() {
			continue
		}
		cred := c.Credential
		switch cred {
		case vaevidence.CredentialYes, vaevidence.CredentialNo, vaevidence.CredentialFailed:
		default:
			cred = vaevidence.CredentialUnknown
		}
		_, err := r.db.ExecContext(ctx, `
			INSERT INTO va_host_checks (tenant_id, tool_name, command_id, scan_ref, ip, repository_id, host_uuid, macs,
				fqdn, netbios, checked_at, completed, alive, credential, feed_version, policy_ref, policy_families,
				policy_plugins, policy_complete, open_ports, found, found_complete)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
			ON CONFLICT (tenant_id, tool_name, ip, repository_id, host_uuid, scan_ref, checked_at) DO NOTHING`,
			tenantID.String(), tool, cmd, c.ScanRef, c.Identity.IP, c.Identity.Repository, c.Identity.HostUUID,
			pq.Array(vaStrings(c.Identity.MACs)), c.Identity.FQDN, c.Identity.NetBIOS, c.CheckedAt.UTC(), c.Completed, c.Alive,
			cred, vaTime(c.FeedVersion), c.PolicyRef, pq.Array(vaStrings(c.PolicyFamilies)), pq.Array(vaStrings(c.PolicyPlugins)),
			c.PolicyComplete, pq.Array(vaStrings(c.OpenPorts)), pq.Array(vaStrings(c.Found)), c.FoundComplete)
		if err != nil {
			return fmt.Errorf("record va host check: %w", err)
		}
	}
	return nil
}

const hostCheckColumns = `id, scan_ref, ip, repository_id, host_uuid, macs, fqdn, netbios, checked_at, completed, alive,
	credential, feed_version, policy_families, policy_plugins, policy_complete, open_ports, found, found_complete`

func scanHostChecks(rows *sql.Rows) ([]vaevidence.HostCheck, error) {
	defer func() { _ = rows.Close() }()
	var out []vaevidence.HostCheck
	for rows.Next() {
		var (
			c    vaevidence.HostCheck
			feed sql.NullTime
		)
		if err := rows.Scan(&c.ID, &c.ScanRef, &c.Identity.IP, &c.Identity.Repository, &c.Identity.HostUUID,
			pq.Array(&c.Identity.MACs), &c.Identity.FQDN, &c.Identity.NetBIOS, &c.CheckedAt, &c.Completed, &c.Alive,
			&c.Credential, &feed, pq.Array(&c.PolicyFamilies), pq.Array(&c.PolicyPlugins), &c.PolicyComplete,
			pq.Array(&c.OpenPorts), pq.Array(&c.Found), &c.FoundComplete); err != nil {
			return nil, fmt.Errorf("scan va host check: %w", err)
		}
		if feed.Valid {
			c.FeedVersion = feed.Time
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// HostChecksOfCommand returns the host checks reported under a command.
func (r *VAEvidenceRepository) HostChecksOfCommand(ctx context.Context, tenantID, commandID shared.ID) ([]vaevidence.HostCheck, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+hostCheckColumns+`
		FROM va_host_checks WHERE tenant_id = $1 AND command_id = $2
		ORDER BY checked_at LIMIT `+strconv.Itoa(vaEvidenceLimit), tenantID.String(), commandID.String())
	if err != nil {
		return nil, fmt.Errorf("host checks of command: %w", err)
	}
	return scanHostChecks(rows)
}

// HostChecksFor returns the host checks of tool newer than after on any of
// the addresses or host names (names) or host ids.
func (r *VAEvidenceRepository) HostChecksFor(ctx context.Context, tenantID shared.ID, tool string, names, hostUUIDs []string, after time.Time) ([]vaevidence.HostCheck, error) {
	if len(names) == 0 && len(hostUUIDs) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+hostCheckColumns+`
		FROM va_host_checks
		WHERE tenant_id = $1 AND tool_name = $2 AND checked_at > $5
			AND ((ip <> '' AND ip = ANY($3)) OR (fqdn <> '' AND fqdn = ANY($3)) OR (host_uuid <> '' AND host_uuid = ANY($4)))
		ORDER BY checked_at DESC LIMIT `+strconv.Itoa(vaEvidenceLimit),
		tenantID.String(), tool, pq.Array(vaStrings(names)), pq.Array(vaStrings(hostUUIDs)), after.UTC())
	if err != nil {
		return nil, fmt.Errorf("host checks for hosts: %w", err)
	}
	return scanHostChecks(rows)
}

// OpenFindingsForHosts returns the open findings of tool whose recorded
// machine has one of the addresses or host names (names) or host ids, plus
// open findings of tool with no recorded key on an asset named exactly by
// one of the names (findings sighted before keys were recorded; the caller
// passes the service names host:port/proto it wants). Never a human-sourced, repository or closed finding.
func (r *VAEvidenceRepository) OpenFindingsForHosts(ctx context.Context, tenantID shared.ID, tool string, names, hostUUIDs []string) ([]shared.ID, error) {
	if len(names) == 0 && len(hostUUIDs) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text
		FROM va_finding_keys k
		JOIN findings f ON f.tenant_id = k.tenant_id AND f.fingerprint = k.fingerprint AND `+toolSeesSQL("f", "f.tool_name = $2", "$2::text")+`
		WHERE k.tenant_id = $1 AND k.tool_name = $2
			AND ((k.ip <> '' AND k.ip = ANY($3)) OR (k.fqdn <> '' AND k.fqdn = ANY($3)) OR (k.host_uuid <> '' AND k.host_uuid = ANY($4)))
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources+`
		UNION
		SELECT f.id::text
		FROM assets a
		JOIN findings f ON f.tenant_id = a.tenant_id AND f.asset_id = a.id
		WHERE a.tenant_id = $1 AND a.deleted_at IS NULL
			AND a.name = ANY($3)
			AND `+toolSeesSQL("f", "f.tool_name = $2", "$2::text")+`
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources+`
			AND NOT EXISTS (SELECT 1 FROM va_finding_keys k2
				WHERE k2.tenant_id = f.tenant_id AND k2.tool_name = $2 AND k2.fingerprint = f.fingerprint)
		LIMIT `+strconv.Itoa(vaEvidenceLimit),
		tenantID.String(), tool, pq.Array(vaStrings(names)), pq.Array(vaStrings(hostUUIDs)))
	if err != nil {
		return nil, fmt.Errorf("open findings for hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan open finding for host: %w", err)
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// FindingFactsFor loads the open findings of tool among ids, with their key.
func (r *VAEvidenceRepository) FindingFactsFor(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID) ([]vaevidence.StoredFinding, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text, COALESCE(f.rule_id, ''), `+ownLastSeenSQL("f", "COALESCE(f.last_seen_tool, f.tool_name) = $2", "$2::text")+`,
			k.fingerprint IS NOT NULL,
			COALESCE(k.ip, ''), COALESCE(k.repository_id, ''), COALESCE(k.host_uuid, ''), COALESCE(k.macs, ARRAY[]::text[]),
			COALESCE(k.fqdn, ''), COALESCE(k.netbios, ''), COALESCE(k.plugin_id, ''), COALESCE(k.port, 0), COALESCE(k.proto, ''),
			COALESCE(k.plugin_type, ''), COALESCE(k.plugin_family, ''), k.plugin_mod_date, k.source_last_seen,
			COALESCE(a.name, ''), COALESCE(a.asset_type, ''), COALESCE(a.properties->>'tenable_repository_id', ''),
			COALESCE(o.plugin_type, ''), COALESCE(o.plugin_family, ''), o.plugin_mod_date
		FROM findings f
		LEFT JOIN va_finding_keys k ON k.tenant_id = f.tenant_id AND k.tool_name = $2 AND k.fingerprint = f.fingerprint
		LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
		LEFT JOIN LATERAL (
			SELECT o.plugin_type, o.plugin_family, o.plugin_mod_date
			FROM va_finding_keys o
			WHERE o.tenant_id = f.tenant_id AND o.tool_name = $2
				AND o.plugin_id = COALESCE(NULLIF(k.plugin_id, ''), f.rule_id)
				AND o.plugin_mod_date IS NOT NULL
			ORDER BY o.plugin_mod_date DESC LIMIT 1
		) o ON true
		WHERE f.tenant_id = $1 AND `+toolSeesSQL("f", "f.tool_name = $2", "$2::text")+` AND f.id = ANY($3::uuid[])
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources,
		tenantID.String(), tool, pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("finding facts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []vaevidence.StoredFinding
	for rows.Next() {
		var (
			ff                     vaevidence.StoredFinding
			mod, srcSeen, otherMod sql.NullTime
		)
		if err := rows.Scan(&ff.ID, &ff.RuleID, &ff.LastSeen, &ff.HasKey,
			&ff.Key.Identity.IP, &ff.Key.Identity.Repository, &ff.Key.Identity.HostUUID, pq.Array(&ff.Key.Identity.MACs),
			&ff.Key.Identity.FQDN, &ff.Key.Identity.NetBIOS, &ff.Key.PluginID, &ff.Key.Port, &ff.Key.Proto,
			&ff.Key.PluginType, &ff.Key.PluginFamily, &mod, &srcSeen,
			&ff.AssetName, &ff.AssetType, &ff.AssetRepo,
			&ff.OtherPluginType, &ff.OtherPluginFamily, &otherMod); err != nil {
			return nil, fmt.Errorf("scan finding facts: %w", err)
		}
		if mod.Valid {
			ff.Key.PluginModDate = mod.Time
		}
		if srcSeen.Valid {
			ff.Key.SourceLastSeen = srcSeen.Time
		}
		if otherMod.Valid {
			ff.OtherPluginMod = otherMod.Time
		}
		out = append(out, ff)
	}
	return out, rows.Err()
}

// RecordFindingChecks stores evaluations (one row per finding, trigger,
// host check and command; the same evaluation again adds nothing).
func (r *VAEvidenceRepository) RecordFindingChecks(ctx context.Context, tenantID shared.ID, tool string, trig vaevidence.Trigger,
	commandID *shared.ID, results []vaevidence.Result) error {
	cmd := uuidBeforeAll // no command
	if commandID != nil && !commandID.IsZero() {
		cmd = commandID.String()
	}
	for _, res := range results {
		check := res.CheckID
		if check == "" {
			check = uuidBeforeAll
		}
		_, err := r.db.ExecContext(ctx, `
			INSERT INTO va_finding_checks (tenant_id, finding_id, tool_name, host_check_id, checked_at, trigger, result, reason, command_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (tenant_id, finding_id, trigger, host_check_id, command_id) DO UPDATE
				SET result = EXCLUDED.result, reason = EXCLUDED.reason, created_at = now()
				WHERE va_finding_checks.result <> EXCLUDED.result OR va_finding_checks.reason <> EXCLUDED.reason`,
			tenantID.String(), res.FindingID, tool, check, vaTime(res.CheckedAt), trig.Name(), res.Result, res.Reason, cmd)
		if err != nil {
			return fmt.Errorf("record va finding check: %w", err)
		}
	}
	return nil
}

// PendingMitigated returns the findings a command's mitigated rows named
// that are still open and were last evaluated not verified for that command
// (re-evaluated once the sync's host checks are all in).
func (r *VAEvidenceRepository) PendingMitigated(ctx context.Context, tenantID, commandID shared.ID, tool string) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT c.finding_id::text
		FROM va_finding_checks c
		JOIN findings f ON f.tenant_id = c.tenant_id AND f.id = c.finding_id
		WHERE c.tenant_id = $1 AND c.command_id = $2 AND c.tool_name = $3 AND c.trigger = 'mitigated'
			AND c.result = 'not_verified'
			AND `+autoCloseableSQL("f")+`
		LIMIT `+strconv.Itoa(vaEvidenceLimit), tenantID.String(), commandID.String(), tool)
	if err != nil {
		return nil, fmt.Errorf("pending mitigated findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan pending mitigated finding: %w", err)
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// ResolveVerified closes findings the evaluator proved fixed. trig decides
// the verification and the timeline wording. The UPDATE re-checks status,
// branch and source, so a finding someone triaged meanwhile stays as it is.
func (r *VAEvidenceRepository) ResolveVerified(ctx context.Context, tenantID shared.ID, tool string, trig vaevidence.Trigger, ids []shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	t := findingTransition{ActivityType: fileCloseActivity, Source: fileCloseSource, Reason: "not_found_on_rescan", ActorType: fileCloseActorType,
		ActorName: "system: rescan", Message: "Not found on rescan: the scan finished, the host answered and the check ran",
		Changes: map[string]any{fileCloseActorType: tool}}
	verification := "covered_scan"
	if trig == vaevidence.TriggerMitigated {
		t = findingTransition{ActivityType: fileCloseActivity, Source: fileCloseSource, Reason: "source_mitigated", ActorType: vaActorIntegration,
			ActorName: "system: source reported mitigated", Message: "Its source reported it mitigated, confirmed by its scan of the host",
			Changes: map[string]any{fileCloseActorType: tool}}
		verification = "source_reported"
	}
	out, err := r.db.queryIDsWithTransition(ctx, t, `
		UPDATE findings f
		SET status = 'resolved',
			resolution = 'auto_fixed',
			closure_reason = 'fixed', verification = $4,
			resolved_at = NOW(),
			updated_at = NOW()
		WHERE f.tenant_id = $1
			AND `+toolSeesSQL("f", "f.tool_name = $2", "$2::text")+`
			AND NOT `+severalToolsSeeSQL("f")+`
			AND f.id = ANY($3::uuid[])
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources+`
			AND NOT `+secretFindingSQL("f")+`
		RETURNING f.id::text`, tenantID.String(), tool, pq.Array(idStrs), verification)
	if err != nil {
		return nil, fmt.Errorf("resolve verified findings: %w", err)
	}
	return out, nil
}

// LatestFindingChecks returns the newest evaluation of each finding among
// ids (for the finding view).
func (r *VAEvidenceRepository) LatestFindingChecks(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vaevidence.Result, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT ON (finding_id) finding_id::text, result, reason, checked_at,
			CASE WHEN host_check_id = '00000000-0000-0000-0000-000000000000' THEN '' ELSE host_check_id::text END
		FROM va_finding_checks
		WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[])
		ORDER BY finding_id, created_at DESC`, tenantID.String(), pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("latest finding checks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[shared.ID]vaevidence.Result, len(ids))
	for rows.Next() {
		var (
			res     vaevidence.Result
			checked sql.NullTime
		)
		if err := rows.Scan(&res.FindingID, &res.Result, &res.Reason, &checked, &res.CheckID); err != nil {
			return nil, fmt.Errorf("scan latest finding check: %w", err)
		}
		if checked.Valid {
			res.CheckedAt = checked.Time
		}
		if id, err := shared.IDFromString(res.FindingID); err == nil {
			out[id] = res
		}
	}
	return out, rows.Err()
}
