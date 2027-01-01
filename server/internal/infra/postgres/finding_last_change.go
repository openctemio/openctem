package postgres

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// lastChangeFactSQL is the newest timeline entry that changed each finding of
// the page (vulnerability.LastChangeTypes), with who made it. updated_at cannot
// say this: every rescan and background job writes it. A campaign's finding has
// none: its timeline holds the team's internal comments.
func lastChangeFactSQL(tenant string) string {
	types := make([]string, len(vulnerability.LastChangeTypes))
	for i, t := range vulnerability.LastChangeTypes {
		types[i] = "'" + string(t) + "'"
	}
	return `SELECT f.id, json_build_object('LastChange', json_build_object('At', x.created_at, 'What', x.activity_type,
			'From', COALESCE(x.changes->>'old_status', x.changes->>'old_severity', ''),
			'To', COALESCE(x.changes->>'new_status', x.changes->>'new_severity', ''),
			'By', ` + activityActorSQL("x", `''`) + `)), ARRAY[x.actor_id, l.person_id]
		FROM page f
		JOIN LATERAL (SELECT a.* FROM finding_activities a WHERE a.tenant_id = ` + tenant + ` AND a.finding_id = f.id
				AND a.activity_type IN (` + strings.Join(types, ", ") + `)
			ORDER BY a.created_at DESC, a.id DESC LIMIT 1) x ON TRUE
		LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = x.via_id
		WHERE f.source <> 'pentest'`
}
