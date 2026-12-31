package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/campaignaccess"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// maxContributors bounds one record's contributors list.
const maxContributors = 50

// ViaLabelRepository reads stored agent labels
// (docs/architecture/via-label.md).
type ViaLabelRepository struct {
	db *DB
}

// NewViaLabelRepository creates the reader.
func NewViaLabelRepository(db *DB) *ViaLabelRepository {
	return &ViaLabelRepository{db: db}
}

var _ vialabel.Reader = (*ViaLabelRepository)(nil)

// labelColumns are the columns a labelScan holds, in its order, from via_labels l and the
// person u. A connected agent always acted for a person, so one without a
// person belonged to an account that was deleted.
const labelColumns = `l.id, l.kind, l.name, l.publisher, l.verified, l.suggested, l.automatic, l.person_id,
	regexp_replace(COALESCE(u.name, ''), '^([^\s@]+)@[^\s@]+\.[^\s@]+$', '\1'), l.kind = 'connected' AND l.person_id IS NULL`

// labelJSONSQL is the vialabel.View of via_labels l on a record written at (an
// SQL expression), null without a label. Its person is named only when they had
// another name then (formerNames.at); whoever reads it adds today's
// (pagePeople). It says nothing about who may read the label: where a pentest
// campaign's client may read the record, add clientRowSQL.
func labelJSONSQL(at string) string {
	return `CASE WHEN l.id IS NOT NULL THEN json_build_object('ID', l.id, 'Kind', l.kind, 'Name', l.name, 'Publisher', l.publisher,
	'Verified', l.verified, 'Suggested', l.suggested, 'Automatic', l.automatic, 'FormerMember', l.kind = 'connected' AND l.person_id IS NULL,
	'Person', CASE WHEN l.person_id IS NOT NULL THEN json_build_object('ID', l.person_id, 'Name', COALESCE((SELECT n.name FROM user_former_names n
		WHERE n.user_id = l.person_id AND n.valid_until > ` + at + ` ORDER BY n.valid_until LIMIT 1), '')) END) END`
}

type labelScan struct {
	id     string
	person sql.NullString
	name   string
	v      vialabel.View
}

func (s *labelScan) view() (vialabel.View, error) {
	id, err := shared.IDFromString(s.id)
	if err != nil {
		return vialabel.View{}, fmt.Errorf("read agent label: %w", err)
	}
	s.v.ID = id
	if s.person.Valid {
		pid, err := shared.IDFromString(s.person.String)
		if err != nil {
			return vialabel.View{}, fmt.Errorf("read agent label: %w", err)
		}
		s.v.Person = &vialabel.Person{ID: pid, Name: s.name}
	}
	return s.v, nil
}

// clientRowSQL is the condition "the viewer ($4) reads row x as a pentest
// campaign's client", by record; a record that no client reads has none. A
// task counts when one of its findings does.
func clientRowSQL(record vialabel.Record) string {
	switch record {
	case vialabel.RecordFindingActivity, vialabel.RecordFindingComment, vialabel.RecordFindingApproval,
		vialabel.RecordSeverityRequest, vialabel.RecordFindingRetest, vialabel.RecordPentestRetest:
		return `EXISTS (SELECT 1 FROM findings cf WHERE cf.id = x.finding_id AND cf.tenant_id = x.tenant_id AND ` +
			campaignaccess.ClientFindingSQL("cf", "$1::uuid", "$4::uuid") + `)`
	case vialabel.RecordRemediationTask:
		return clientTaskSQL("x.id", "$1::uuid", "$4::uuid")
	case vialabel.RecordRemediationEvent:
		return clientTaskSQL("x.task_id", "$1::uuid", "$4::uuid")
	case vialabel.RecordScanRun, vialabel.RecordScanApprovalRequest, vialabel.RecordNotification, vialabel.RecordNotificationOutbox:
	}
	return sqlFalse
}

// clientTaskSQL is the condition "the user reads one of the task's findings
// as a pentest campaign's client".
func clientTaskSQL(taskExpr, tenantExpr, userExpr string) string {
	return `EXISTS (SELECT 1 FROM remediation_task_members ctm JOIN findings cf ON cf.id = ctm.finding_id AND cf.tenant_id = ctm.tenant_id
		WHERE ctm.tenant_id = ` + tenantExpr + ` AND ctm.task_id = ` + taskExpr + ` AND ` + campaignaccess.ClientFindingSQL("cf", tenantExpr, userExpr) + `)`
}

// LabelsOf implements vialabel.Reader.
func (r *ViaLabelRepository) LabelsOf(ctx context.Context, tenantID shared.ID, viewer shared.FindingViewer, record vialabel.Record, ids []shared.ID) (map[shared.ID]vialabel.View, error) {
	if !record.Known() {
		return nil, fmt.Errorf("%w: %q has no agent label", shared.ErrValidation, record)
	}
	out := map[shared.ID]vialabel.View{}
	if len(ids) == 0 {
		return out, nil
	}
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	// The table name is one of the constants checked above.
	rows, err := r.db.QueryContext(ctx, `
		SELECT x.id, x.created_at, `+labelColumns+`
		  FROM `+pq.QuoteIdentifier(string(record))+` x
		  JOIN via_labels l ON l.id = x.via_id AND l.tenant_id = x.tenant_id
		  LEFT JOIN users u ON u.id = l.person_id
		 WHERE x.tenant_id = $1 AND x.id = ANY($2::uuid[]) AND x.via_id IS NOT NULL
		   AND ($3::boolean OR $4::uuid IS NULL OR NOT `+clientRowSQL(record)+`)`,
		tenantID.String(), pq.Array(raw), viewer.Admin, viewer.UserID.String())
	if err != nil {
		return nil, fmt.Errorf("read agent labels: %w", err)
	}
	defer rows.Close()
	written := map[shared.ID]time.Time{}
	for rows.Next() {
		var row string
		var at time.Time
		var s labelScan
		if err := rows.Scan(&row, &at, &s.id, &s.v.Kind, &s.v.Name, &s.v.Publisher, &s.v.Verified, &s.v.Suggested, &s.v.Automatic, &s.person, &s.name, &s.v.FormerMember); err != nil {
			return nil, fmt.Errorf("scan agent label: %w", err)
		}
		rid, err := shared.IDFromString(row)
		if err != nil {
			return nil, fmt.Errorf("read agent label: %w", err)
		}
		if out[rid], err = s.view(); err != nil {
			return nil, err
		}
		written[rid] = at
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	people := make([]shared.ID, 0, len(out))
	for _, v := range out {
		if v.Person != nil {
			people = append(people, v.Person.ID)
		}
	}
	former, err := readFormerNames(ctx, r.db, people)
	if err != nil {
		return nil, err
	}
	for id, v := range out {
		if v.Person != nil {
			v.Person.Name = former.at(v.Person.ID, written[id], v.Person.Name)
		}
	}
	return out, nil
}

// RequestFiledBy reports whether a finding request was filed for the person
// through this very application. A request without a label was filed by hand.
func (r *ViaLabelRepository) RequestFiledBy(ctx context.Context, tenantID, approvalID, person shared.ID, clientID string) (bool, error) {
	var own bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM finding_status_approvals a
		  JOIN via_labels l ON l.id = a.via_id AND l.tenant_id = a.tenant_id
		 WHERE a.tenant_id = $1 AND a.id = $2 AND l.kind = 'connected' AND l.person_id = $3 AND l.ref = $4)`,
		tenantID.String(), approvalID.String(), person.String(), clientID).Scan(&own)
	if err != nil {
		return false, fmt.Errorf("read who filed the request: %w", err)
	}
	return own, nil
}

// ContributorsOf implements vialabel.Reader.
func (r *ViaLabelRepository) ContributorsOf(ctx context.Context, tenantID shared.ID, viewer shared.FindingViewer, findingIDs []shared.ID) (map[shared.ID][]vialabel.Contributor, error) {
	out := map[shared.ID][]vialabel.Contributor{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	raw := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		raw[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.finding_id, l.ref, c.first_at, c.last_at, c.actions, `+labelColumns+`
		  FROM (SELECT fa.finding_id, fa.via_id, min(fa.created_at) AS first_at, max(fa.created_at) AS last_at, count(*) AS actions
		          FROM finding_activities fa
		         WHERE fa.tenant_id = $1 AND fa.finding_id = ANY($2::uuid[]) AND fa.via_id IS NOT NULL
		         GROUP BY fa.finding_id, fa.via_id) c
		  JOIN findings cf ON cf.id = c.finding_id AND cf.tenant_id = $1
		  JOIN via_labels l ON l.id = c.via_id AND l.tenant_id = $1 AND l.kind <> 'api_key'
		  LEFT JOIN users u ON u.id = l.person_id
		 WHERE $3::boolean OR NOT `+campaignaccess.ClientFindingSQL("cf", "$1::uuid", "$4::uuid")+`
		 ORDER BY c.last_at DESC, l.id`, tenantID.String(), pq.Array(raw), viewer.Admin, viewer.UserID.String())
	if err != nil {
		return nil, fmt.Errorf("read agent contributors: %w", err)
	}
	defer rows.Close()
	type actorKey struct {
		finding shared.ID
		kind    vialabel.Kind
		ref     string
	}
	at := map[actorKey]int{} // its place in the finding's list
	for rows.Next() {
		var c vialabel.Contributor
		var s labelScan
		var finding, ref string
		if err := rows.Scan(&finding, &ref, &c.FirstAt, &c.LastAt, &c.Actions, &s.id, &s.v.Kind, &s.v.Name, &s.v.Publisher, &s.v.Verified, &s.v.Suggested, &s.v.Automatic, &s.person, &s.name, &s.v.FormerMember); err != nil {
			return nil, fmt.Errorf("scan agent contributor: %w", err)
		}
		if c.View, err = s.view(); err != nil {
			return nil, err
		}
		fid, err := shared.IDFromString(finding)
		if err != nil {
			return nil, fmt.Errorf("read agent contributor: %w", err)
		}
		k := actorKey{fid, c.Kind, ref}
		i, seen := at[k]
		if !seen {
			if len(out[fid]) < maxContributors {
				at[k] = len(out[fid])
				out[fid] = append(out[fid], c)
			}
			continue
		}
		// The same agent under an older name or for somebody else.
		have := &out[fid][i]
		have.Actions += c.Actions
		if c.FirstAt.Before(have.FirstAt) {
			have.FirstAt = c.FirstAt
		}
		if have.Automatic != c.Automatic || !samePerson(have.Person, c.Person) {
			have.Person, have.FormerMember = nil, false
		}
		have.Automatic = have.Automatic && c.Automatic
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var people []shared.ID
	for _, list := range out {
		for _, c := range list {
			if c.Person != nil {
				people = append(people, c.Person.ID)
			}
		}
	}
	former, err := readFormerNames(ctx, r.db, people)
	if err != nil {
		return nil, err
	}
	for _, list := range out {
		for _, c := range list {
			if c.Person != nil {
				c.Person.Name = former.at(c.Person.ID, c.LastAt, c.Person.Name)
			}
		}
	}
	return out, nil
}

func samePerson(a, b *vialabel.Person) bool {
	return a != nil && b != nil && a.ID == b.ID
}
