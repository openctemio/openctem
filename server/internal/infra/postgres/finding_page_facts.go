package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// A list shows more of a finding than its own row holds. Everything of that
// kind is read for the whole page in one statement: each part selects a
// finding id, a JSON object with some of the fields of
// vulnerability.FindingPageFacts, by their Go names, and the ids of the people
// it names. A new fact is a new part, not a new statement.
//
// A part reads the page's findings from page and never joins users: a name and
// whether somebody may still act are questions about a person, read once for
// each person the page names (pagePersonSQL) and joined here (pagePeople).

// turnFactsSQL answers a waiting status request and a retest within its time.
func turnFactsSQL(tenant, ids string) []string {
	return []string{
		`SELECT finding_id, json_build_object('RequestWaiting', true), NULL::uuid[] FROM finding_status_approvals
			WHERE tenant_id = ` + tenant + ` AND finding_id = ANY(` + ids + `) AND status = 'pending'`,
		`SELECT finding_id, json_build_object('RetestRunning', true), NULL::uuid[] FROM finding_retests
			WHERE tenant_id = ` + tenant + ` AND finding_id = ANY(` + ids + `) AND status = 'pending' AND deadline_at > now()`,
	}
}

// FindingPageFactsWhere reads the facts of ids, findings the caller has just
// read. A finding marked as a duplicate of one of them counts when it matches
// the compiled visibility filter w, so one the caller cannot read does not.
// marked says whether any of ids has such a finding at all (ListWhereMarked):
// without one the count is no part of the statement. Ids with nothing are
// absent. An empty page sends the statement too, so a read's statement count
// does not depend on its rows.
func (r *FindingRepository) FindingPageFactsWhere(ctx context.Context, w *filterspec.Where, tenantID shared.ID, ids []shared.ID, marked bool) (map[shared.ID]vulnerability.FindingPageFacts, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	statement, args := pageFactsSQL(w, tenantID, ids, marked)
	return r.readPageFacts(ctx, statement, args...)
}

// pageFactsSQL is the statement of FindingPageFactsWhere. Planning the filter
// costs more than all other parts together, so it is there only for a page
// with a marked duplicate.
func pageFactsSQL(w *filterspec.Where, tenantID shared.ID, ids []shared.ID, marked bool) (string, []any) {
	var args []any
	if marked {
		args = append(args, w.Args...) // $1 to w.NextArg-1
	}
	arg := func(v any, typ string) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args)) + "::" + typ
	}
	page, tenant := arg(idArray(ids), "uuid[]"), arg(tenantID.String(), "uuid")
	parts := turnFactsSQL(tenant, page)
	if marked {
		// OFFSET 0: the marked findings are read first, by their own index, and
		// the filter looks at those only.
		parts = append(parts, "SELECT duplicate_of, json_build_object('Duplicates', COUNT(*)), NULL::uuid[] FROM (SELECT * FROM findings d WHERE d.tenant_id = "+tenant+
			" AND d.duplicate_of = ANY("+page+") OFFSET 0) findings WHERE "+w.SQL+" GROUP BY duplicate_of")
	}
	parts = append(parts, peopleFactsSQL(tenant)...)
	return namedPageSQL(tenant, page, parts), args
}

// TurnSignals says which of ids have a waiting status request and which a
// retest within its time. Ids with neither are left out.
func (r *FindingRepository) TurnSignals(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingTurnSignals, error) {
	facts, err := r.readPageFacts(ctx, `SELECT id, fact, FALSE FROM (`+strings.Join(turnFactsSQL("$1::uuid", "$2::uuid[]"), " UNION ALL ")+`) x(id, fact, people)`, tenantID.String(), idArray(ids))
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]vulnerability.FindingTurnSignals, len(facts))
	for id, f := range facts {
		out[id] = f.FindingTurnSignals
	}
	return out, nil
}

// pageSQL is the page's findings, read once for all parts: planning a read of
// findings costs more than reading a page of them. more are further columns a
// caller's parts read (roundAtColumn).
func pageSQL(tenant, ids string, more ...string) string {
	return `SELECT ` + strings.Join(append([]string{`f.id, f.tenant_id, f.source, f.status, f.reviewer_id, f.reviewer_at, f.reviewer_by,
			f.verification, f.resolved_by, f.resolved_at`}, more...), ", ") + `
		FROM findings f WHERE f.tenant_id = ` + tenant + ` AND f.id = ANY(` + ids + `)`
}

// pagePerson is what the page asks about a person it names. What depends on
// the finding too (whether the person's data holds its asset) is no part of
// it: FindingPeopleOf asks that for the single finding.
type pagePerson struct {
	Name, AvatarURL string
	// Label is how an agent label names them. Never an address.
	Label string
	// Person is false for a service account.
	Person bool
	// MayVerify is of now, in this organization.
	MayVerify bool
}

// shownNameSQL is vulnerability.ShownPersonName in SQL.
func shownNameSQL(column string) string {
	return `regexp_replace(COALESCE(` + column + `, ''), '^([^\s@]+)@[^\s@]+\.[^\s@]+$', '\1')`
}

// pagePersonSQL answers pagePerson for the people that facts name. Who may
// check is the rule of the single question (FindingVerifiersAmong).
func pagePersonSQL(tenant string) string {
	return `SELECT u.id, json_build_object('Name', ` + shownNameSQL("u.name") + `, 'AvatarURL', COALESCE(u.avatar_url, ''), 'Label', ` + shownNameSQL("u.name") + `,
			'Person', u.kind = 'person',
			'MayVerify', COALESCE(` + vulnerability.FindingVerifierSQL + `, FALSE)), TRUE
		FROM users u
		LEFT JOIN tenant_members m ON m.user_id = u.id AND m.tenant_id = ` + tenant + `
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE u.id = ANY(ARRAY(SELECT DISTINCT unnest(facts.people) FROM facts))`
}

// namedPageSQL is the statement of parts that name people.
func namedPageSQL(tenant, ids string, parts []string, more ...string) string {
	return `WITH page AS MATERIALIZED (` + pageSQL(tenant, ids, more...) + `),
		facts(id, fact, people) AS MATERIALIZED ((` + strings.Join(parts, ") UNION ALL (") + `))
		SELECT id, fact, FALSE FROM facts UNION ALL ` + pagePersonSQL(tenant)
}

// pagePeople are the people of a page by id. One who is not there has no
// account any more, and no name.
type pagePeople map[shared.ID]pagePerson

func (p pagePeople) named(who *vulnerability.FindingPerson) {
	if who != nil {
		who.Name = p[who.UserID].Name
	}
}

// label adds today's name of a label's person who had no other name then.
func (p pagePeople) label(v *vialabel.View) {
	if v != nil && v.Person != nil && v.Person.Name == "" {
		v.Person.Name = p[v.Person.ID].Label
	}
}

// complete puts into f what its people are called and may do.
func (p pagePeople) complete(f *vulnerability.FindingPageFacts) {
	if r := f.Reviewer; r != nil {
		who := p[r.UserID]
		r.Name, r.AvatarURL, r.Able = who.Name, who.AvatarURL, who.MayVerify
		p.named(r.SetBy)
	}
	for _, id := range f.AskedAI {
		if p[id].Person {
			f.ReviewerAI = &vulnerability.FindingPerson{UserID: id, Name: p[id].Name}
			break
		}
	}
	if t := f.Triage; t != nil {
		p.named(&t.By)
		p.label(t.Via)
	}
	if x := f.FixReported; x != nil {
		p.actor(&x.By)
	}
	if x := f.Retest; x != nil {
		p.actor(&x.RequestedBy)
	}
	if x := f.Approval; x != nil {
		p.actor(&x.ApprovedBy)
		p.actor(&x.RequestedBy)
	}
	if x := f.Closed; x != nil {
		p.actor(&x.By)
	}
	if x := f.LastChange; x != nil {
		p.actor(&x.By)
	}
}

// actor puts today's name on a person. One without an account is a former
// member, named as the record has them.
func (p pagePeople) actor(a *vulnerability.FindingActor) {
	p.label(a.Via)
	if a.Kind != vulnerability.ActorPerson || a.UserID == nil {
		return
	}
	who, ok := p[*a.UserID]
	if !ok {
		a.Kind, a.UserID = vulnerability.ActorFormer, nil
		return
	}
	if who.Name != "" {
		a.Name = who.Name
	}
}

// readPageFacts runs statement: rows of an id, its JSON and whether it is a
// person.
func (r *FindingRepository) readPageFacts(ctx context.Context, statement string, args ...any) (map[shared.ID]vulnerability.FindingPageFacts, error) {
	rows, err := r.db.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, fmt.Errorf("read page facts: %w", err)
	}
	defer rows.Close()
	out, people := map[shared.ID]vulnerability.FindingPageFacts{}, pagePeople{}
	for rows.Next() {
		var id shared.ID
		var fact []byte
		var isPerson bool
		if err := rows.Scan(&id, &fact, &isPerson); err != nil {
			return nil, fmt.Errorf("scan page fact: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(fact))
		dec.DisallowUnknownFields() // a renamed field must not lose its fact
		if isPerson {
			var p pagePerson
			if err := dec.Decode(&p); err != nil {
				return nil, fmt.Errorf("decode page person: %w", err)
			}
			people[id] = p
			continue
		}
		f := out[id]
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("decode page fact: %w", err)
		}
		out[id] = f
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read page facts: %w", err)
	}
	for id, f := range out {
		people.complete(&f)
		out[id] = f
	}
	return out, nil
}
