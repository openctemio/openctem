package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// uncheckedPairs are the checks of a run that say nothing about a host, as the
// job's run log lists them (sdk-go pkg/runlog, checks_not_run): sent but not
// answered, by host, or not sent at all.
type uncheckedPairs struct {
	// told: the sensor can tell. One that cannot sends no list.
	told bool
	// short: the list was cut or cannot be read, so any check may be on it.
	short bool
	pairs map[string]map[string]bool // check, host
	// notSent are the checks that could not leave the sensor (no hosts).
	notSent map[string]bool
	// ran are the checks the job lists as run. They count as evidence only
	// from a sensor that also lists the others (told): an earlier one names
	// every check it started.
	ran map[string]bool
	// group are the hosts that gave no answer to a check of joined templates
	// (clusterCheck): its members are not known, so it may be any check that
	// is not on ran.
	group map[string]bool
}

// clusterCheck is the name nuclei gives templates it joined into one request.
var clusterCheck = regexp.MustCompile(`^cluster-[0-9a-f]{32,}$`)

// why is the reason that the check of a finding on host says nothing, or "".
func (u uncheckedPairs) why(rule, host string) string {
	switch {
	case u.notSent[rule]:
		return keptCheckNotSent
	case u.short, u.pairs[rule][strings.ToLower(host)], u.group[strings.ToLower(host)] && !u.ran[rule]:
		return keptCheckUnanswered
	}
	return ""
}

// parseUnchecked reads the run log's list and total, and the checks that ran.
// No list (SQL or JSON null) is a sensor that does not say.
func parseUnchecked(list, total, ran []byte) uncheckedPairs {
	if len(list) == 0 {
		return uncheckedPairs{}
	}
	var (
		pairs []struct {
			Check string   `json:"check"`
			Hosts []string `json:"hosts"`
		}
		n int
	)
	if json.Unmarshal(list, &pairs) != nil || (len(total) > 0 && json.Unmarshal(total, &n) != nil) {
		return uncheckedPairs{told: true, short: true}
	}
	if pairs == nil { // JSON null
		return uncheckedPairs{}
	}
	u := uncheckedPairs{told: true, pairs: map[string]map[string]bool{}, notSent: map[string]bool{}, ran: map[string]bool{}, group: map[string]bool{}}
	var ids []string
	if json.Unmarshal(ran, &ids) == nil { // else nothing is known to have run
		for _, id := range ids {
			u.ran[id] = true
		}
	}
	kept := 0
	for _, p := range pairs {
		if len(p.Hosts) == 0 {
			u.notSent[p.Check] = true
			kept++
			continue
		}
		if u.pairs[p.Check] == nil {
			u.pairs[p.Check] = map[string]bool{}
		}
		for _, h := range p.Hosts {
			u.pairs[p.Check][strings.ToLower(h)] = true
			if clusterCheck.MatchString(p.Check) {
				u.group[strings.ToLower(h)] = true
			}
			kept++
		}
	}
	u.short = n > kept
	return u
}

// nucleiTool is the tool whose checks cannot all leave a confined sensor.
const nucleiTool = "nuclei"

// templateKinds says of nuclei's template directories (the first part of
// findings.template_path) whether a confined sensor can send their checks: it
// gives nuclei an HTTP proxy, which takes web requests only. About twenty
// templates under http/ also have a part of another kind; that part is not
// known here.
var templateKinds = map[string]bool{
	"http": true, "headless": true, "dast": true,
	"network": false, "dns": false, "ssl": false, "javascript": false, "websocket": false, "whois": false,
}

// whyConfined is why the check of a finding says nothing when the job ran on a
// confined sensor and does not show that the check ran, or "". A template of
// no known kind (one of the organization's own, an older finding without a
// path) counts as not known to have run.
func whyConfined(templatePath string) string {
	dir, _, _ := strings.Cut(templatePath, "/")
	web, known := templateKinds[dir]
	switch {
	case !known:
		return keptChecksUnknown
	case !web:
		return keptCheckNotSent
	}
	return ""
}

// closeUndoneDays is how long a finding whose automatic close was undone
// needs more than a run's silence to close again.
const closeUndoneDays = 30

// notListed reports a web check of a run that lists what got no answer and
// what ran, and names this check in neither.
func (u uncheckedPairs) notListed(rule, templatePath string) bool {
	dir, _, _ := strings.Cut(templatePath, "/")
	return u.told && !u.ran[rule] && templateKinds[dir]
}

// closeUndone returns which of the candidates had an automatic close undone
// in the last closeUndoneDays days: a scan found them again, or a person
// reopened what a run's silence had closed.
func (r *FindingRepository) closeUndone(ctx context.Context, tenantID shared.ID, in []coverageCandidate) (map[shared.ID]bool, error) {
	ids := make([]string, len(in))
	for i, c := range in {
		ids[i] = c.id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT a.finding_id
		FROM finding_activities a
		WHERE a.tenant_id = $1 AND a.finding_id = ANY($2::uuid[])
			AND a.created_at > NOW() - make_interval(days => $3)
			AND (a.activity_type = 'auto_reopened'
				OR (a.actor_type = 'user' AND a.changes->>'old_status' = 'resolved'
					AND (SELECT p.activity_type FROM finding_activities p
						WHERE p.tenant_id = a.tenant_id AND p.finding_id = a.finding_id AND p.created_at < a.created_at
							AND p.activity_type IN ('auto_resolved', 'resolved', 'status_changed')
						ORDER BY p.created_at DESC LIMIT 1) = 'auto_resolved'))`,
		tenantID.String(), pq.Array(ids), closeUndoneDays)
	if err != nil {
		return nil, fmt.Errorf("undone closes: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]bool{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("undone closes: %w", err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, fmt.Errorf("undone closes: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// splitByAnswer returns the candidates whose check was sent and answered, and
// by reason the others: they were not checked again. A sensor that lists what
// ran (u.told) must name a web check there; for a finding whose close was
// undone lately, any run must name the check.
func (r *FindingRepository) splitByAnswer(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery, in []coverageCandidate, kept map[string][]shared.ID) ([]coverageCandidate, error) {
	if len(in) == 0 {
		return nil, nil
	}
	var (
		list, total, ran []byte
		confined         = true // not known counts as confined
	)
	// A sensor that is gone may have been confined.
	err := r.db.QueryRowContext(ctx, `
		SELECT c.result#>'{metadata,run_log,checks_not_run}', c.result#>'{metadata,run_log,checks_not_run_total}',
			c.result#>'{metadata,run_log,checks}', s.id IS NULL OR $3 = ANY(COALESCE(s.reported_capabilities, ARRAY[]::text[]))
		FROM commands c
		LEFT JOIN sensors s ON s.id = c.sensor_id
		WHERE c.tenant_id = $1 AND c.id = $2`, tenantID.String(), q.CommandID.String(), sensor.CapabilityNetConfined).Scan(&list, &total, &ran, &confined)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("checks without an answer: %w", err)
	}
	u := parseUnchecked(list, total, ran)
	nuclei := q.ToolName == nucleiTool
	guard := confined && nuclei
	undone, err := r.closeUndone(ctx, tenantID, in)
	if err != nil {
		return nil, err
	}
	var answered []coverageCandidate
	for _, c := range in {
		why := u.why(c.rule, c.place.Host())
		if why == "" && guard && (!u.told || !u.ran[c.rule]) {
			why = whyConfined(c.template)
		}
		if why == "" && nuclei && u.notListed(c.rule, c.template) {
			why = keptChecksUnknown
		}
		if why == "" && undone[c.id] && (!u.told || !u.ran[c.rule]) {
			why = keptCloseUndone
		}
		if why != "" {
			kept[why] = append(kept[why], c.id)
			continue
		}
		answered = append(answered, c)
	}
	return answered, nil
}
