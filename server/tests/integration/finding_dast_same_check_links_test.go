package integration

// Same-check links: two templates of one same-check family (the template
// facts content: robots-txt and robots-txt-endpoint both request
// /robots.txt) that found the same thing at one URL stay two findings, each
// with its own history, linked as one issue. The path tree counts and lists
// the group as one item at its worst severity, naming the other check.
// Templates in no family, another URL and another tenant are never linked.
//
// The detector (TestDASTSameCheck_NoUnlinkedFamilyPair) fails when two open
// findings of one asset and one URL come from templates of one family and
// are not in one group.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/contentrule"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/templatefact"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
)

func newSameCheckRig(t *testing.T) (*vaRig, *templatefact.Map) {
	t.Helper()
	v := newVARig(t, true)
	facts, err := contentrule.BuiltinTemplateFacts()
	require.NoError(t, err)
	v.repo.SetCheckFamilies(func(context.Context) func(string) string { return facts.Family })
	return v, facts
}

func nucleiCheck(rule, title string, sev ctis.Severity, url string) ctis.Finding {
	return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: title, Severity: sev,
		RuleID: rule, Location: &ctis.FindingLocation{Path: url}}
}

func (v *vaRig) sameCheckLinks(t *testing.T, tn vaTenant) int {
	t.Helper()
	return v.count(t, `SELECT count(*) FROM finding_issue_links WHERE tenant_id = $1 AND state = 'active' AND rule = 'dast_same_check'`, tn.tenant.String())
}

// unlinkedFamilyPairs is the detector: open finding pairs of one asset and
// one identity URL whose templates are in one family, not in one group.
func unlinkedFamilyPairs(t *testing.T, v *vaRig, facts *templatefact.Map, tn vaTenant) int {
	t.Helper()
	rows, err := v.r.db.QueryContext(context.Background(), `SELECT f.id::text, f.asset_id::text, f.rule_id,
		COALESCE((SELECT x->>'v' FROM jsonb_array_elements(f.identity_key->'fields') x WHERE x->>'n' = 'url'), ''),
		COALESCE((SELECT COALESCE(l.primary_id, f.id)::text FROM finding_issue_links l WHERE l.tenant_id = f.tenant_id AND l.member_id = f.id AND l.state = 'active'), f.id::text)
		FROM findings f WHERE f.tenant_id = $1 AND f.identity_key->>'kind' = 'dast' AND f.status IN ('new', 'confirmed', 'in_progress')`, tn.tenant.String())
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	type row struct{ asset, url, family, group string }
	var all []row
	for rows.Next() {
		var id, asset, rule, url, group string
		require.NoError(t, rows.Scan(&id, &asset, &rule, &url, &group))
		if fam := facts.Family(rule); fam != "" {
			all = append(all, row{asset: asset, url: url, family: fam, group: group})
		}
	}
	require.NoError(t, rows.Err())
	n := 0
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			a, b := all[i], all[j]
			if a.asset == b.asset && a.url == b.url && a.family == b.family && a.group != b.group {
				n++
			}
		}
	}
	return n
}

func TestDASTSameCheck_TwoTemplatesOneItem(t *testing.T) {
	v, facts := newSameCheckRig(t)
	require.Equal(t, "robots-file", facts.Family("robots-txt"))
	require.Equal(t, "robots-file", facts.Family("robots-txt-endpoint"))
	tn := v.tenant(t, "sc1-"+shared.NewID().String()[:8]+".example.com")
	url := "https://" + tn.host + "/robots.txt"

	v.scan(t, tn, "nuclei", nucleiCheck("robots-txt", "robots.txt file", ctis.SeverityInfo, url))
	notified := v.notifiedCount("nuclei")
	v.scan(t, tn, "nuclei", nucleiCheck("robots-txt-endpoint", "robots.txt endpoint prober", ctis.SeverityInfo, url))
	fileID, proberID := v.idOfURL(t, tn, "robots-txt", url), v.idOfURL(t, tn, "robots-txt-endpoint", url)
	require.NotEqual(t, fileID, proberID, "each template keeps its own finding and history")

	require.Equal(t, 1, v.sameCheckLinks(t, tn))
	require.Equal(t, 1, v.count(t, `SELECT count(*) FROM finding_issue_links WHERE tenant_id = $1 AND state = 'active' AND rule = 'dast_same_check'
		AND primary_id = $2 AND member_id = $3 AND basis = '{asset,check_family,method,url,params}'`, tn.tenant.String(), fileID, proberID),
		"the earlier finding is the original")
	require.Equal(t, 2, v.count(t, `SELECT count(*) FROM findings WHERE id IN ($1, $2) AND status = 'new' AND duplicate_of IS NULL`, fileID, proberID),
		"a link changes no status")
	require.Equal(t, notified, v.notifiedCount("nuclei"), "the second check of an open finding raised a second notification")
	require.Equal(t, 1, v.count(t, `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2
		AND activity_type = 'detected_by_another_source' AND message LIKE '%robots-txt-endpoint%'`, tn.tenant.String(), fileID),
		"the original records the other template")
	require.Equal(t, 0, unlinkedFamilyPairs(t, v, facts, tn))

	// The path tree counts and lists one item, at the worst severity,
	// naming the other check.
	_, err := v.r.db.ExecContext(context.Background(), `UPDATE findings SET severity = 'low' WHERE id = $1`, proberID)
	require.NoError(t, err)
	paths := postgres.NewWebEndpointRepository(&postgres.DB{DB: v.r.db})
	rows, err := paths.OriginURLFindings(context.Background(), tn.tenant, tn.asset, webendpoint.FindingViewer{})
	require.NoError(t, err)
	var robots []webendpoint.FindingRow
	for _, r := range rows {
		if r.ID == fileID || r.ID == proberID {
			robots = append(robots, r)
		}
	}
	require.Len(t, robots, 1, "one item for the group")
	require.Equal(t, fileID, robots[0].ID)
	require.Equal(t, "low", robots[0].Severity, "the group shows its worst severity")
	require.Equal(t, []string{"robots.txt endpoint prober"}, robots[0].AlsoFoundBy)
	groups, err := paths.OriginOpenFindings(context.Background(), tn.tenant, tn.asset, webendpoint.FindingViewer{})
	require.NoError(t, err)
	n := 0
	for _, g := range groups {
		if g.LocationKey == robots[0].LocationKey {
			n += g.Count
			require.Equal(t, "low", g.Severity)
		}
	}
	require.Equal(t, 1, n, "the count is the number of items listed")

	// Resolving the original shows the other check again on its own.
	_, err = v.r.db.ExecContext(context.Background(), `UPDATE findings SET status = 'resolved' WHERE id = $1`, fileID)
	require.NoError(t, err)
	rows, err = paths.OriginURLFindings(context.Background(), tn.tenant, tn.asset, webendpoint.FindingViewer{})
	require.NoError(t, err)
	seen := false
	for _, r := range rows {
		seen = seen || r.ID == proberID
	}
	require.True(t, seen, "a member whose original is closed is listed")

	// A person's unlink sticks across sightings.
	_, err = v.r.db.ExecContext(context.Background(), `UPDATE findings SET status = 'new' WHERE id = $1`, fileID)
	require.NoError(t, err)
	_, _, err = v.repo.Unlink(context.Background(), tn.tenant, shared.MustIDFromString(fileID), shared.MustIDFromString(proberID), "")
	require.NoError(t, err)
	v.scan(t, tn, "nuclei", nucleiCheck("robots-txt", "robots.txt file", ctis.SeverityInfo, url),
		nucleiCheck("robots-txt-endpoint", "robots.txt endpoint prober", ctis.SeverityLow, url))
	require.Equal(t, 0, v.sameCheckLinks(t, tn), "an unlinked pair was linked again")
}

func TestDASTSameCheck_Refusals(t *testing.T) {
	v, facts := newSameCheckRig(t)
	tn := v.tenant(t, "sc2-"+shared.NewID().String()[:8]+".example.com")

	// Templates in no family at one URL are different checks.
	v.scan(t, tn, "nuclei", nucleiCheck("security-txt", "security.txt file", ctis.SeverityInfo, "https://"+tn.host+"/x"),
		nucleiCheck("sitemap-detect", "Sitemap file", ctis.SeverityInfo, "https://"+tn.host+"/x"))
	// One family at two URLs is two places.
	v.scan(t, tn, "nuclei", nucleiCheck("robots-txt", "robots.txt file", ctis.SeverityInfo, "https://"+tn.host+"/a/robots.txt"),
		nucleiCheck("robots-txt-endpoint", "robots.txt endpoint prober", ctis.SeverityInfo, "https://"+tn.host+"/b/robots.txt"))
	require.Equal(t, 0, v.sameCheckLinks(t, tn))
	require.Equal(t, 0, unlinkedFamilyPairs(t, v, facts, tn))

	// The same host in another tenant: never a cross-tenant pair.
	other := v.tenant(t, tn.host)
	v.scan(t, tn, "nuclei", nucleiCheck("robots-txt", "robots.txt file", ctis.SeverityInfo, "https://"+tn.host+"/robots.txt"))
	v.scan(t, other, "nuclei", nucleiCheck("robots-txt-endpoint", "robots.txt endpoint prober", ctis.SeverityInfo, "https://"+tn.host+"/robots.txt"))
	require.Equal(t, 0, v.sameCheckLinks(t, tn))
	require.Equal(t, 0, v.sameCheckLinks(t, other))
	require.Equal(t, 0, v.count(t, `SELECT count(*) FROM finding_issue_links l JOIN findings p ON p.id = l.primary_id JOIN findings m ON m.id = l.member_id
		WHERE p.tenant_id <> m.tenant_id`))

	// Another tool's rule with a family template's name is not a template.
	v.scan(t, tn, "zap", nucleiCheck("robots-txt-endpoint", "robots.txt endpoint prober", ctis.SeverityInfo, "https://"+tn.host+"/robots.txt"))
	require.Equal(t, 0, v.sameCheckLinks(t, tn))
}

// The backfill links findings stored before the family existed.
func TestDASTSameCheck_BackfillLinksStoredPairs(t *testing.T) {
	v, facts := newSameCheckRig(t)
	v.repo.SetCheckFamilies(nil)
	tn := v.tenant(t, "sc3-"+shared.NewID().String()[:8]+".example.com")
	url := "https://" + tn.host + "/robots.txt"
	v.scan(t, tn, "nuclei", nucleiCheck("robots-txt", "robots.txt file", ctis.SeverityInfo, url),
		nucleiCheck("robots-txt-endpoint", "robots.txt endpoint prober", ctis.SeverityInfo, url))
	require.Equal(t, 0, v.sameCheckLinks(t, tn))
	require.Equal(t, 1, unlinkedFamilyPairs(t, v, facts, tn), "the detector sees the unlinked pair")

	v.repo.SetCheckFamilies(func(context.Context) func(string) string { return facts.Family })
	dry, err := v.repo.BackfillLinks(context.Background(), tn.tenant, false, 100)
	require.NoError(t, err)
	require.Equal(t, 1, dry.Linked, "the dry run plans the link")
	require.Equal(t, 0, v.sameCheckLinks(t, tn), "a dry run writes nothing")
	_, err = v.repo.BackfillLinks(context.Background(), tn.tenant, true, 100)
	require.NoError(t, err)
	require.Equal(t, 1, v.sameCheckLinks(t, tn))
	require.Equal(t, 0, unlinkedFamilyPairs(t, v, facts, tn))
}
