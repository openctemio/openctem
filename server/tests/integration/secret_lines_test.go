package integration

// The lines around a leaked secret through the whole ingest: one finding,
// one picture (docs/specs/secret-finding-lines.md, scenarios 10 and 11).

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type picture struct {
	id, status, snippet, lines, state string
	first, line                       int
}

func pictureOf(t *testing.T, r *v2Rig, tenant string) picture {
	t.Helper()
	rows, err := r.db.QueryContext(t.Context(), `SELECT id, status, COALESCE(snippet, ''), COALESCE(context_snippet, ''),
		COALESCE(metadata->$2->>'lines', ''), COALESCE(context_start_line, 0), COALESCE(start_line, 0)
		FROM findings WHERE tenant_id = $1`, tenant, vulnerability.FindingMetaSecretFacts)
	require.NoError(t, err)
	defer rows.Close()
	var out []picture
	for rows.Next() {
		var p picture
		require.NoError(t, rows.Scan(&p.id, &p.status, &p.snippet, &p.lines, &p.state, &p.first, &p.line))
		out = append(out, p)
	}
	require.NoError(t, rows.Err())
	require.Len(t, out, 1, "still one finding")
	return out[0]
}

func secretWithLines(match, lines, state string, first, line int) ctis.Finding {
	f := secretFinding("generic-api-key", "config/app.env", "ghp_********", "a made-up value")
	f.Location.Snippet, f.Location.ContextSnippet = match, lines
	f.Location.ContextStartLine, f.Location.StartLine, f.Location.EndLine = first, line, line
	if state != "" {
		if err := f.SetSecretFacts(ctis.SecretFacts{Lines: state}); err != nil {
			panic(err)
		}
	}
	return f
}

func TestSecretLines_OldAndNewStayOne(t *testing.T) {
	r, svc, _ := newKeyIngest(t)
	tn := r.newTenant()
	tenant := tn.tenant.String()
	old := secretWithLines("TOKEN=********", "", "", 0, 3)
	ingestFindings(t, svc, tn, "betterleaks", old)
	before := pictureOf(t, r, tenant)
	assert.Empty(t, before.state)

	ingestFindings(t, svc, tn, "betterleaks", secretWithLines("TOKEN=********", "MODE=fast\nTOKEN=********", ctis.SecretLinesAround, 2, 3))
	after := pictureOf(t, r, tenant)
	assert.Equal(t, picture{before.id, before.status, "TOKEN=********", "MODE=fast\nTOKEN=********", "around", 2, 3}, after)

	ingestFindings(t, svc, tn, "betterleaks", secretWithLines("X=********", "", "", 0, 9))
	assert.Equal(t, after, pictureOf(t, r, tenant), "an older producer leaves the lines")
}

func TestSecretLines_RefreshTogether(t *testing.T) {
	r, svc, _ := newKeyIngest(t)
	tn := r.newTenant()
	tenant := tn.tenant.String()
	ingestFindings(t, svc, tn, "betterleaks", secretWithLines("A=********", "A=********", ctis.SecretLinesAround, 3, 3))
	first := pictureOf(t, r, tenant)

	ingestFindings(t, svc, tn, "betterleaks", secretWithLines("B=********", "MODE=fast\nB=********", ctis.SecretLinesAround, 19, 20))
	assert.Equal(t, picture{first.id, first.status, "B=********", "MODE=fast\nB=********", "around", 19, 20}, pictureOf(t, r, tenant))

	ingestFindings(t, svc, tn, "betterleaks", secretWithLines("B=********", "", ctis.SecretLinesOff, 0, 20))
	assert.Equal(t, picture{first.id, first.status, "B=********", "", "off", 0, 20}, pictureOf(t, r, tenant))
}

// The same rule when one report names the finding twice: the insert meets
// itself and takes the other path (ON CONFLICT).
func TestSecretLines_SameReportTwice(t *testing.T) {
	r, svc, _ := newKeyIngest(t)
	tn := r.newTenant()
	ingestFindings(t, svc, tn, "betterleaks",
		secretWithLines("B=********", "MODE=fast\nB=********", ctis.SecretLinesAround, 19, 20),
		secretWithLines("B=********", "", "", 0, 20))
	got := pictureOf(t, r, tn.tenant.String())
	assert.Equal(t, "MODE=fast\nB=********", got.lines)
	assert.Equal(t, "around", got.state)
	assert.Equal(t, 19, got.first)
}

func TestSecretLines_NoRawValueInTheDatabase(t *testing.T) {
	r, svc, _ := newKeyIngest(t)
	tn := r.newTenant()
	raw := "Tr0ub4dor-and-3"
	ingestFindings(t, svc, tn, "betterleaks",
		secretWithLines("TOKEN=********", "DB_PASSWORD="+raw+"\nTOKEN=********", ctis.SecretLinesAround, 2, 3))
	for _, table := range []string{"findings", "finding_source_records"} {
		var n int
		require.NoError(t, r.db.QueryRowContext(t.Context(), `SELECT count(*) FROM `+table+` t WHERE tenant_id = $1 AND to_jsonb(t)::text LIKE '%' || $2 || '%'`,
			tn.tenant.String(), raw).Scan(&n))
		assert.Zero(t, n, table)
	}
	assert.True(t, strings.HasPrefix(pictureOf(t, r, tn.tenant.String()).lines, "DB_PASSWORD=********"))
}
