package integration

// Two weak parameters of one address are two findings, and a decision on one
// never covers the other (docs/architecture/deduplication.md, "What a decision
// was made on").

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/internal/testdb/sqlcount"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	twoNames = "https://www.example.com/s?a=&b="
	oneName  = "https://www.example.com/s?a="
)

type webScans struct{ *lineScans }

func newWebScans(t *testing.T) *webScans {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	return &webScans{&lineScans{v2Rig: r, tn: r.newTenant("nuclei", "zap")}}
}

// weak is a result on url; param is "place:name", "" when the tool names none.
func weak(url, param string) ctis.Finding {
	f := ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "SQL injection", RuleID: "sqli", Severity: ctis.SeverityHigh, AssetRef: "web",
		Location: &ctis.FindingLocation{Path: url}, Web: &ctis.WebLocation{URL: url, Method: "GET"}}
	if place, name, ok := strings.Cut(param, ":"); ok {
		f.Web.Parameter = &ctis.WebParameter{Location: ctis.ParamLocation(place), Name: name}
	}
	return f
}

func (s *webScans) report(host string, fs ...ctis.Finding) *ctis.Report {
	return &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
		Assets:   []ctis.Asset{{ID: "web", Type: ctis.AssetTypeDomainName, Value: host}}, Findings: fs}
}

func (s *webScans) send(fs ...ctis.Finding) {
	s.t.Helper()
	s.ingest(s.report("www.example.com", fs...))
}

func (s *webScans) exec(q string, args ...any) {
	s.t.Helper()
	if _, err := s.db.ExecContext(context.Background(), q, append([]any{s.tn.tenant.String()}, args...)...); err != nil {
		s.t.Fatalf("%v: %s", err, q)
	}
}

func (s *webScans) decideAll() {
	s.t.Helper()
	s.exec(`UPDATE findings SET status = 'false_positive', resolution = 'false_positive', closure_reason = 'detection_error' WHERE tenant_id = $1`)
}

// findings lists the status and the weak parameter of every finding.
func (s *webScans) findings() string {
	s.t.Helper()
	return s.text(`SELECT COALESCE(string_agg(f.status || ' ' || COALESCE(w.param_location || ':' || w.param_name, '-'), ', '
			ORDER BY f.status, w.param_location, w.param_name), 'none')
		FROM findings f LEFT JOIN finding_web_locations w ON w.tenant_id = f.tenant_id AND w.finding_id = f.id
		WHERE f.tenant_id = $1`)
}

func (s *webScans) wantFindings(when, want string) {
	s.t.Helper()
	if got := s.findings(); got != want {
		s.t.Fatalf("%s: %s\nwant %s", when, got, want)
	}
}

// oldKey is the key without the weak parameter, as findings were stored
// before it was part of the key.
func (s *webScans) oldKey() vulnerability.IdentityKey {
	s.t.Helper()
	k, err := vulnerability.ParseIdentityKey([]byte(s.text(`SELECT identity_key::text FROM findings WHERE tenant_id = $1`)))
	if err != nil {
		s.t.Fatal(err)
	}
	out := vulnerability.IdentityKey{Version: k.Version, Kind: k.Kind}
	for _, f := range k.Fields {
		if f.Name != "parameter" {
			out.Fields = append(out.Fields, f)
		}
	}
	return out
}

// storeUnder puts the only finding back under an older key and forgets the
// keys it had since.
func (s *webScans) storeUnder(fingerprint string, k *vulnerability.IdentityKey) {
	s.t.Helper()
	var raw any
	version := 1
	if k != nil {
		b, err := vulnerability.MarshalIdentityKey(*k)
		if err != nil {
			s.t.Fatal(err)
		}
		raw, version = string(b), k.Version
	}
	s.exec(`UPDATE findings SET fingerprint = $2, identity_key = $3::jsonb, fingerprint_version = $4 WHERE tenant_id = $1`, fingerprint, raw, version)
	s.exec(`DELETE FROM finding_fingerprints WHERE tenant_id = $1 AND fingerprint <> $2`, fingerprint)
}

// stored stores one result the way an older server did.
func (s *webScans) stored(f ctis.Finding) {
	s.t.Helper()
	s.send(f)
	k := s.oldKey()
	s.storeUnder(k.Fingerprint(), &k)
}

func (s *webScans) assetID() shared.ID {
	s.t.Helper()
	id, err := shared.IDFromString(s.text(`SELECT DISTINCT asset_id::text FROM findings WHERE tenant_id = $1`))
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

func TestWebParameter_EachWeakParameterIsAFinding(t *testing.T) {
	const both = "new query:a, new query:b"
	a, b := weak(twoNames, "query:a"), weak(twoNames, "query:b")
	for name, c := range map[string]struct {
		reports [][]ctis.Finding
		want    string
	}{
		"one report":       {[][]ctis.Finding{{a, b}}, both},
		"the other order":  {[][]ctis.Finding{{b, a}}, both},
		"two reports":      {[][]ctis.Finding{{a}, {b}}, both},
		"reported again":   {[][]ctis.Finding{{a, b}, {b, a}}, both},
		"name with commas": {[][]ctis.Finding{{weak("https://www.example.com/s?a%2Cb=", "query:a,b"), a}}, "new query:a, new query:a,b"},
		"header and query": {[][]ctis.Finding{{weak(oneName, "header:a"), weak(oneName, "query:a")}}, "new header:a, new query:a"},
		"letters of a header name": {[][]ctis.Finding{{weak(oneName, "header:X-Token")}, {weak(oneName, "header:x-token")}},
			"new header:X-Token"},
		"other values, other order of names": {[][]ctis.Finding{{a}, {weak("https://www.example.com/s?b=&a=", "query:a")}}, "new query:a"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newWebScans(t)
			for _, r := range c.reports {
				s.send(r...)
			}
			s.wantFindings(name, c.want)
		})
	}
}

func TestWebParameter_DecisionOnOneDoesNotCoverAnother(t *testing.T) {
	s := newWebScans(t)
	s.send(weak(twoNames, "query:a"))
	s.decideAll()
	s.send(weak(twoNames, "query:a"), weak(twoNames, "query:b"))
	s.wantFindings("a second weak parameter", "false_positive query:a, new query:b")
}

// A finding of an older server: with two names in the address nothing says
// which of them was decided, so the decision stays where it is.
func TestWebParameter_OldDecisionWithTwoNamesStaysWhereItIs(t *testing.T) {
	for _, param := range []string{"query:a", ""} {
		t.Run("stored with "+param, func(t *testing.T) {
			s := newWebScans(t)
			s.stored(weak(twoNames, param))
			s.decideAll()
			was := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1`)
			want := "false_positive query:a, new query:a, new query:b"
			if param == "" {
				want = "false_positive -, new query:a, new query:b"
			}
			for _, when := range []string{"the first report", "the second report"} {
				s.send(weak(twoNames, "query:a"), weak(twoNames, "query:b"))
				s.wantFindings(when, want)
				s.linkedPairs(2)
			}
			if got := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1 AND status = 'false_positive'`); got != was {
				t.Fatal("the decided finding took another key")
			}
		})
	}
}

func TestWebParameter_OldDecisionWithOneNameGoesWithIt(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(oneName, "query:a"))
	s.decideAll()
	s.send(weak(oneName, "query:a"))
	s.wantFindings("the same parameter", "false_positive query:a")
	k, err := vulnerability.ParseIdentityKey([]byte(s.text(`SELECT identity_key::text FROM findings WHERE tenant_id = $1`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := k.Field("parameter"); got != "query:a" {
		t.Fatalf("the finding is keyed on the parameter %q, want query:a", got)
	}
}

// Stored while the letters of a header's name counted: the decision stays.
func TestWebParameter_OldDecisionOnAHeaderInCapitalsGoesWithIt(t *testing.T) {
	const address = "https://www.example.com/s"
	s := newWebScans(t)
	s.send(weak(address, "header:X-Token"))
	old := s.oldKey()
	for i := range old.Fields {
		if old.Fields[i].Name == "params" {
			old.Fields[i].Value = "X-Token"
		}
	}
	s.storeUnder(old.Fingerprint(), &old)
	s.decideAll()
	s.send(weak(address, "header:X-Token"))
	s.wantFindings("the same header", "false_positive header:X-Token")
	s.send(weak(address, "header:x-token"))
	s.wantFindings("in small letters", "false_positive header:X-Token")
}

func TestWebParameter_OldDecisionOnAnotherPlaceStaysWhereItIs(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(oneName, "header:a"))
	s.decideAll()
	s.send(weak(oneName, "query:a"))
	s.wantFindings("a query parameter of the same name", "false_positive header:a, new query:a")
	s.linked(1)
}

// The tool did not say which parameter it meant: a header can have the name too.
func TestWebParameter_OldDecisionWithoutAPlaceStaysWhereItIs(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(oneName, ""))
	s.decideAll()
	s.send(weak(oneName, "query:a"))
	s.wantFindings("the parameter is named", "false_positive -, new query:a")
	s.linked(1)
}

// Two results for one old key: neither takes the decision.
func TestWebParameter_OldDecisionWithTwoResultsStaysWhereItIs(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(oneName, ""))
	s.decideAll()
	s.send(weak(oneName, "header:a"), weak(oneName, "query:a"))
	s.wantFindings("two results", "false_positive -, new header:a, new query:a")
	s.linkedPairs(2)
}

// An open finding of an older server goes to the result it names, whatever
// the order of the report, and keeps its owner and history.
func TestWebParameter_OpenOldFindingGoesToItsOwnParameter(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(twoNames, "query:b"))
	id := s.text(`SELECT id::text FROM findings WHERE tenant_id = $1`)
	s.send(weak(twoNames, "query:a"), weak(twoNames, "query:b"))
	s.wantFindings("both reported", "new query:a, new query:b")
	if got := s.text(`SELECT w.param_name FROM finding_web_locations w WHERE w.tenant_id = $1 AND w.finding_id = $2::uuid
		AND EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = w.tenant_id AND f.id = w.finding_id
			AND f.identity_key->'fields' @> '[{"n":"parameter","v":"query:b"}]'::jsonb)`, id); got != "b" {
		t.Fatalf("the stored finding is now about %q, want b", got)
	}
}

// Known to be about b: a result for a does not take it.
func TestWebParameter_OpenOldFindingWaitsForItsOwnParameter(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(twoNames, "query:b"))
	s.send(weak(twoNames, "query:a"))
	s.wantFindings("only a reported", "new query:a, new query:b")
	s.linked(1)
}

// Stored without a name: the first result takes it, and name and key agree.
func TestWebParameter_OpenOldFindingWithoutANameTakesTheFirst(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(twoNames, ""))
	s.send(weak(twoNames, "query:a"), weak(twoNames, "query:b"))
	s.wantFindings("both reported", "new query:a, new query:b")
	if got := s.text(`SELECT count(*)::text FROM findings f JOIN finding_web_locations w ON w.tenant_id = f.tenant_id AND w.finding_id = f.id
		WHERE f.tenant_id = $1 AND f.identity_key->'fields' @> jsonb_build_array(jsonb_build_object('n', 'parameter', 'v', w.param_location || ':' || w.param_name))`); got != "2" {
		t.Fatalf("%s findings are keyed on the parameter they show, want 2", got)
	}
}

// A tool that does not name the parameter may mean another one than the
// decided one: one open finding more, once.
func TestWebParameter_ResultWithoutParameterDoesNotTakeADecision(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(twoNames, "query:a"))
	old := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1`)
	s.send(weak(twoNames, "query:a"))
	s.decideAll()
	known := func(when string, want int) {
		t.Helper()
		res, err := s.svc.CheckFingerprints(context.Background(), s.collector(), ingest.CheckFingerprintsInput{Fingerprints: []string{old}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Existing) != want {
			t.Fatalf("%s: known %v, want %d", when, res.Existing, want)
		}
	}
	known("only the decided finding had that key", 0)
	for _, when := range []string{"once", "twice"} {
		s.send(weak(twoNames, ""))
		s.wantFindings(when, "false_positive query:a, new -")
	}
	known("the new finding has it", 1)
	s.linked(1)
}

func TestWebParameter_ResultWithoutParameterLandsOnAnOpenFinding(t *testing.T) {
	s := newWebScans(t)
	s.stored(weak(twoNames, "query:a"))
	s.send(weak(twoNames, "query:a"))
	s.send(weak(twoNames, ""))
	s.wantFindings("a tool that names no parameter", "new query:a")
}

// The same holds for the keys of still older servers.
func TestWebParameter_StillOlderKeysDoNotMoveADecision(t *testing.T) {
	const own = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	b := weak(twoNames, "query:b")
	b.Fingerprint = own
	for name, key := range map[string]func(s *webScans) (string, *vulnerability.IdentityKey){
		"version 1": func(s *webScans) (string, *vulnerability.IdentityKey) {
			return ingest.VersionOneFingerprint(s.assetID(), &b, &ctis.Tool{Name: "nuclei"}), nil
		},
		"version 2": func(s *webScans) (string, *vulnerability.IdentityKey) {
			k := s.oldKey().AtVersion(2)
			return k.Fingerprint(), &k
		},
		"chosen by the report": func(s *webScans) (string, *vulnerability.IdentityKey) {
			return vulnerability.CompositeFingerprint(s.assetID().String(), own), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newWebScans(t)
			s.send(weak(twoNames, "query:a"))
			s.decideAll()
			fp, k := key(s)
			s.storeUnder(fp, k)
			s.send(b)
			s.wantFindings("another parameter", "false_positive query:a, new query:b")
			s.linked(1)
		})
	}
}

func TestWebParameter_RepairKeepsThemApart(t *testing.T) {
	s := newWebScans(t)
	s.send(weak(twoNames, "query:a"), weak(twoNames, "query:b"))
	rep, err := postgres.NewFindingRekeyRepository(&postgres.DB{DB: s.db}).RepairDAST(context.Background(), s.tn.tenant, nil, true)
	if err != nil || len(rep.Merges) != 0 || rep.Rekeyed != 0 {
		t.Fatalf("repair: %+v %v, want nothing to do", rep, err)
	}
	s.wantFindings("after the repair", "new query:a, new query:b")
}

func TestWebParameter_AssetMergeKeepsThemApart(t *testing.T) {
	s := newWebScans(t)
	s.ingest(s.report("one.example.com", weak(twoNames, "query:a")))
	s.decideAll()
	s.ingest(s.report("two.example.com", weak(twoNames, "query:b")))
	id := func(name string) string {
		return s.text(`SELECT id::text FROM assets WHERE tenant_id = $1 AND name = $2`, name)
	}
	keep, gone, review := id("one.example.com"), id("two.example.com"), shared.NewID().String()
	s.exec(`INSERT INTO asset_dedup_review (id, tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name, merge_asset_ids, merge_asset_names, status)
		VALUES ($2, $1, 'one.example.com', 'domain', $3, 'one.example.com', $4, $5, 'pending')`,
		review, keep, pq.Array([]string{gone}), pq.Array([]string{"two.example.com"}))
	if err := postgres.NewAssetDedupRepository(&postgres.DB{DB: s.db}).ApproveAndMerge(context.Background(), s.tn.tenant.String(), review, shared.NewID().String(), nil); err != nil {
		t.Fatal(err)
	}
	s.wantFindings("after the merge", "false_positive query:a, new query:b")
	s.ingest(s.report("one.example.com", weak(twoNames, "query:a"), weak(twoNames, "query:b")))
	s.wantFindings("reported again", "false_positive query:a, new query:b")
}

// Another organization's finding under the same old key data is neither read
// nor linked nor changed.
func TestWebParameter_OtherOrganizationIsNotTouched(t *testing.T) {
	s := newWebScans(t)
	other := &webScans{&lineScans{v2Rig: s.v2Rig, tn: s.newTenant("nuclei")}}
	other.stored(weak(twoNames, "query:a"))
	other.decideAll()
	state := func() string {
		return other.text(`SELECT f.status || f.fingerprint || f.updated_at || (SELECT count(*) FROM finding_activities a WHERE a.tenant_id = $1)
			FROM findings f WHERE f.tenant_id = $1`)
	}
	was := state()
	s.send(weak(twoNames, "query:a"), weak(twoNames, "query:b"))
	s.wantFindings("the first organization", "new query:a, new query:b")
	s.linkedOn(0, 0)
	if state() != was {
		t.Fatal("the finding of the other organization changed")
	}
}

// A report may name any parameter. 1,000 names on one address, 200 of them in
// the address and so under one decided old key, cost no more statements than
// 1,000 results that no old key leads anywhere, and about the same time.
func TestWebParameter_ManyNamesStayInsideTheLimits(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	counter := &sqlcount.Counter{}
	sqldb, err := sqlcount.Open(dsn, counter)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	db := &postgres.DB{DB: sqldb}
	r := &v2Rig{t: t, db: sqldb, svc: ingest.NewService(
		postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
		postgres.NewSensorRepository(db), postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), logger.NewNop())}

	// An address is stored up to 1,000 characters, so the names are short.
	const all, inAddress = 1000, 200
	name := func(i int) string { return strconv.FormatInt(int64(i), 36) }
	query := make([]string, inAddress)
	for i := range query {
		query[i] = name(i) + "="
	}
	address := "https://www.example.com/s?" + strings.Join(query, "&")
	results := make([]ctis.Finding, all)
	for i := range results {
		place := "form"
		if i < inAddress {
			place = "query"
		}
		results[i] = weak(address, place+":"+name(i))
	}
	run := func(decided bool) (*webScans, int, time.Duration) {
		s := &webScans{&lineScans{v2Rig: r, tn: r.newTenant("nuclei")}}
		if decided {
			s.stored(weak(address, "query:0"))
			s.decideAll()
		} else {
			s.send(weak("https://www.example.com/other", "")) // the asset exists in both runs
		}
		counter.Reset()
		start := time.Now()
		s.send(results...)
		took := time.Since(start)
		return s, counter.Settle(400*time.Millisecond, 30*time.Second).Statements, took
	}
	_, plain, plainTook := run(false)
	s, statements, took := run(true)
	if got := s.text(`SELECT count(*) FILTER (WHERE status = 'new') || ' open, ' || count(*) FILTER (WHERE status = 'false_positive') || ' decided'
		FROM findings WHERE tenant_id = $1`); got != "1000 open, 1 decided" {
		t.Fatalf("stored: %s", got)
	}
	s.linkedPairs(inAddress)
	t.Logf("no old key: %d statements in %s; one decided old key: %d in %s", plain, plainTook, statements, took)
	// The lookup of decided findings, the links, and their transactions.
	if statements > plain+6 {
		t.Errorf("%d statements, %d without the old key", statements, plain)
	}
	if took > 2*plainTook+2*time.Second {
		t.Errorf("took %s, %s without the old key", took, plainTook)
	}
}
