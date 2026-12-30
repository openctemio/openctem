package retest_test

// A re-check aims at the scheme, host and port the finding was seen on. The
// host of these cases answers on 80 and 443: a check sent to the bare host
// would let the tool pick one of them.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	retestapp "github.com/openctemio/openctem/server/internal/app/retest"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const strayPercent = "/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/bin/sh"

// newFindingAt inserts a nuclei finding with no recorded URL, on a port of a
// service (0 and "": not recorded either).
func (fx *fixture) newFindingAt(port int, service string) shared.ID {
	fx.t.Helper()
	id := fx.newFinding(fx.asset, "confirmed", "CVE-2021-42013")
	fx.exec(`UPDATE findings SET file_path = NULL, network_port = NULLIF($2::int, 0), network_transport = 'tcp',
		network_service = NULLIF($3::text, '') WHERE id = $1`, id.String(), port, service)
	return id
}

// newEvidence stores one request of the finding, age seconds before now.
func (fx *fixture) newEvidence(finding shared.ID, origin, url string, age int, retest ...shared.ID) {
	fx.t.Helper()
	content, err := json.Marshal(map[string]any{"kind": "http_exchange", "http": map[string]any{
		"request": map[string]any{"method": "POST", "url": url}, "response": map[string]any{"status": 200}}})
	if err != nil {
		fx.t.Fatal(err)
	}
	id, retestID := shared.NewID(), ""
	if len(retest) > 0 {
		retestID = retest[0].String()
	}
	fx.exec(`INSERT INTO finding_evidence (id, tenant_id, finding_id, retest_id, origin, kind, content, content_sha256, size_bytes, captured_at, created_at)
		VALUES ($1::uuid, $2, $3, NULLIF($7::text, '')::uuid, $4, 'http_exchange', $5, $1::text, 1, NOW(), NOW() - make_interval(secs => $6))`,
		id.String(), fx.tenant.String(), finding.String(), origin, content, age, retestID)
}

func TestRetestDB_AimsWhereTheFindingWasSeen(t *testing.T) {
	const host = "shop.example.com"
	cases := []struct {
		name     string
		port     int
		service  string
		recorded string
		evidence []string // detection requests, newest first
		target   string
		source   retestapp.EndpointSource
		request  string // what the re-run requested; it answered 404
		outcome  retestdom.Outcome
		says     string
	}{
		{name: "a path with a stray percent, seen on http", port: 80, service: "http", evidence: []string{"http://" + host + strayPercent},
			target: "http://" + host, source: retestapp.EndpointEvidence,
			request: "http://" + host + strayPercent, outcome: retestdom.OutcomeConfirmedFixed, says: "detection evidence"},
		{name: "the other endpoint of the host answers", port: 80, service: "http", evidence: []string{"http://" + host + strayPercent},
			target: "http://" + host, source: retestapp.EndpointEvidence,
			request: "https://" + host + strayPercent, outcome: retestdom.OutcomeInconclusive, says: "not the original endpoint http://" + host},
		{name: "https on another port", port: 8443, service: "https", evidence: []string{"https://" + host + ":8443" + strayPercent},
			target: "https://" + host + ":8443", source: retestapp.EndpointEvidence,
			request: "https://" + host + ":8443" + strayPercent, outcome: retestdom.OutcomeConfirmedFixed},
		{name: "an ordinary URL is unchanged", port: 443, service: "https", recorded: "https://" + host + "/admin", evidence: []string{"http://" + host + "/admin"},
			target: "https://" + host, source: retestapp.EndpointRecorded,
			request: "https://" + host + "/admin", outcome: retestdom.OutcomeConfirmedFixed, says: "https://" + host + "/admin answered 404 and the check did not match"},
		{name: "evidence names another host", port: 80, service: "http", evidence: []string{"http://b.example.com" + strayPercent, `http://b.example.com\@` + host + "/"},
			target: "http://" + host, source: retestapp.EndpointService,
			request: "http://" + host + strayPercent, outcome: retestdom.OutcomeInconclusive, says: "path the finding was seen at was not recorded"},
		{name: "no evidence, the service is known", port: 8443, service: "https",
			target: "https://" + host + ":8443", source: retestapp.EndpointService,
			request: "https://" + host + ":8443/x", outcome: retestdom.OutcomeInconclusive, says: "path the finding was seen at was not recorded"},
		{name: "nothing is known", target: host, source: retestapp.EndpointAsset,
			request: "https://" + host + "/x", outcome: retestdom.OutcomeInconclusive, says: "no usable endpoint was recorded"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := newFixture(t)
			svc := fx.service()
			runs := fx.scanRunService()
			svc.SetRunRecorder(runs)
			f := fx.newFindingAt(c.port, c.service)
			if c.recorded != "" {
				fx.exec(`UPDATE findings SET file_path = $2 WHERE id = $1`, f.String(), c.recorded)
			}
			for i, u := range c.evidence {
				fx.newEvidence(f, "detection", u, 10*(i+1))
			}
			// Never read as where the finding was seen, although newer.
			fx.newEvidence(f, "manual", "https://"+host+":9444/", 0)

			rt := fx.request(svc, f)
			if rt.Target != c.target {
				t.Fatalf("target = %q, want %q", rt.Target, c.target)
			}
			var raw string
			if err := fx.db.QueryRowContext(context.Background(), `SELECT string_agg(payload::text, ' ') FROM commands WHERE tenant_id = $1`, fx.tenant.String()).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(raw, `"address": "`+c.target+`"`) || strings.Contains(raw, "b.example.com") {
				t.Errorf("commands = %s", raw)
			}
			run, err := runs.GetRunWithSteps(context.Background(), fx.tenant.String(), rt.RunID.String())
			if err != nil {
				t.Fatal(err)
			}
			if run.Subject["endpoint_source"] != string(c.source) {
				t.Errorf("the run says %v, want %s", run.Subject["endpoint_source"], c.source)
			}

			fx.newEvidence(f, "retest", "https://"+host+":9443/", 0, rt.ID)
			fx.finishAttempt(rt.CheckCommandID, "not_detected", c.request, 404)
			fx.finish(rt.ReachCommandID, "detected", "target answered")
			svc.OnCommandFinished(context.Background(), fx.tenant, *rt.ReachCommandID)
			got := fx.retest(rt.ID)
			if got.Outcome != c.outcome || !strings.Contains(got.Reason, c.says) {
				t.Errorf("outcome = %s (%s), want %s with %q", got.Outcome, got.Reason, c.outcome, c.says)
			}
			var said string
			if err := fx.db.QueryRowContext(context.Background(), `SELECT changes->>'endpoint_source' FROM finding_activities
				WHERE finding_id = $1 AND activity_type = 'retest_completed'`, f.String()).Scan(&said); err != nil || said != string(c.source) {
				t.Errorf("the timeline says %q (%v), want %s", said, err, c.source)
			}
		})
	}
}

// The gate decides on the endpoint read from evidence as on any other: an
// excluded host is refused and nothing is sent.
func TestRetestDB_EvidenceEndpointPassesTheScopeGate(t *testing.T) {
	fx := newFixture(t)
	fx.excludeDomain("shop.example.com")
	f := fx.newFindingAt(80, "http")
	fx.newEvidence(f, "detection", "http://shop.example.com"+strayPercent, 1)
	user := fx.user
	_, err := fx.service().Request(context.Background(), retestapp.RequestInput{
		TenantID: fx.tenant, FindingID: f, Trigger: retestdom.TriggerManual, RequestedBy: &user})
	if !errors.Is(err, validation.ErrTargetRefused) {
		t.Fatalf("err = %v, want ErrTargetRefused", err)
	}
	var n int
	if err := fx.db.QueryRowContext(context.Background(), `SELECT count(*) FROM commands WHERE tenant_id = $1`, fx.tenant.String()).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d commands sent (%v), want none", n, err)
	}
}

func TestRetestDB_DetectionURLsAreOfTheOrganizationsOwnFinding(t *testing.T) {
	fx, other := newFixture(t), newFixture(t)
	f := other.newFindingAt(80, "http")
	other.newEvidence(f, "detection", "http://shop.example.com/x", 1)
	repo := postgres.NewFindingEvidenceRepository(fx.pg)
	if got, err := repo.DetectionRequestURLs(context.Background(), fx.tenant, f, 10); err != nil || len(got) != 0 {
		t.Errorf("another organization reads %v (%v)", got, err)
	}
	if got, err := repo.DetectionRequestURLs(context.Background(), other.tenant, f, 10); err != nil || len(got) != 1 {
		t.Errorf("the owner reads %v (%v)", got, err)
	}
}
