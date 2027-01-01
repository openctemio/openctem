package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"

	"github.com/openctemio/openctem/server/internal/app/easmdns"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/lookupjob"
	"github.com/openctemio/openctem/server/internal/app/sensor"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorkey"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// From heartbeat to job, over the sensor's routes: the platform learns that a
// shared sensor collects DNS posture from its heartbeat only (its manifest is
// refused). With the capability the lookup is available and the sensor is
// handed the job; without it, it is not.
func TestDNSPosture_HeartbeatToJob_DB(t *testing.T) {
	db := openSharedTestDB(t)
	sqldb := db.DB
	ctx := context.Background()
	log := logger.NewNop()
	if _, err := sqldb.ExecContext(ctx, `DELETE FROM sensor_lookup_jobs WHERE capability = $1`, dnsposture.Capability); err != nil {
		t.Fatal(err)
	}
	sensorRepo := postgres.NewSensorRepository(db)
	sensorSvc := sensor.NewSensorService(sensorRepo, nil, log)
	sensorSvc.SetAPIKeyRepository(postgres.NewSensorAPIKeyRepository(db))
	ingestSvc := ingest.NewService(postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db), sensorRepo,
		postgres.NewBranchRepository(db), postgres.NewTenantRepository(db), postgres.NewAuditRepository(db), log)
	ctl := handler.NewSensorControlV2Handler(handler.NewIngestHandler(ingestSvc, sensorSvc, log), nil, nil, log)
	svc := lookupjob.NewService(lookupjob.Config{Signer: &recordingSigner{}, Timeout: 20 * time.Second, Poll: 50 * time.Millisecond}, postgres.NewLookupJobRepository(db), postgres.NewSensorRepository(db), log)
	ctl.SetLookupJobs(handler.NewLookupJobHandler(svc, log))
	receiver := ingest.NewV2Receiver(postgres.NewIngestReportRepository(db), postgres.NewIngestJobRepository(db),
		postgres.NewIngestJobRepository(db), postgres.NewCommandRepository(db), protov2.DefaultLimits(), 100, log)
	receiver.SetPayloadSealer(testSegmentSealer(t))
	router := infrahttp.NewChiRouter()
	registerSensorV2Routes(router, handler.NewSensorResultsV2Handler(receiver, sensorSvc, log), ctl, nil, log)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)

	key, err := sensorkey.New(sensorkey.PrefixSensorKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sensordom.NewSensor(shared.NewID(), "dns-"+shared.NewID().String()[24:], sensordom.SensorTypeWorker, "", nil, sensordom.ExecutionModeDaemon)
	if err != nil {
		t.Fatal(err)
	}
	s.Scope, s.TenantID = sensordom.ScopeInstance, nil
	s.SetAPIKey(crypto.HashTokenPeppered(key, ""), sensorkey.DisplayPrefix(key))
	if err := sensorRepo.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sqldb.ExecContext(context.Background(), `DELETE FROM sensors WHERE id = $1`, s.ID.String())
	})
	tenant := shared.NewID()
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant.String(), "dns-"+tenant.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sqldb.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})

	do := func(method, path string, body any) (int, []byte) {
		t.Helper()
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+protov2.PathPrefix+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("User-Agent", "openctem-sdk-go/0.55.1 (openctemio-sensor/0.45.0)")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	beat := func(caps ...string) {
		t.Helper()
		if code, raw := do(http.MethodPost, "/heartbeat", map[string]any{"status": "running", "capabilities": caps}); code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", code, raw)
		}
	}

	beat("lookup.ct@1")
	if svc.Available(ctx, dnsposture.Capability) {
		t.Fatal("available without the capability")
	}
	beat("lookup.ct@1", dnsposture.Capability)
	if !svc.Available(ctx, dnsposture.Capability) {
		t.Fatal("the heartbeat's capability was not kept")
	}

	var z zones.Zone
	for _, c := range zones.All() {
		if len(c.Incomplete) == 0 && len(c.Input.Sets) == 1 && c.Input.Sets[0] == dnsposture.SetEmail {
			z = c
		}
	}
	if z.Name == "" {
		t.Fatal("no recorded mail zone")
	}
	type result struct {
		out dnsposture.Output
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := easmdns.ThroughSensor{Jobs: svc}.Collect(ctx, tenant, z.Input)
		done <- result{out, err}
	}()
	var next lookupjob.Next
	for deadline := time.Now().Add(10 * time.Second); ; {
		code, raw := do(http.MethodGet, "/lookups/next", nil)
		if code == http.StatusOK {
			if err := json.Unmarshal(raw, &next); err != nil {
				t.Fatal(err)
			}
			break
		}
		if code != http.StatusNoContent || time.Now().After(deadline) {
			t.Fatalf("next: %d %s", code, raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
	var p struct {
		Scanner, Capability string
		Targets             []string
		Input               dnsposture.Input
	}
	if err := json.Unmarshal(next.Payload, &p); err != nil || p.Scanner != dnsposture.Tool || p.Capability != dnsposture.Capability ||
		len(p.Targets) != 1 || p.Targets[0] != p.Input.Domain {
		t.Fatalf("payload %s %v", next.Payload, err)
	}
	answer, err := dnsposture.Collect(ctx, &zones.Asker{Zone: z}, p.Input, dnsposture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if code, raw := do(http.MethodPost, "/lookups/"+next.ID+"/done", map[string]any{"output": answer}); code != http.StatusNoContent {
		t.Fatalf("done: %d %s", code, raw)
	}
	if r := <-done; r.err != nil || !r.out.Complete(dnsposture.SetEmail) || len(r.out.Answers) != len(answer.Answers) {
		t.Fatalf("%+v %v", r.out, r.err)
	}
}
