package routes

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"

	"connectrpc.com/connect"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	sensorv3 "github.com/openctemio/openctem/server/pkg/sensorproto/v3"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

// newSharedKeyBound inserts a key-bound shared sensor of the instance.
func (h *v3Harness) newSharedKeyBound() v3Sensor {
	h.t.Helper()
	sid := shared.NewID().String()
	h.exec(`INSERT INTO sensors (id, scope, name, type, status, health, execution_mode, api_key_hash, api_key_prefix,
	        max_concurrent_jobs, auth_kind)
	        VALUES ($1, 'instance', $2, 'worker', 'active', 'unknown', 'daemon', $3, '', 5, 'key_bound')`,
		sid, "shared-"+sid[:8], sensordom.KeyBoundHashPlaceholder())
	h.t.Cleanup(func() {
		h.exec(`DELETE FROM sensor_keys WHERE sensor_id = $1`, sid)
		h.exec(`DELETE FROM sensors WHERE id = $1`, sid)
	})
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := sensorsig.NewSigner(key)
	h.exec(`INSERT INTO sensor_keys (sensor_id, thumbprint, public_key, status) VALUES ($1, $2, $3, 'active')`,
		sid, signer.KeyID(), []byte(signer.PublicKey()))
	return v3Sensor{id: sid, signer: signer, key: key}
}

func (h *v3Harness) hello(s v3Sensor) protov2.Hello {
	h.t.Helper()
	hc := &http.Client{Transport: &sensorsig.Transport{Signer: s.signer, Base: h.srv.Client().Transport}}
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, h.srv.URL+protov2.PathPrefix+protov2.HelloPath, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out protov2.Hello
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
		h.t.Fatalf("hello: HTTP %d, %v", resp.StatusCode, err)
	}
	return out
}

// Protocol v3 refuses a shared sensor, so hello does not offer it to one: a
// sensor that is refused there sends nothing over v2 either (it never takes a
// weaker transport after a refusal) and would do no work. What hello offers
// and what v3 serves stay the same for every identity.
func TestSensorHello_OffersV3OnlyToWhomItServes(t *testing.T) {
	h := newV3Harness(t)
	for name, tc := range map[string]struct {
		sensor v3Sensor
		served bool
	}{
		"an organization's sensor": {h.newKeyBound(h.newTenant()), true},
		"a shared sensor":          {h.newSharedKeyBound(), false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h.client(tc.sensor, false).Hello(t.Context(), connect.NewRequest(&sensorv3.HelloRequest{}))
			if served := err == nil; served != tc.served {
				t.Fatalf("v3 serves it: %t (%v), want %t", served, err, tc.served)
			}
			got := h.hello(tc.sensor)
			if offered := got.TransportV3 != nil; offered != tc.served {
				t.Errorf("hello offers v3: %t, want %t", offered, tc.served)
			}
			if got.Protocol == 0 || len(got.Features) == 0 {
				t.Errorf("hello lost the rest of its answer: %+v", got)
			}
		})
	}
}
