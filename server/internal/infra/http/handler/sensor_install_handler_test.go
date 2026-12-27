package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

func installHandler(t *testing.T) *SensorHandler {
	t.Helper()
	h := NewSensorHandler(nil, nil, logger.NewNop())
	h.SetTemplateService(sensorapp.NewSensorConfigTemplateService("/nonexistent-uses-builtins", logger.NewNop()))
	h.SetPublicAPIURL("https://ctem.example.test")
	h.SetJobSigningRoot(func(context.Context) string { return "root-2026a" })
	return h
}

func postInstall(h *SensorHandler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sensors/install-templates", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.InstallTemplates(rec, req)
	return rec
}

func TestInstallTemplates_PairingCommandsWithoutKey(t *testing.T) {
	h := installHandler(t)
	rec := postInstall(h, `{"pairing_code":"k7qm4ztd"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	var resp SensorConfigTemplatesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"docker": resp.Docker, "compose": resp.Compose,
		"kubernetes": resp.Kubernetes, "cli": resp.CLI} {
		if text == "" {
			t.Errorf("%s is empty", name)
			continue
		}
		// The code is normalised and formatted the way the sensor prints it.
		if !strings.Contains(text, "K7QM-4ZTD") || !strings.Contains(text, "SENSOR_JOB_SIGNING_ROOT") {
			t.Errorf("%s lacks the code or the signing root:\n%s", name, text)
		}
		if strings.Contains(text, "SENSOR_API_KEY") || strings.Contains(text, "octs_") {
			t.Errorf("%s carries an API key:\n%s", name, text)
		}
		if !strings.Contains(text, "https://ctem.example.test") {
			t.Errorf("%s does not point at the public URL", name)
		}
	}
	if resp.Policy == "" || resp.APIURL != "https://ctem.example.test" || resp.APIKeyIncluded {
		t.Errorf("policy=%v api_url=%q api_key_included=%v", resp.Policy != "", resp.APIURL, resp.APIKeyIncluded)
	}
	// No Helm (the bundled sensor installs with the platform), no config
	// or env file for a pairing install.
	if resp.Helm != "" || resp.YAML != "" || resp.Env != "" {
		t.Error("a pairing install answers only docker, compose, kubernetes, cli and policy")
	}
}

func TestInstallTemplates_InteractiveHasNoCode(t *testing.T) {
	rec := postInstall(installHandler(t), `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "SENSOR_PAIRING_CODE") {
		t.Error("an install without a code passes SENSOR_PAIRING_CODE")
	}
}

func TestInstallTemplates_RefusesBadInput(t *testing.T) {
	h := installHandler(t)
	for _, body := range []string{
		`{"pairing_code":"ABC"}`,
		`{"pairing_code":"K7QM-4ZTU"}`,
		`{"pairing_code":"K7QM-4ZTD'; rm -rf /"}`,
		`{"api_key":"octs_x"}`,
		`{"product":"no-such-product"}`,
		`not json`,
	} {
		if rec := postInstall(h, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", body, rec.Code)
		}
	}
}

func TestInstallTemplates_IgnoresAMalformedSigningRoot(t *testing.T) {
	h := installHandler(t)
	h.SetJobSigningRoot(func(context.Context) string { return "root'; touch /tmp/x" })
	rec := postInstall(h, `{}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "SENSOR_JOB_SIGNING_ROOT") {
		t.Errorf("status %d; a malformed root reached the commands", rec.Code)
	}
}

// With a private platform CA every install command pins its root, the
// answer describes the CA for the console, and the multi-sensor kit's
// command carries the pin too.
func TestInstallTemplates_PinThePlatformCA(t *testing.T) {
	h := installHandler(t)
	path := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(path, platformCARootPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	h.SetPlatformCA(sensorapp.NewPlatformCASource(path))
	rec := postInstall(h, `{"pairing_code":"k7qm4ztd"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp SensorConfigTemplatesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	ca := resp.PlatformCA
	if ca == nil || len(ca.Pin) != 64 || ca.DownloadPath != "/api/v1/sensors/platform-ca" || len(ca.Certificates) != 1 {
		t.Fatalf("platform_ca = %+v", ca)
	}
	c := ca.Certificates[0]
	if !c.Root || c.CommonName != "Test Internal CA - ECC Root" || c.SHA256Hex != ca.Pin || resp.CAFingerprintSHA256 != c.SHA256 {
		t.Errorf("certificate = %+v fingerprint=%q", c, resp.CAFingerprintSHA256)
	}
	for name, text := range map[string]string{"docker": resp.Docker, "compose": resp.Compose,
		"kubernetes": resp.Kubernetes, "cli": resp.CLI} {
		if !strings.Contains(text, "SENSOR_CA_SHA256") || !strings.Contains(text, ca.Pin) {
			t.Errorf("%s does not pin the root:\n%s", name, text)
		}
	}
	if !strings.Contains(resp.Multi, "./sensors.sh add 'openctem-sensor' --api-url 'https://ctem.example.test' --pairing-code 'K7QM-4ZTD' --ca-sha256 "+ca.Pin) {
		t.Errorf("multi:\n%s", resp.Multi)
	}
}

// Without a private CA nothing is pinned and platform_ca is absent; the kit
// command is still offered.
func TestInstallTemplates_NoPlatformCA(t *testing.T) {
	rec := postInstall(installHandler(t), `{}`)
	var resp SensorConfigTemplatesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.PlatformCA != nil || strings.Contains(rec.Body.String(), "SENSOR_CA_SHA256") || strings.Contains(rec.Body.String(), "platform_ca") ||
		strings.Contains(resp.Multi, "--ca-sha256") || !strings.Contains(resp.Multi, "./sensors.sh add") {
		t.Errorf("unexpected CA in the answer: %+v multi=%q", resp.PlatformCA, resp.Multi)
	}
}

func TestInstallTemplatesRead_GetHasNoCodeAndRefusesBadProduct(t *testing.T) {
	h := installHandler(t)
	rec := httptest.NewRecorder()
	h.InstallTemplatesRead(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sensors/install-templates", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SENSOR_PAIRING_CODE") || !strings.Contains(rec.Body.String(), "https://ctem.example.test") {
		t.Error("GET must render the code-less commands")
	}
	rec = httptest.NewRecorder()
	h.InstallTemplatesRead(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sensors/install-templates?product=nope", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad product: status %d, want 400", rec.Code)
	}
}

func TestInstallTemplates_Purpose(t *testing.T) {
	h := installHandler(t)
	for body, want := range map[string]bool{
		`{}`:                     false,
		`{"purpose":"internet"}`: false,
		`{"purpose":"internal"}`: true,
		`{"purpose":"both"}`:     true,
	} {
		rec := postInstall(h, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", body, rec.Code, rec.Body.String())
		}
		var resp SensorConfigTemplatesResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"docker": resp.Docker, "compose": resp.Compose,
			"kubernetes": resp.Kubernetes, "cli": resp.CLI, "multi": resp.Multi} {
			if got := strings.Contains(text, "SENSOR_ALLOW_PRIVATE_TARGETS"); got != want {
				t.Errorf("%s: %s private switch present=%v, want %v", body, name, got, want)
			}
		}
	}

	rec := postInstall(h, `{"purpose":"internal","allowed_ranges":["10.0.0.0/16"]}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SENSOR_ALLOWED_RANGES='10.0.0.0/16'") {
		t.Fatalf("pinned: status %d: %s", rec.Code, rec.Body.String())
	}
	var pinned SensorConfigTemplatesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &pinned); err != nil {
		t.Fatal(err)
	}
	// The multi-sensor kit and the Kubernetes manifests do not carry the
	// pin, so each says where to set it; an unpinned install has no note.
	if !strings.Contains(pinned.Multi, "add SENSOR_ALLOWED_RANGES=<list>") || !strings.Contains(pinned.Kubernetes, "policy ConfigMap") ||
		strings.Contains(pinned.Kubernetes, "SENSOR_ALLOWED_RANGES=") {
		t.Errorf("pinned multi/kubernetes lack the pin note:\n%s\n%s", pinned.Multi, pinned.Kubernetes)
	}
	plain := postInstall(h, `{"purpose":"internal"}`)
	if strings.Contains(plain.Body.String(), "SENSOR_ALLOWED_RANGES") {
		t.Errorf("an unpinned install mentions the pin: %s", plain.Body.String())
	}

	// GET reads the purpose from the query (no pin: it carries no body).
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/sensors/install-templates?purpose=internal", nil)
	get := httptest.NewRecorder()
	h.InstallTemplatesRead(get, req)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "SENSOR_ALLOW_PRIVATE_TARGETS") {
		t.Fatalf("GET purpose=internal: status %d", get.Code)
	}
}

func TestInstallTemplates_PurposeRefused(t *testing.T) {
	h := installHandler(t)
	for _, body := range []string{
		`{"purpose":"lan"}`,
		`{"purpose":"both","allowed_ranges":["10.0.0.0/16"]}`,
		`{"allowed_ranges":["10.0.0.0/16"]}`,
		`{"purpose":"internal","allowed_ranges":["198.51.100.0/24"]}`,
		`{"purpose":"internal","allowed_ranges":["127.0.0.1"]}`,
	} {
		rec := postInstall(h, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", body, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "SENSOR_ALLOW_PRIVATE_TARGETS") {
			t.Errorf("%s: a refused request rendered commands", body)
		}
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/sensors/install-templates?purpose=everything", nil)
	get := httptest.NewRecorder()
	h.InstallTemplatesRead(get, req)
	if get.Code != http.StatusBadRequest {
		t.Errorf("GET unknown purpose: status %d", get.Code)
	}
}

const testImageDigest = "ghcr.io/openctemio/sensor:v0.45.0@sha256:" + "abababababababababababababababababababababababababababababababab"

func joinInstallHandler(t *testing.T, version, image string) *SensorHandler {
	t.Helper()
	h := installHandler(t)
	h.SetJobSigningRoot(func(context.Context) string { return "SHA256:" + strings.Repeat("02", 32) })
	h.SetProducts([]SensorInstallProduct{{ID: "openctemio-sensor", Latest: version, Image: image, Install: "sensor"}})
	h.SetJoinSource(JoinSource{PlatformKey: pairing.Encode(bytes.Repeat([]byte{1}, 32)),
		Slug: func(_ context.Context, tenantID string) (string, error) {
			return map[string]string{"t-1": "acme", "t-2": "other"}[tenantID], nil
		}})
	return h
}

func readInstall(t *testing.T, h *SensorHandler, tenant string) SensorConfigTemplatesResponse {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/sensors/install-templates", nil)
	req = req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, tenant))
	rec := httptest.NewRecorder()
	h.InstallTemplatesRead(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp SensorConfigTemplatesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// The short command names the session's organization and the platform's
// public fingerprints, and holds no code and no key.
func TestInstallTemplates_ShortCommand(t *testing.T) {
	h := joinInstallHandler(t, "v0.45.0", testImageDigest)
	resp := readInstall(t, h, "t-1")
	want := "docker run --rm " + testImageDigest + " install https://ctem.example.test --join " + resp.Join + " | sh"
	if resp.Command != want || strings.ContainsAny(resp.Command, "\n'\"$`") {
		t.Fatalf("command:\n%s\nwant\n%s", resp.Command, want)
	}
	j, err := pairing.ParseJoin(resp.Join)
	if err != nil || j.Organization != "acme" || j.PlatformKey != pairing.Encode(bytes.Repeat([]byte{1}, 32)) ||
		j.JobSigningRoot != "SHA256:"+strings.Repeat("02", 32) || len(j.CASHA256) != 0 {
		t.Fatalf("join %+v, %v", j, err)
	}
	for name, text := range map[string]string{"docker": resp.Docker, "compose": resp.Compose, "kubernetes": resp.Kubernetes, "cli": resp.CLI, "multi": resp.Multi} {
		if !strings.Contains(text, resp.Join) || strings.Contains(text, "SENSOR_PAIRING_CODE") || strings.Contains(text, "SENSOR_API_KEY") {
			t.Errorf("%s lacks the join value, or holds a credential:\n%s", name, text)
		}
	}
	if other := readInstall(t, h, "t-2"); !strings.HasPrefix(other.Join, "other.") {
		t.Errorf("the join value of another session names %q", other.Join)
	}
}

// Without everything the short command needs, the console starts from a
// pairing code as before.
func TestInstallTemplates_NoShortCommand(t *testing.T) {
	for name, c := range map[string]struct {
		version, image string
		join           bool
	}{
		"older sensor":            {"v0.44.0", strings.Replace(testImageDigest, "v0.45.0", "v0.44.0", 1), false},
		"no digest":               {"v0.45.0", "ghcr.io/openctemio/sensor:v0.45.0", true},
		"an operator's own build": {"nightly", testImageDigest, false},
	} {
		resp := readInstall(t, joinInstallHandler(t, c.version, c.image), "t-1")
		if resp.Command != "" || (resp.Join != "") != c.join || strings.Contains(resp.Docker, "SENSOR_JOIN") != c.join {
			t.Errorf("%s: command %q join %q", name, resp.Command, resp.Join)
		}
	}
	h := joinInstallHandler(t, "v0.45.0", testImageDigest)
	rec := postInstall(h, `{"pairing_code":"k7qm4ztd"}`)
	if strings.Contains(rec.Body.String(), "SENSOR_JOIN") || strings.Contains(rec.Body.String(), `"command"`) {
		t.Error("a command with a pairing code also names an organization")
	}
	h.SetJobSigningRoot(func(context.Context) string { return "root-2026a" }) // not a key id
	if resp := readInstall(t, h, "t-1"); resp.Join != "" || resp.Command != "" || resp.Docker == "" {
		t.Errorf("a root the join value cannot hold: %q", resp.Join)
	}
}
