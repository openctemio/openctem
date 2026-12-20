package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/openctemio/openctem/server/internal/versions"
)

// go test ./cmd/render-snippets -run Golden -update rewrites testdata/golden.
// goldenSensorTag stands for the release catalog's sensor tag in the goldens.
const goldenSensorTag = "SENSOR_TAG"

// goldenSensorDigest stands for the sensor image's manifest digest, which
// moves with the tag.
const goldenSensorDigest = "SENSOR_DIGEST"

var update = flag.Bool("update", false, "rewrite the golden files")

var testTime = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

func render(t *testing.T, version string) string {
	t.Helper()
	out := t.TempDir()
	err := Render(Options{
		Out: out, Version: version, GeneratedAt: testTime,
		Templates: filepath.Join("..", "..", "configs", "sensor-products"),
		Deploy:    filepath.Join("..", "..", "deploy"),
		CAFile:    "example-ca.pem",
		I18nDir:   filepath.Join("testdata", "i18n"),
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return out
}

func read(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// One golden file per template the docs include: every format of the
// console's command (purpose internal: the private switch), the host-first
// and private-CA forms of docker run, and the install block. A template
// change shows up here as a diff to review, and in the docs once released.
var goldenFiles = []string{
	"sensor/console/internal/docker.sh",
	"sensor/console/internal/compose.yaml",
	"sensor/console/internal/kubernetes.yaml",
	"sensor/console/internal/linux-service.sh",
	"sensor/console/internal/multi.sh",
	"sensor/console/internal/policy.yaml",
	"sensor/console/internal-pinned/docker.sh",
	"sensor/host/internet/docker.sh",
	"sensor/private-ca/internet/docker.sh",
	"install/one-command.sh",
}

func TestGolden(t *testing.T) {
	out := render(t, "v1.2.3")
	// The sensor tag comes from the release catalog, which every release cut
	// moves; the goldens hold a placeholder so they do not change with it.
	sensorTag := versions.SensorLatest()
	sensor, _ := versions.LookupProduct(versions.DefaultProductID)
	if !strings.HasPrefix(sensor.Digest, "sha256:") {
		t.Fatalf("the scanning sensor has no digest in versions.yaml: %q", sensor.Digest)
	}
	for _, rel := range goldenFiles {
		got := strings.ReplaceAll(read(t, out, rel), sensor.Digest, goldenSensorDigest)
		got = strings.ReplaceAll(got, sensorTag, goldenSensorTag)
		golden := filepath.Join("testdata", "golden", filepath.FromSlash(rel))
		if *update {
			if err := os.MkdirAll(filepath.Dir(golden), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden) //nolint:gosec // test fixture
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", rel, err)
		}
		if got != string(want) {
			t.Errorf("%s differs from %s (run go test ./cmd/render-snippets -run Golden -update and review the diff)", rel, golden)
		}
	}
}

// Every variant, purpose and format: the commands parse, and each carries
// exactly the switches its answers ask for.
func TestEveryCommand(t *testing.T) {
	out := render(t, "v1.2.3")
	for _, v := range variants {
		for _, p := range purposes {
			for _, f := range formatFiles {
				rel := filepath.ToSlash(filepath.Join("sensor", v.Name, p.Name, f.File))
				body := read(t, out, rel)
				switch filepath.Ext(f.File) {
				case ".sh":
					cmd := exec.CommandContext(t.Context(), "bash", "-n")
					cmd.Stdin = strings.NewReader(body)
					if b, err := cmd.CombinedOutput(); err != nil {
						t.Errorf("%s: bash -n: %v %s", rel, err, b)
					}
				case ".yaml":
					dec := yaml.NewDecoder(strings.NewReader(body))
					for {
						var doc any
						if err := dec.Decode(&doc); err != nil {
							if err.Error() != "EOF" {
								t.Errorf("%s: not YAML: %v", rel, err)
							}
							break
						}
					}
				}
				if f.File == "policy.yaml" || f.File == "multi.sh" {
					continue
				}
				private := strings.Contains(body, "SENSOR_ALLOW_PRIVATE_TARGETS")
				if f.File != "kubernetes.yaml" && private != (p.Purpose != "internet") {
					t.Errorf("%s: private switch present=%v for purpose %s", rel, private, p.Purpose)
				}
				if p.Purpose == "internet" && private {
					t.Errorf("%s: an internet-only sensor never carries the private switch", rel)
				}
				hasCode := strings.Contains(body, ExamplePairingCode)
				if hasCode != v.Code {
					t.Errorf("%s: pairing code present=%v, want %v", rel, hasCode, v.Code)
				}
				if strings.Contains(body, "SENSOR_API_KEY") && !strings.Contains(body, "#") {
					t.Errorf("%s: a pairing install carries no API key", rel)
				}
				if f.File == "docker.sh" || f.File == "linux-service.sh" || f.File == "compose.yaml" {
					pinned := strings.Contains(body, "10.20.0.0/16")
					if pinned != (len(p.Ranges) > 0) {
						t.Errorf("%s: range pin present=%v", rel, pinned)
					}
				}
				if f.File == "docker.sh" {
					ca := strings.Contains(body, "BEGIN CERTIFICATE") && strings.Contains(body, "SENSOR_CA_SHA256=")
					if ca != v.PrivateCA {
						t.Errorf("%s: CA install and pin present=%v, want %v", rel, ca, v.PrivateCA)
					}
					for _, hardening := range []string{"--read-only", "--cap-drop ALL", "no-new-privileges:true", "seccomp=", "SENSOR_KILL_SWITCH_FILE"} {
						if !strings.Contains(body, hardening) {
							t.Errorf("%s: lost %q", rel, hardening)
						}
					}
				}
				if strings.Contains(body, "docker.sock") {
					t.Errorf("%s: mounts the Docker socket", rel)
				}
			}
		}
	}
}

// The same inputs render the same bytes (the release archive is
// reproducible), and the index lists every file with its digest.
func TestReproducibleAndIndexed(t *testing.T) {
	a, b := render(t, "v1.2.3"), render(t, "v1.2.3")
	ia, ib := read(t, a, "index.json"), read(t, b, "index.json")
	if ia != ib {
		t.Fatal("two renders of the same inputs differ")
	}
	var idx Index
	if err := json.Unmarshal([]byte(ia), &idx); err != nil {
		t.Fatal(err)
	}
	if idx.Schema != Schema || idx.Version != "v1.2.3" || idx.GeneratedAt != "2026-12-14T00:00:00Z" {
		t.Fatalf("index header: %+v", idx)
	}
	want := len(variants)*len(purposes)*len(formatFiles) + 2 // + install block + ui strings
	if len(idx.Files) != want {
		t.Fatalf("index lists %d files, want %d", len(idx.Files), want)
	}
	if !strings.Contains(read(t, a, "sensor/console/internet/docker.sh"), "Generated by OpenCTEM at 2026-12-14T00:00:00Z") {
		t.Error("the snippets must carry the given time, not the build time")
	}
}

// A file a caller wrote before (the help texts) is listed in the index.
func TestIndexListsCallerFiles(t *testing.T) {
	out := t.TempDir()
	if err := os.MkdirAll(filepath.Join(out, "help"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "help", "install.txt"), []byte("usage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Render(Options{
		Out: out, Version: "dev", GeneratedAt: testTime,
		Templates: filepath.Join("..", "..", "configs", "sensor-products"),
		Deploy:    filepath.Join("..", "..", "deploy"), CAFile: "example-ca.pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, out, "index.json"), `"help/install.txt"`) {
		t.Error("help/install.txt is not in the index")
	}
	if _, err := os.Stat(filepath.Join(out, "ui-strings-en.json")); err == nil {
		t.Error("an empty -i18n must skip the strings")
	}
	if !strings.Contains(read(t, out, "install/one-command.sh"), "v=v0.0.0-dev ") {
		t.Error("a dev render uses the placeholder version")
	}
}

func TestUIStrings(t *testing.T) {
	out := render(t, "v1.2.3")
	var s UIStrings
	if err := json.Unmarshal([]byte(read(t, out, "ui-strings-en.json")), &s); err != nil {
		t.Fatal(err)
	}
	want := []string{"Add sensor", "Approve", "Show the command", "What will this sensor scan?"}
	if strings.Join(s.Strings, "|") != strings.Join(want, "|") {
		t.Fatalf("strings = %q, want %q (sorted, distinct, nested and arrays included)", s.Strings, want)
	}
}

func TestRefusals(t *testing.T) {
	base := Options{
		Out: t.TempDir(), Version: "v1.2.3", GeneratedAt: testTime,
		Templates: filepath.Join("..", "..", "configs", "sensor-products"),
		Deploy:    filepath.Join("..", "..", "deploy"), CAFile: "example-ca.pem",
	}
	cases := map[string]func(o *Options){
		"bad version":       func(o *Options) { o.Version = "1.2.3; rm -rf /" },
		"no out":            func(o *Options) { o.Out = "" },
		"no installer":      func(o *Options) { o.Deploy = t.TempDir() },
		"CA is not a CA":    func(o *Options) { o.CAFile = filepath.Join("testdata", "i18n", "a.json") },
		"no strings":        func(o *Options) { o.I18nDir = t.TempDir() },
		"broken dictionary": func(o *Options) { o.I18nDir = filepath.Join("testdata", "i18n-broken") },
		"broken template":   func(o *Options) { o.Templates = filepath.Join("testdata", "templates-broken") },
		"missing CA file":   func(o *Options) { o.CAFile = filepath.Join(t.TempDir(), "none.pem") },
	}
	for name, mut := range cases {
		o := base
		o.Out = t.TempDir()
		mut(&o)
		if err := Render(o); err == nil {
			t.Errorf("%s: rendered, want an error", name)
		}
	}
	if _, err := generatedAt("yesterday", ""); err == nil {
		t.Error("-generated-at must be RFC 3339")
	}
	if _, err := generatedAt("", ""); err == nil {
		t.Error("no time given must be an error, never the build time")
	}
	if got, err := generatedAt("", "1700000000"); err != nil || !got.Equal(time.Unix(1700000000, 0)) {
		t.Errorf("SOURCE_DATE_EPOCH: %v %v", got, err)
	}
}

// The example CA is a CA certificate with no key beside it.
func TestExampleCAHasNoKey(t *testing.T) {
	b, err := os.ReadFile("example-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("PRIVATE KEY")) {
		t.Fatal("example-ca.pem carries a private key")
	}
}
