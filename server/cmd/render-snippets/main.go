// Command render-snippets writes the docs snippets of a release: the commands
// a reader copies from the public documentation, rendered by the code that
// renders them in the product, so the documentation never carries a
// hand-written copy that can drift (server/docs/development/docs-snippets.md).
//
//   - sensor/<variant>/<purpose>/<format>: every command of the console's Add
//     sensor dialog. They come from the same HTTP handler the dialog calls
//     (POST /api/v1/sensors/install-templates), with the shipped templates of
//     configs/sensor-products and example values (an example.com platform URL,
//     an example pairing code, a documentation-only CA).
//   - install/one-command.sh: download the release's signed Compose bundle,
//     check it (cosign in the container the installer pins), run install.sh.
//   - ui-strings-en.json: every English text of the web console, so the docs
//     can check that a label they name still exists.
//   - index.json: the version, the time and the SHA-256 of every file in the
//     directory, including files a caller wrote before (the help texts).
//
// The release build (.github/scripts/release/build-dist.sh docs-snippets)
// packs the directory as docs-snippets-<version>.tar.gz, listed in
// checksums-sha256.txt and signed with the other archives. Run from server/:
//
//	go run ./cmd/render-snippets -out /tmp/snippets -version v1.2.3
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Schema names the layout of index.json; the docs build refuses another.
const Schema = "openctem.io/docs-snippets/v1"

// Example values the snippets are rendered with. They are documentation
// values (RFC 2606 names, private ranges); a reader takes the real ones from
// the console.
const (
	ExampleAPIURL      = "https://openctem.example.com"
	ExamplePairingCode = "ABCD-2345"
)

// ExampleAllowedRanges is the host pin of the "internal-pinned" purpose.
var ExampleAllowedRanges = []string{"10.20.0.0/16"}

// variant is one way the Add sensor commands are produced.
type variant struct {
	Name string
	// Code: the console created a pairing code (the dialog's command);
	// false: the sensor prints one (a host-first install).
	Code bool
	// PrivateCA: the platform uses its own CA (an install on an IP address).
	PrivateCA bool
}

var variants = []variant{
	{Name: "console", Code: true},
	{Name: "host"},
	{Name: "private-ca", Code: true, PrivateCA: true},
}

// purpose is an answer to the dialog's "What will this sensor scan?".
type purpose struct {
	Name    string
	Purpose string
	Ranges  []string
}

var purposes = []purpose{
	{Name: "internet", Purpose: sensorapp.InstallPurposeInternet},
	{Name: "internal", Purpose: sensorapp.InstallPurposeInternal},
	{Name: "internal-pinned", Purpose: sensorapp.InstallPurposeInternal, Ranges: ExampleAllowedRanges},
	{Name: "both", Purpose: sensorapp.InstallPurposeBoth},
}

// formatFiles maps the handler's answer to the files written, in the order
// the dialog shows them ("Where will it run?").
var formatFiles = []struct {
	File string
	Get  func(handler.SensorConfigTemplatesResponse) string
}{
	{"docker.sh", func(r handler.SensorConfigTemplatesResponse) string { return r.Docker }},
	{"compose.yaml", func(r handler.SensorConfigTemplatesResponse) string { return r.Compose }},
	{"kubernetes.yaml", func(r handler.SensorConfigTemplatesResponse) string { return r.Kubernetes }},
	{"linux-service.sh", func(r handler.SensorConfigTemplatesResponse) string { return r.CLI }},
	{"multi.sh", func(r handler.SensorConfigTemplatesResponse) string { return r.Multi }},
	{"policy.yaml", func(r handler.SensorConfigTemplatesResponse) string { return r.Policy }},
}

// Options are the renderer's inputs.
type Options struct {
	Out         string    // output directory (created; files a caller wrote stay)
	Version     string    // vX.Y.Z[-pre] or dev
	GeneratedAt time.Time // stamped into every snippet
	Templates   string    // configs/sensor-products
	Deploy      string    // deploy (the Compose bundle's source)
	CAFile      string    // the documentation-only CA of the private-ca variant
	I18nDir     string    // web/src/lib/i18n/dictionaries/en; "" skips the strings
}

var versionRE = regexp.MustCompile(`^(dev|v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$`)

func main() {
	var o Options
	var at string
	flag.StringVar(&o.Out, "out", "", "output directory (required)")
	flag.StringVar(&o.Version, "version", "", "release version, vX.Y.Z or dev (required)")
	flag.StringVar(&at, "generated-at", "", "RFC 3339 time stamped into the snippets (default: SOURCE_DATE_EPOCH)")
	flag.StringVar(&o.Templates, "templates", "configs/sensor-products", "sensor templates directory")
	flag.StringVar(&o.Deploy, "deploy", "deploy", "Compose deployment directory (reads its pinned cosign image)")
	flag.StringVar(&o.CAFile, "ca", "cmd/render-snippets/example-ca.pem", "documentation-only CA for the private-ca variant")
	flag.StringVar(&o.I18nDir, "i18n", "../web/src/lib/i18n/dictionaries/en", "English web dictionaries; empty skips ui-strings-en.json")
	flag.Parse()
	t, err := generatedAt(at, os.Getenv("SOURCE_DATE_EPOCH"))
	if err == nil {
		o.GeneratedAt = t
		err = Render(o)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "render-snippets:", err)
		os.Exit(1)
	}
}

// generatedAt is the time the snippets carry: the flag, else
// SOURCE_DATE_EPOCH (the release commit's time), so a tag always renders the
// same bytes.
func generatedAt(flagValue, epoch string) (time.Time, error) {
	if flagValue != "" {
		t, err := time.Parse(time.RFC3339, flagValue)
		if err != nil {
			return time.Time{}, fmt.Errorf("-generated-at: %w", err)
		}
		return t.UTC(), nil
	}
	if epoch != "" {
		s, err := strconv.ParseInt(epoch, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
		}
		return time.Unix(s, 0).UTC(), nil
	}
	return time.Time{}, errors.New("set -generated-at or SOURCE_DATE_EPOCH (the snippets must not carry the build time)")
}

// Render writes every snippet into o.Out and the index last.
func Render(o Options) error {
	if o.Out == "" || !versionRE.MatchString(o.Version) {
		return fmt.Errorf("need -out and a -version vX.Y.Z or dev (got %q)", o.Version)
	}
	if err := os.MkdirAll(o.Out, 0o750); err != nil {
		return err
	}
	if err := renderSensor(o); err != nil {
		return err
	}
	if err := renderInstall(o); err != nil {
		return err
	}
	if o.I18nDir != "" {
		if err := renderStrings(o); err != nil {
			return err
		}
	}
	return writeIndex(o)
}

// renderSensor writes every Add sensor command through the console's handler.
func renderSensor(o Options) error {
	log := logger.NewNop()
	svc := sensorapp.NewSensorConfigTemplateService(o.Templates, log)
	// Fail closed: the constructor falls back to the built-in copies, a
	// release must render its shipped files.
	if err := svc.Reload(); err != nil {
		return fmt.Errorf("sensor templates: %w", err)
	}
	svc.SetClock(func() time.Time { return o.GeneratedAt })
	for _, v := range variants {
		h := handler.NewSensorHandler(nil, nil, log)
		h.SetTemplateService(svc)
		h.SetPublicAPIURL(ExampleAPIURL)
		if v.PrivateCA {
			if _, err := sensorapp.LoadPlatformCA(o.CAFile); err != nil {
				return fmt.Errorf("example CA: %w", err)
			}
			h.SetPlatformCA(sensorapp.NewPlatformCASource(o.CAFile))
		}
		for _, p := range purposes {
			req := handler.SensorInstallTemplatesRequest{Purpose: p.Purpose, AllowedRanges: p.Ranges}
			if v.Code {
				req.PairingCode = ExamplePairingCode
			}
			resp, err := installTemplates(h, req)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", v.Name, p.Name, err)
			}
			if v.PrivateCA && resp.CACertificate == "" {
				return fmt.Errorf("%s/%s: the commands carry no CA", v.Name, p.Name)
			}
			for _, f := range formatFiles {
				body := f.Get(resp)
				if body == "" {
					return fmt.Errorf("%s/%s: %s is empty", v.Name, p.Name, f.File)
				}
				if err := writeFile(o.Out, filepath.Join("sensor", v.Name, p.Name, f.File), body); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// installTemplates calls the handler the console's Add sensor dialog calls.
func installTemplates(h *handler.SensorHandler, req handler.SensorInstallTemplatesRequest) (handler.SensorConfigTemplatesResponse, error) {
	var out handler.SensorConfigTemplatesResponse
	body, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/sensors/install-templates", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.InstallTemplates(w, r)
	if w.Code != http.StatusOK {
		return out, fmt.Errorf("install-templates answered %d: %s", w.Code, strings.TrimSpace(w.Body.String()))
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		return out, err
	}
	return out, nil
}

// cosignImageRE reads the cosign image the installer pins (lib/common.sh).
var cosignImageRE = regexp.MustCompile(`(?m)^OC_COSIGN_IMAGE="\$\{OPENCTEM_COSIGN_IMAGE:-([a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64})\}"$`)

const installTemplate = `# Install OpenCTEM {{.Version}} with Docker Compose. The host needs Docker only.
# This downloads the signed Compose bundle, checks the signature of the
# release checksums (cosign runs in the container the installer pins by
# digest) and the bundle's checksum, then starts the installer. Nothing runs
# before both checks pass.
v={{.Version}} u=https://github.com/openctemio/openctem/releases/download/$v
curl -fsSLO "$u/openctem-compose-$v.tar.gz" -fsSLO "$u/checksums-sha256.txt" -fsSLO "$u/checksums-sha256.txt.sigstore.json" &&
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" --tmpfs /tmp:size=64m -e HOME=/tmp -v "$PWD:/work:ro" -w /work \
  {{.CosignImage}} \
  verify-blob checksums-sha256.txt --bundle checksums-sha256.txt.sigstore.json \
  --certificate-identity "https://github.com/openctemio/openctem/.github/workflows/release.yml@refs/tags/$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com &&
sha256sum --ignore-missing -c checksums-sha256.txt &&
tar -xzf "openctem-compose-$v.tar.gz" && cd "openctem-compose-$v" && ./install.sh
`

// renderInstall writes the one-command install block of this release.
func renderInstall(o Options) error {
	lib, err := os.ReadFile(filepath.Join(o.Deploy, "lib", "common.sh"))
	if err != nil {
		return fmt.Errorf("installer library: %w", err)
	}
	m := cosignImageRE.FindSubmatch(lib)
	if m == nil {
		return errors.New("installer library: no pinned OC_COSIGN_IMAGE")
	}
	if o.Version == "dev" {
		// A dev build has no release to download; the block still renders
		// (a dry run checks it) with a placeholder that never resolves.
		o.Version = "v0.0.0-dev"
	}
	var b bytes.Buffer
	t := template.Must(template.New("install").Parse(installTemplate))
	if err := t.Execute(&b, map[string]string{"Version": o.Version, "CosignImage": string(m[1])}); err != nil {
		return err
	}
	return writeFile(o.Out, filepath.Join("install", "one-command.sh"), b.String())
}

// UIStrings is ui-strings-en.json: every distinct English text of the web
// console (both apps share the dictionaries), sorted.
type UIStrings struct {
	Version string   `json:"version"`
	Strings []string `json:"strings"`
}

// renderStrings collects every leaf string of the English dictionaries.
func renderStrings(o Options) error {
	seen := map[string]struct{}{}
	err := filepath.WalkDir(o.I18nDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // a directory of this repository
		if err != nil {
			return err
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		collectStrings(v, seen)
		return nil
	})
	if err != nil {
		return fmt.Errorf("web strings: %w", err)
	}
	if len(seen) == 0 {
		return fmt.Errorf("web strings: none under %s", o.I18nDir)
	}
	out := UIStrings{Version: o.Version, Strings: make([]string, 0, len(seen))}
	for s := range seen {
		out.Strings = append(out.Strings, s)
	}
	slices.Sort(out.Strings)
	raw, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	return writeFile(o.Out, "ui-strings-en.json", string(raw)+"\n")
}

func collectStrings(v any, seen map[string]struct{}) {
	switch x := v.(type) {
	case string:
		if x != "" {
			seen[x] = struct{}{}
		}
	case map[string]any:
		for _, e := range x {
			collectStrings(e, seen)
		}
	case []any:
		for _, e := range x {
			collectStrings(e, seen)
		}
	}
}

// Index is index.json.
type Index struct {
	Schema      string      `json:"schema"`
	Version     string      `json:"version"`
	GeneratedAt string      `json:"generated_at"`
	Example     IndexValues `json:"example_values"`
	Files       []IndexFile `json:"files"`
}

// IndexValues are the example values the commands carry, for a reader (or
// a check) to tell them from real ones.
type IndexValues struct {
	APIURL        string   `json:"api_url"`
	PairingCode   string   `json:"pairing_code"`
	AllowedRanges []string `json:"allowed_ranges"`
}

// IndexFile is one file of the directory.
type IndexFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// writeIndex lists every file under o.Out (the help texts a caller wrote
// included) with its digest.
func writeIndex(o Options) error {
	idx := Index{
		Schema: Schema, Version: o.Version, GeneratedAt: o.GeneratedAt.Format(time.RFC3339),
		Example: IndexValues{APIURL: ExampleAPIURL, PairingCode: ExamplePairingCode, AllowedRanges: ExampleAllowedRanges},
	}
	err := filepath.WalkDir(o.Out, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(o.Out, path)
		if err != nil || rel == "index.json" {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // the output directory
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		idx.Files = append(idx.Files, IndexFile{Path: filepath.ToSlash(rel), SHA256: hex.EncodeToString(sum[:])})
		return nil
	})
	if err != nil {
		return err
	}
	slices.SortFunc(idx.Files, func(a, b IndexFile) int { return strings.Compare(a.Path, b.Path) })
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(o.Out, "index.json", string(raw)+"\n")
}

func writeFile(root, rel, body string) error {
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(body), 0o644) //nolint:gosec // published documentation, not a secret
}
