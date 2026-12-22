package versions

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testneed"
	"github.com/openctemio/openctem/server/pkg/version"
)

// rootManifest is the repository's versions.yaml (two levels above server/).
func rootManifest(t *testing.T) []byte {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "versions.yaml"))
	if err != nil {
		testneed.Skipf(t, "no repository versions.yaml next to this module: %v", err)
	}
	return b
}

func TestManifestParses(t *testing.T) {
	if _, err := Parse(manifestYAML); err != nil {
		t.Fatalf("embedded versions.yaml: %v", err)
	}
}

// The embedded copy is the repository's versions.yaml, byte for byte
// (sync-versions.sh writes it).
func TestEmbeddedCopyMatchesRoot(t *testing.T) {
	if root := rootManifest(t); !bytes.Equal(root, manifestYAML) {
		t.Fatal("server/internal/versions/versions.yaml differs from versions.yaml: run .github/scripts/release/sync-versions.sh")
	}
}

// Every getter returns the value versions.yaml holds, read here the way the
// release scripts read it (two levels, no YAML library).
func TestGettersEqualManifest(t *testing.T) {
	get := func(section, key string) string {
		cur := ""
		for _, line := range strings.Split(string(manifestYAML), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !strings.HasPrefix(line, " ") {
				cur = strings.TrimSuffix(strings.TrimSpace(line), ":")
				continue
			}
			k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
			if cur == section && k == key {
				return strings.Trim(strings.TrimSpace(v), `"`)
			}
		}
		t.Fatalf("%s.%s not in versions.yaml", section, key)
		return ""
	}
	for name, c := range map[string][2]string{
		"SensorLatest":   {SensorLatest(), get("sensor", "latest")},
		"SensorMin":      {SensorMin(), get("sensor", "min")},
		"SensorImage":    {SensorImage(), get("sensor", "image")},
		"SDKLatest":      {SDKLatest(), get("sdk", "latest")},
		"SDKMin":         {SDKMin(), get("sdk", "min")},
		"SDKAdvisories":  {strings.Join(SDKAdvisories(), " "), strings.Join(strings.Fields(get("sdk", "advisories")), " ")},
		"CIRunnerLatest": {CIRunnerLatest(), get("ci", "latest")},
		"CIRunnerMin":    {CIRunnerMin(), get("ci", "min")},
	} {
		if c[0] != c[1] {
			t.Errorf("%s() = %q, versions.yaml says %q", name, c[0], c[1])
		}
	}
	if p, ok := LookupProduct(get("sensor", "product")); !ok || p.ID != DefaultProductID {
		t.Errorf("sensor.product is %q, want %q", get("sensor", "product"), DefaultProductID)
	}
	ct, ok := LookupProduct(get("connector-tenable", "product"))
	if !ok || ct.Latest != get("connector-tenable", "latest") || ct.Image != get("connector-tenable", "image") {
		t.Errorf("connector-tenable entry = %+v", ct)
	}
}

const validManifest = `sensor:
  product: openctemio-sensor
  latest: v0.5.0
  min: ""
  image: ghcr.io/openctemio/sensor
  install: sensor
  release_identity: https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml
other:
  product: openctemio-other
  latest: v0.1.0
  min: v0.1.0
  image: registry.example.com:5000/team/other
  install: other
  release_identity: https://github.com/openctemio/other/.github/workflows/images.yml
sdk:
  latest: v0.3.0
  min: v0.1.0
  advisories: "v0.1.0 v0.2.1"
ci:
  latest: v0.3.0
  min: ""
`

func TestParseValid(t *testing.T) {
	m, err := Parse([]byte(validManifest))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Products) != 2 || m.Products[0].ID != "openctemio-sensor" || m.Products[1].Key != "other" {
		t.Fatalf("products = %+v", m.Products)
	}
	if got := m.Products[1].ImageRef(); got != "registry.example.com:5000/team/other:v0.1.0" {
		t.Errorf("ImageRef = %q", got)
	}
	if strings.Join(m.SDKAdvisories, ",") != "v0.1.0,v0.2.1" {
		t.Errorf("advisories = %v", m.SDKAdvisories)
	}
}

// A malformed manifest is an error, never a fallback.
func TestParseRejects(t *testing.T) {
	for name, c := range map[string]struct{ old, new, want string }{
		"not yaml":             {"sensor:", "sensor: [", "not YAML"},
		"pre-release":          {"latest: v0.5.0", "latest: v0.5.0-rc.1", "sensor.latest"},
		"missing section":      {"ci:\n  latest: v0.3.0\n  min: \"\"\n", "", `section "ci" is missing`},
		"unknown key":          {"  advisories:", "  minimum: v0.1.0\n  advisories:", "sdk.minimum: unknown key"},
		"missing key":          {"  install: other\n", "", "other.install is missing"},
		"required empty":       {"latest: v0.1.0", `latest: ""`, "other.latest must be set"},
		"list value":           {`advisories: "v0.1.0 v0.2.1"`, "advisories: [v0.1.0]", "sdk.advisories: must be a string"},
		"bad advisory":         {"v0.2.1", "latest", "sdk.advisories"},
		"three levels":         {"  min: v0.1.0\n", "  min:\n    x: y\n", "other.min: must be a string"},
		"image with tag":       {"team/other\n", "team/other:v1\n", "other.image"},
		"shell in image":       {"team/other\n", "team/other;rm\n", "other.image"},
		"foreign identity":     {"openctemio/other/.github", "evil/other/.github", "release_identity"},
		"duplicate product":    {"product: openctemio-other", "product: openctemio-sensor", "listed twice"},
		"bad product id":       {"product: openctemio-other", "product: Other/Thing", "other.product"},
		"no scanning sensor":   {"product: openctemio-sensor", "product: openctemio-scanner", "scanning sensor"},
		"bad section name":     {"other:\n", "Other_X:\n", "section name"},
		"bad install":          {"install: other", "install: ../x", "other.install"},
		"duplicate key":        {"  min: v0.1.0\n", "  min: v0.1.0\n  min: v0.1.0\n", "other.min"},
		"min above latest":     {"min: v0.1.0", "min: v0.2.0", "other.min v0.2.0 is newer"},
		"sdk min not version":  {"  min: v0.1.0\n  advisories", "  min: soon\n  advisories", "sdk.min"},
		"sdk min above latest": {"  min: v0.1.0\n  advisories", "  min: v0.4.0\n  advisories", "sdk.min v0.4.0 is newer"},
		"ci min above latest":  {"ci:\n  latest: v0.3.0\n  min: \"\"", "ci:\n  latest: v0.3.0\n  min: v0.4.0", "ci.min v0.4.0 is newer"},
		"duplicate section":    {"sdk:\n", "ci:\n  latest: v0.3.0\n  min: \"\"\nsdk:\n", "ci"},
		"top level not a map":  {validManifest, "- a\n", "top level"},
		"section not a map":    {"ci:\n  latest: v0.3.0\n  min: \"\"", "ci: 0.1.0", "ci: must be a mapping"},
		"ci min not a version": {"ci:\n  latest: v0.3.0\n  min: \"\"", "ci:\n  latest: v0.3.0\n  min: x", "ci.min"},
	} {
		t.Run(name, func(t *testing.T) {
			in := strings.Replace(validManifest, c.old, c.new, 1)
			if in == validManifest {
				t.Fatalf("test case does not change the manifest")
			}
			_, err := Parse([]byte(in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Parse error = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

func TestMustParsePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("mustParse accepted a malformed manifest")
		}
	}()
	mustParse([]byte("sensor: ["))
}

func TestGettersReturnCopies(t *testing.T) {
	ps := Products()
	ps[0].Latest = "v9.9.9"
	if SensorLatest() == "v9.9.9" {
		t.Fatal("Products() exposes the catalog")
	}
}

// A new sensor product is data: the operator's products file adds it to the
// catalog, with its own release line and image, and no Go names it.
func TestLoadExtraProducts_ToyProduct(t *testing.T) {
	t.Cleanup(func() { _ = LoadExtraProducts("") })
	if err := LoadExtraProducts(filepath.Join("testdata", "toy-products.yaml")); err != nil {
		t.Fatal(err)
	}
	p, ok := LookupProduct("acme-toy-sensor")
	if !ok || p.Latest != "v1.2.3" || p.Min != "v1.0.0" || p.ImageRef() != "ghcr.io/acme/toy-sensor:v1.2.3" || p.Install != "acme-toy" {
		t.Fatalf("toy product = %+v (%v)", p, ok)
	}
	all := Products()
	if len(all) != len(Embedded().Products)+1 || all[len(all)-1].ID != "acme-toy-sensor" {
		t.Fatalf("catalog = %+v", all)
	}
	if _, ok := Embedded().Product("acme-toy-sensor"); ok {
		t.Fatal("the embedded manifest must not change")
	}
	// Clearing the file clears the products.
	if err := LoadExtraProducts(""); err != nil {
		t.Fatal(err)
	}
	if _, ok := LookupProduct("acme-toy-sensor"); ok {
		t.Fatal("toy product still listed after clearing")
	}
}

// SECURITY: the operator's file can add products only. It cannot redefine a
// built-in product (its image or release line), smuggle a fixed section, or
// put a value in a shell snippet that is not a plain token.
func TestParseExtraProducts_Refusals(t *testing.T) {
	ok := "acme:\n  product: acme-x\n  latest: v1.0.0\n  min: \"\"\n  image: ghcr.io/acme/x\n  install: acme-x\n  release_identity: \"\"\n"
	if ps, err := ParseExtraProducts([]byte(ok), Embedded()); err != nil || len(ps) != 1 {
		t.Fatalf("valid file: %v %v", ps, err)
	}
	if ps, err := ParseExtraProducts([]byte("# nothing\n"), Embedded()); err != nil || len(ps) != 0 {
		t.Fatalf("empty file: %v %v", ps, err)
	}
	cases := map[string]string{
		"built-in product id":   strings.Replace(ok, "acme-x\n  latest", DefaultProductID+"\n  latest", 1),
		"built-in section":      strings.Replace(ok, "acme:", "sensor:", 1),
		"fixed section":         "sdk:\n  latest: v9.9.9\n  min: \"\"\n  advisories: \"\"\n",
		"tag in the image":      strings.Replace(ok, "ghcr.io/acme/x", "ghcr.io/acme/x:latest", 1),
		"shell in the image":    strings.Replace(ok, "ghcr.io/acme/x", "ghcr.io/acme/x;curl", 1),
		"install path":          strings.Replace(ok, "install: acme-x", "install: ../etc", 1),
		"identity not GitHub":   strings.Replace(ok, "release_identity: \"\"", "release_identity: https://example.com/x.yml", 1),
		"identity with a quote": strings.Replace(ok, `release_identity: ""`, `release_identity: "https://github.com/acme/x/.github/workflows/a.yml'; curl x"`, 1),
		"product id with shell": strings.Replace(ok, "product: acme-x", `product: "acme;rm"`, 1),
		"unknown key":           ok + "  extra: x\n",
		"listed twice":          ok + strings.Replace(ok, "acme:", "acme2:", 1),
		"version not semver":    strings.Replace(ok, "v1.0.0", "1.0", 1),
		"not a mapping":         "- a\n- b\n",
	}
	for name, body := range cases {
		if _, err := ParseExtraProducts([]byte(body), Embedded()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := LoadExtraProducts(filepath.Join("testdata", "missing.yaml")); err == nil {
		t.Error("a missing file must stop the start")
	}
}

// A release learned from the feed raises the effective latest of a built-in
// product and the SDK, with its digest; it never lowers one, never touches an
// operator's product, and a malformed value is dropped.
func TestSetLearned_Overlay(t *testing.T) {
	t.Cleanup(func() { SetLearned(nil); _ = LoadExtraProducts("") })
	builtIn, _ := Embedded().Product(DefaultProductID)
	digest := "sha256:" + strings.Repeat("ab", 32)

	if p, _ := LookupProduct(DefaultProductID); p.LatestSource != SourceBuiltIn || p.Digest != builtIn.Digest || p.Latest != builtIn.Latest {
		t.Fatalf("without a feed: %+v", p)
	}

	SetLearned(map[string]Learned{
		"sensor": {Version: "v99.0.0", Digest: digest},
		SDKKey:   {Version: "v98.0.0"},
	})
	p, _ := LookupProduct(DefaultProductID)
	if p.Latest != "v99.0.0" || p.LatestSource != SourceFeed || p.Digest != digest ||
		p.ImageRef() != builtIn.Image+":v99.0.0@"+digest {
		t.Fatalf("learned sensor: %+v (%s)", p, p.ImageRef())
	}
	if SensorLatest() != "v99.0.0" || SDKLatest() != "v98.0.0" {
		t.Fatalf("getters: sensor %s sdk %s", SensorLatest(), SDKLatest())
	}
	if ps := Products(); ps[0].Latest != "v99.0.0" {
		t.Fatalf("Products: %+v", ps[0])
	}
	// Min is never taken from the feed.
	if p.Min != builtIn.Min {
		t.Fatalf("min changed: %s", p.Min)
	}

	// SECURITY: an older release (a stale or replayed feed) never lowers
	// the built-in one, and its digest is not used.
	SetLearned(map[string]Learned{"sensor": {Version: "v0.0.1", Digest: digest}, SDKKey: {Version: "v0.0.1"}})
	if p, _ := LookupProduct(DefaultProductID); p.Latest != builtIn.Latest || p.Digest != builtIn.Digest || p.LatestSource != SourceBuiltIn {
		t.Fatalf("older learned release lowered the built-in one: %+v", p)
	}
	if SDKLatest() != Embedded().SDKLatest {
		t.Fatalf("older learned SDK lowered the built-in one: %s", SDKLatest())
	}

	// Malformed values are dropped.
	SetLearned(map[string]Learned{"sensor": {Version: "latest"}, SDKKey: {Version: "v99.0.0", Digest: "sha256:nothex"}})
	if p, _ := LookupProduct(DefaultProductID); p.Latest != builtIn.Latest {
		t.Fatalf("malformed version used: %+v", p)
	}
	if SDKLatest() != "v99.0.0" {
		t.Fatalf("valid version with a bad digest: %s", SDKLatest())
	}

	// An operator's product is never overlaid, even under a learned key
	// that matches its section name.
	if err := LoadExtraProducts(filepath.Join("testdata", "toy-products.yaml")); err != nil {
		t.Fatal(err)
	}
	toy, _ := LookupProduct("acme-toy-sensor")
	SetLearned(map[string]Learned{toy.Key: {Version: "v99.0.0"}})
	if p, _ := LookupProduct("acme-toy-sensor"); p.Latest != "v1.2.3" || p.LatestSource != SourceOperator {
		t.Fatalf("operator product overlaid: %+v", p)
	}
}

func TestBaseRelease(t *testing.T) {
	for in, want := range map[string]string{
		"v0.15.0":                "v0.15.0",
		"v0.15.0-rc.1":           "v0.15.0",
		"v0.15.0-dev+abc12345":   "v0.15.0",
		" v1.2.3 ":               "v1.2.3",
		"dev":                    "",
		"":                       "",
		"0.15.0":                 "",
		"v0.15":                  "",
		"v0.15.0.1":              "",
		"release-v0.15.0-broken": "",
	} {
		if got := baseRelease(in); got != want {
			t.Errorf("baseRelease(%q) = %q, want %q", in, got, want)
		}
	}
}

// The platform release comes from the build, so the embedded manifest names
// none: a release needs no version-bump commit on develop.
func TestPlatformReleaseFromBuild(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "v9.8.7-dev+deadbeef"
	if got := PlatformRelease(); got != "v9.8.7" {
		t.Errorf("PlatformRelease() = %q, want v9.8.7", got)
	}
	if strings.Contains(string(manifestYAML), "platform:") {
		t.Error("versions.yaml must not carry a platform section")
	}
}

// The CI runner's effective latest release: the verified feed raises the
// built-in ci.latest and never lowers it; an invalid learned value is dropped;
// ci.min never comes from the feed.
func TestCIRunnerLatest_Overlay(t *testing.T) {
	t.Cleanup(func() { SetLearned(nil) })
	base := CIRunnerBaseline()
	if CIRunnerLatest() != base {
		t.Fatalf("without a feed: %s, want the baseline %s", CIRunnerLatest(), base)
	}

	SetLearned(map[string]Learned{CIKey: {Version: "v99.1.0"}})
	if got := CIRunnerLatest(); got != "v99.1.0" {
		t.Fatalf("feed newer than the baseline: %s", got)
	}
	if CIRunnerBaseline() != base || CIRunnerMin() != Embedded().CIRunnerMin {
		t.Fatalf("baseline or min changed by the feed: %s %s", CIRunnerBaseline(), CIRunnerMin())
	}

	// SECURITY: a stale or replayed feed never lowers the baseline.
	SetLearned(map[string]Learned{CIKey: {Version: "v0.0.1"}})
	if got := CIRunnerLatest(); got != base {
		t.Fatalf("older learned release lowered the baseline: %s", got)
	}

	// Invalid values are dropped, so the baseline applies.
	for _, bad := range []string{"latest", "v1.2", "1.2.3", "v1.2.3-rc.1", "v9.9.9; rm -rf /"} {
		SetLearned(map[string]Learned{CIKey: {Version: bad}})
		if got := CIRunnerLatest(); got != base {
			t.Fatalf("invalid learned %q used: %s", bad, got)
		}
	}

	// Another component's release never moves the CI runner's.
	SetLearned(map[string]Learned{"sensor": {Version: "v99.0.0"}, SDKKey: {Version: "v99.0.0"}})
	if got := CIRunnerLatest(); got != base {
		t.Fatalf("other components moved ci: %s", got)
	}
}

// Every first-party image in the manifest is pinned by digest, so the install
// snippets run image:tag@digest and a tag moved on the registry changes nothing
// for a new install. release scripts write the digest together with latest.
func TestFirstPartyProductsArePinnedByDigest(t *testing.T) {
	t.Cleanup(func() { SetLearned(nil) })
	SetLearned(nil)
	seen := 0
	for _, p := range Embedded().Products {
		if !strings.HasPrefix(p.Image, "ghcr.io/openctemio/") {
			continue
		}
		seen++
		if !digestRE.MatchString(p.Digest) {
			t.Errorf("%s: built-in digest %q is not sha256:<64 hex>", p.Key, p.Digest)
		}
		want := p.Image + ":" + p.Latest + "@" + p.Digest
		if got := p.ImageRef(); got != want {
			t.Errorf("%s: ImageRef %q, want %q", p.Key, got, want)
		}
		if lp, ok := LookupProduct(p.ID); !ok || lp.ImageRef() != want {
			t.Errorf("%s: effective ImageRef %q, want %q", p.Key, lp.ImageRef(), want)
		}
	}
	if seen == 0 {
		t.Fatal("no first-party product in the manifest")
	}
}

func TestParseDigest(t *testing.T) {
	base := "sensor:\n  product: openctemio-sensor\n  latest: v1.0.0\n  min: \"\"\n  image: ghcr.io/openctemio/sensor\n  install: sensor\n  release_identity: https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml\n  digest: %s\nsdk:\n  latest: v1.0.0\n  min: \"\"\n  advisories: \"\"\nci:\n  latest: v1.0.0\n  min: \"\"\n"
	good := "sha256:" + strings.Repeat("0f", 32)
	m, err := Parse([]byte(fmt.Sprintf(base, good)))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := m.Product("openctemio-sensor"); p.Digest != good {
		t.Fatalf("digest not read: %+v", p)
	}
	for _, bad := range []string{"sha256:abc", "md5:" + strings.Repeat("0", 32), "sha256:" + strings.Repeat("0F", 32)} {
		if _, err := Parse([]byte(fmt.Sprintf(base, bad))); err == nil {
			t.Errorf("digest %q accepted", bad)
		}
	}
}
