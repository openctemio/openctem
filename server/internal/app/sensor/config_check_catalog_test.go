package sensor

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// contractChecks is every (id, code) a sensor-side emitter can report: the
// union of the check registries of sdk-go (sensorkit.CheckRegistry) and
// openctemio/sensor, copied into testdata/sensor_checks.json by
// server/scripts/sync-sensor-checks.sh (the release train runs it). The
// platform catalog must explain each one, and nothing else: a new id or code
// is registered in its own repository and added to the catalog here.
func contractChecks(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/sensor_checks.json")
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]json.RawMessage
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, src := range []string{"sdk_go", "sensor"} {
		var s struct {
			Checks []struct {
				ID    string   `json:"id"`
				Codes []string `json:"codes"`
			} `json:"checks"`
		}
		if err := json.Unmarshal(file[src], &s); err != nil || len(s.Checks) == 0 {
			t.Fatalf("testdata/sensor_checks.json: no checks for %s (%v)", src, err)
		}
		for _, c := range s.Checks {
			out[c.ID] = append(out[c.ID], c.Codes...)
		}
	}
	return out
}

// TestConfigCheckCatalog_CoversTheContractExactly is the class fix for "the
// platform does not know this check yet": a check id (or code) a sensor or
// sdk-go can report with no catalog entry fails here, with the id named.
func TestConfigCheckCatalog_CoversTheContractExactly(t *testing.T) {
	var want []string
	for id, codes := range contractChecks(t) {
		for _, c := range codes {
			want = append(want, id+" "+c)
		}
	}
	slices.Sort(want)
	got := catalogKeys()
	for _, k := range want {
		if !slices.Contains(got, k) {
			t.Errorf("catalog has no entry for %q", k)
		}
	}
	for _, k := range got {
		if !slices.Contains(want, k) {
			t.Errorf("catalog entry %q is not in the contract", k)
		}
	}
	seen := map[string]bool{}
	for _, k := range got {
		if seen[k] {
			t.Errorf("duplicate catalog entry %q", k)
		}
		seen[k] = true
	}
}

// fullParams are values for every parameter a catalog text may name.
func fullParams() map[string]sensordom.ConfigParam {
	n := int64(2)
	return map[string]sensordom.ConfigParam{
		"tool": {Name: "semgrep"}, "path": {Path: "/var/lib/openctem/state"}, "name": {Name: "SSL_CERT_FILE"},
		"replacement": {Name: "SENSOR_TOOLS"}, "suggestion": {Name: "SENSOR_MAX_JOBS"}, "key": {Name: "max_job"},
		"vars": {Names: []string{"HTTPS_PROXY", "NO_PROXY"}}, "count": {Int: &n}, "exit_code": {Int: &n},
		"host": {Host: "platform.example.com"}, "age_hours": {Int: &n}, "source": {Host: "iptoasn.com"}, "reason": {Enum: "no_echo"}, "ignored": {Names: []string{"nuclei"}}, "cause": {Enum: "server_misbehaving"},
	}
}

func TestConfigCheckCatalog_EveryEntryRenders(t *testing.T) {
	for _, e := range configCheckCatalog {
		id := strings.ReplaceAll(e.ID, "*", "semgrep")
		ex := ExplainCheck(sensordom.ConfigCheck{ID: id, Code: e.Code, Params: fullParams()})
		if !ex.Known || ex.Title == "" || ex.Why == "" || !slices.Contains(ConfigCheckGroups, ex.Group) ||
			!strings.HasPrefix(ex.DocsURL, configCheckDocsBase+"#") || e.Docs == "" {
			t.Errorf("%s %s: %+v", e.ID, e.Code, ex)
		}
		if strings.Contains(ex.Title+ex.Why, "{") || strings.Contains(ex.Why, "(not reported)") {
			t.Errorf("%s %s: unresolved placeholder in %q / %q", e.ID, e.Code, ex.Title, ex.Why)
		}
		if len(ex.Fix) != len(e.Fix) {
			t.Errorf("%s %s: rendered %d of %d fix formats", e.ID, e.Code, len(ex.Fix), len(e.Fix))
		}
		for format, snippet := range ex.Fix {
			if !slices.Contains([]string{FixFormatEnv, FixFormatCompose, FixFormatHelm}, format) {
				t.Errorf("%s %s: unknown format %s", e.ID, e.Code, format)
			}
			if format != FixFormatEnv {
				var v any
				if err := yaml.Unmarshal([]byte(snippet), &v); err != nil {
					t.Errorf("%s %s %s: not YAML: %v\n%s", e.ID, e.Code, format, err, snippet)
				}
			}
		}
	}
}

func TestExplainCheck_UnknownCheckIsNotExplained(t *testing.T) {
	for _, c := range []sensordom.ConfigCheck{
		{ID: "content.templates_signed", Code: "missing"},     // a newer sensor's id
		{ID: "identity.state_persistent", Code: "new_code"},   // a known id with an unknown code
		{ID: "storage.disk_space", Code: "low", Summary: "x"}, // group from the id
	} {
		ex := ExplainCheck(c)
		if ex.Known || ex.Title != c.ID || ex.Why != "" || len(ex.Fix) != 0 || ex.DocsURL != "" {
			t.Errorf("%s/%s explained: %+v", c.ID, c.Code, ex)
		}
	}
	if g := ExplainCheck(sensordom.ConfigCheck{ID: "storage.disk_space"}).Group; g != "storage" {
		t.Errorf("group %s", g)
	}
	if g := ExplainCheck(sensordom.ConfigCheck{ID: "weird.thing"}).Group; g != "config" {
		t.Errorf("group %s", g)
	}
}

func TestExplainCheck_WhyIsPlainTextAndFixIsEscaped(t *testing.T) {
	// The sanitizer never lets quotes-and-newlines through a path, but the
	// renderer must not depend on that: escaping is per format either way.
	hostile := "/srv/st'ate\"\n$(reboot)`id`"
	c := sensordom.ConfigCheck{ID: "identity.state_persistent", Code: "not_persistent",
		Params: map[string]sensordom.ConfigParam{"path": {Path: hostile}}}
	ex := ExplainCheck(c)
	if !strings.Contains(ex.Why, hostile) {
		t.Fatalf("why must carry the value as plain text: %q", ex.Why)
	}
	// A line break in a value could end a comment line of the env snippet:
	// the env format is left out instead.
	if env, ok := ex.Fix[FixFormatEnv]; ok {
		t.Fatalf("env fix rendered a value with a line break:\n%s", env)
	}
	quoted := "/srv/st'ate\"$(reboot)`id`"
	exq := ExplainCheck(sensordom.ConfigCheck{ID: "identity.state_persistent", Code: "not_persistent",
		Params: map[string]sensordom.ConfigParam{"path": {Path: quoted}}})
	if want := "export SENSOR_STATE_DIR=" + shellQuote(quoted) + "\n"; !strings.Contains(exq.Fix[FixFormatEnv]+"\n", want) {
		t.Fatalf("env fix not shell-quoted:\n%s", exq.Fix[FixFormatEnv])
	}
	var doc struct {
		Services struct {
			Sensor struct {
				Volumes []string `yaml:"volumes"`
			} `yaml:"sensor"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(ex.Fix[FixFormatCompose]), &doc); err != nil {
		t.Fatalf("compose fix is not YAML: %v\n%s", err, ex.Fix[FixFormatCompose])
	}
	if got := doc.Services.Sensor.Volumes; len(got) != 1 || got[0] != "state:"+hostile {
		t.Fatalf("compose volume %q, want the value as one scalar", got)
	}

	// A host parameter in the TLS fix: YAML-quoted inside the helm values.
	tls := ExplainCheck(sensordom.ConfigCheck{ID: "platform.tls", Code: "ca_file_unreadable",
		Params: map[string]sensordom.ConfigParam{"name": {Name: "SSL_CERT_FILE"}, "path": {Path: "/etc/x: y\n- z"}}})
	var helm struct {
		Sensor struct {
			Mounts []struct {
				MountPath string `yaml:"mountPath"`
			} `yaml:"extraVolumeMounts"`
		} `yaml:"sensor"`
	}
	if err := yaml.Unmarshal([]byte(tls.Fix[FixFormatHelm]), &helm); err != nil || len(helm.Sensor.Mounts) != 1 ||
		helm.Sensor.Mounts[0].MountPath != "/etc/x: y\n- z" {
		t.Fatalf("helm fix %v %+v\n%s", err, helm, tls.Fix[FixFormatHelm])
	}
}

func TestExplainCheck_FormatNeedingAMissingParamIsLeftOut(t *testing.T) {
	// No path: the state fixes that mount {path} cannot be rendered; helm
	// needs none.
	ex := ExplainCheck(sensordom.ConfigCheck{ID: "identity.state_persistent", Code: "not_persistent"})
	if _, ok := ex.Fix[FixFormatEnv]; ok {
		t.Errorf("env fix rendered without a path: %q", ex.Fix[FixFormatEnv])
	}
	if _, ok := ex.Fix[FixFormatCompose]; ok {
		t.Errorf("compose fix rendered without a path")
	}
	if ex.Fix[FixFormatHelm] == "" {
		t.Errorf("helm fix missing")
	}
	if !strings.Contains(ex.Why, "(not reported)") {
		t.Errorf("why %q", ex.Why)
	}
	// The wildcard of tool.*.binary stands in for a missing tool param.
	if ex := ExplainCheck(sensordom.ConfigCheck{ID: "tool.nuclei.binary", Code: "not_installed"}); !strings.Contains(ex.Title, "nuclei") {
		t.Errorf("title %q", ex.Title)
	}
	// An optional parameter (suggestion) is used when present only.
	with := ExplainCheck(sensordom.ConfigCheck{ID: "config.env_unknown", Code: "unknown", Params: map[string]sensordom.ConfigParam{
		"name": {Name: "SENSOR_MAX_JOB"}, "suggestion": {Name: "SENSOR_MAX_JOBS"}}})
	without := ExplainCheck(sensordom.ConfigCheck{ID: "config.env_unknown", Code: "unknown", Params: map[string]sensordom.ConfigParam{
		"name": {Name: "SENSOR_MAX_JOB"}}})
	if !strings.Contains(with.Fix[FixFormatEnv], "Did you mean 'SENSOR_MAX_JOBS'") || strings.Contains(without.Fix[FixFormatEnv], "Did you mean") ||
		!strings.Contains(without.Fix[FixFormatEnv], "unset 'SENSOR_MAX_JOB'") {
		t.Errorf("with:\n%s\nwithout:\n%s", with.Fix[FixFormatEnv], without.Fix[FixFormatEnv])
	}
}

func TestConfigReportLimitsMatchTheWire(t *testing.T) {
	if sensordom.MaxConfigReportBytes != protov2.MaxConfigReportBytes {
		t.Fatalf("domain %d, wire %d", sensordom.MaxConfigReportBytes, protov2.MaxConfigReportBytes)
	}
}

func TestSortConfigChecks(t *testing.T) {
	mk := func(id, status string) ConfigCheckView {
		c := sensordom.ConfigCheck{ID: id, Status: status}
		return ConfigCheckView{Check: c, Explanation: ExplainCheck(c)}
	}
	checks := []ConfigCheckView{
		mk("tool.a.binary", "pass"), mk("policy.local", "warn"), mk("tool.b.binary", "fail"),
		mk("platform.tls", "fail"), mk("identity.key_renewal", "skip"), mk("runtime.command_poller", "error"),
	}
	sortConfigChecks(checks)
	var got []string
	for _, c := range checks {
		got = append(got, c.Check.ID)
	}
	want := []string{"platform.tls", "tool.b.binary", "runtime.command_poller", "policy.local", "identity.key_renewal", "tool.a.binary"}
	if !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// loadCheckDictionary reads the console's catalog of check texts for a
// language (web/src/lib/i18n/dictionaries/<lang>/sensorCheck.json).
func loadCheckDictionary(t *testing.T, lang string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../../../../web/src/lib/i18n/dictionaries/" + lang + "/sensorCheck.json")
	if err != nil {
		t.Fatal(err)
	}
	d := map[string]string{}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func placeholders(s string) []string {
	m := whyParamRE.FindAllString(s, -1)
	slices.Sort(m)
	return m
}

// TestConfigCheckCatalog_EveryTextIsTranslated is the owner rule "every
// user-facing text exists in en and vi": each catalog entry's title and why
// has its key in both console dictionaries, the English one equals the
// catalog's (so the two cannot drift), the Vietnamese one names the same
// {placeholders}, and the dictionaries hold no key the catalog lacks.
func TestConfigCheckCatalog_EveryTextIsTranslated(t *testing.T) {
	en, vi := loadCheckDictionary(t, "en"), loadCheckDictionary(t, "vi")
	want := map[string]bool{}
	for _, e := range configCheckCatalog {
		for part, english := range map[string]string{"title": e.Title, "why": e.Why} {
			key := CheckMessageKey(e.ID, e.Code, part)
			want[key] = true
			if en[key] != english {
				t.Errorf("%s: en dictionary has %q, the catalog says %q", key, en[key], english)
			}
			v := vi[key]
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: no Vietnamese text", key)
			} else if !slices.Equal(placeholders(v), placeholders(english)) {
				t.Errorf("%s: Vietnamese placeholders %v differ from English %v", key, placeholders(v), placeholders(english))
			}
		}
	}
	for _, d := range []map[string]string{en, vi} {
		for key := range d {
			if !want[key] {
				t.Errorf("dictionary key %q has no catalog entry", key)
			}
		}
	}
}

func TestExplainCheck_CarriesTranslationKeysAndParams(t *testing.T) {
	ex := ExplainCheck(sensordom.ConfigCheck{ID: "tool.semgrep.binary", Code: "not_installed"})
	if ex.TitleKey != "sensorCheck.tool.any.binary.not_installed.title" || ex.WhyKey != "sensorCheck.tool.any.binary.not_installed.why" || ex.Params["tool"] != "semgrep" {
		t.Errorf("%+v", ex)
	}
	if u := ExplainCheck(sensordom.ConfigCheck{ID: "nope.never", Code: "x"}); u.TitleKey != "" || u.WhyKey != "" {
		t.Errorf("an unknown check has no key: %+v", u)
	}
}
