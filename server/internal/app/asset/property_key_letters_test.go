package asset

import (
	"testing"
	"unicode/utf8"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
)

// A key keeps every letter: only the case of A to Z changes.
func TestCamelToSnakeCase_KeepsEveryLetter(t *testing.T) {
	for in, want := range map[string]string{
		"":               "",
		"cpuCores":       "cpu_cores",
		"memoryGB":       "memory_gb",
		"apiURL":         "api_url",
		"URLPath":        "url_path",
		"Vendor":         "vendor",
		"record_type":    "record_type",
		"port 8080-a":    "port 8080-a",
		"Địa điểm":       "Địa điểm",
		"phòngBan":       "phòng_ban",
		"giá trị":        "giá trị",
		"\u0100rea":      "\u0100rea", // low byte 0
		"\u1e00rea":      "\u1e00rea", // low byte 0
		"機器":             "機器",
		"rack\U0001f4e6": "rack\U0001f4e6",
		"bad\xffkey":     "bad\ufffdkey",
	} {
		got := camelToSnakeCase(in)
		if got != want {
			t.Errorf("camelToSnakeCase(%q) = %q, want %q", in, got, want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("camelToSnakeCase(%q) = %q is not valid UTF-8", in, got)
		}
	}
}

// Every platform-owned key stays refused, as written and in camel case. A key
// with another letter is a different key: it is the user's own and is stored
// under its own name, never under the platform's.
func TestReservedPropertyKeys_LettersOutsideASCII(t *testing.T) {
	for _, k := range []string{
		"is_crown_jewel", "isCrownJewel", "IsCrownJewel", "businessImpactScore", "business_impact_notes",
		"aliases", "Aliases", "discoverySource", "discoveryTool", "serviceKind", "kindSource", "webEvidence",
		"__promoted_sub_type",
	} {
		if !isReservedUserPropertyKey(k) {
			t.Errorf("%q is accepted, want it refused", k)
		}
	}
	const own = "\u0161liases"        // the low byte of U+0161 is 'a'
	const mark = "\u0161\u0100liases" // not a platform key either way
	for _, k := range []string{own, mark, "Địa điểm"} {
		if isReservedUserPropertyKey(k) {
			t.Errorf("%q is refused, want it accepted", k)
		}
		out := PromoteKnownProperties(CreateAssetInput{Name: "srv", Type: "host", Properties: map[string]any{k: "x"}})
		if out.Properties[k] != "x" || len(out.Properties) != 1 {
			t.Errorf("%q is stored as %v", k, out.Properties)
		}
		for stored := range out.Properties {
			if assetdom.IsReservedPropertyKey(stored) {
				t.Errorf("%q is stored under the platform's key %q", k, stored)
			}
		}
	}
}
