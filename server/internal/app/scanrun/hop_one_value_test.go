package scanrun

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// What an earlier step found (a link, a redirect, a header of a scanned
// site) is text from outside: the next step gets one value for each.
func TestHopTargetKey_OneValue(t *testing.T) {
	for in, want := range map[string]string{
		"https://app.example.com/a,b":                    "https://app.example.com/a%2Cb",
		"https://app.example.com/next?to=x,198.51.100.7": "https://app.example.com/next?to=x%2C198.51.100.7",
		"https://app.example.com/,https://198.51.100.7/": "https://app.example.com/%2Chttps://198.51.100.7/",
		"https://app.example.com/a\uff0cb":               "https://app.example.com/a%EF%BC%8Cb",
		"https://[2001:4860::1]:8443/a,b":                "https://[2001:4860::1]:8443/a%2Cb",
		"https://app.example.com/a%2Cb":                  "https://app.example.com/a%2Cb",
		"https://app.example.com/plain":                  "https://app.example.com/plain",
	} {
		if got, ok := hopTargetKey(in); !ok || got != want {
			t.Errorf("hopTargetKey(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"app.example.com:443,198.51.100.7", "https://app.example.com,198.51.100.7/", "https://app.example.com%2C198.51.100.7/",
		"https://app.example.com:443,198.51.100.7/", "https://a,b@app.example.com/", "app.example.com\uff0c198.51.100.7"} {
		if got, ok := hopTargetKey(in); ok {
			t.Errorf("hopTargetKey(%q) = %q, want it refused", in, got)
		}
	}
}

func TestDeriveCandidates_OneValue(t *testing.T) {
	st, ok := stage.Lookup(stage.VulnTemplates)
	if !ok {
		t.Fatal("no template stage")
	}
	id := shared.NewID()
	out, _ := deriveCandidates(st, []scanrun.StepOutput{
		{AssetID: id, Type: string(asset.AssetTypeWebsite), Name: "https://app.example.com/a,198.51.100.7"},
		{AssetID: shared.NewID(), Type: string(asset.AssetTypeWebsite), Name: "https://app.example.com/a%2C198.51.100.7"},
	}, nil, nil, map[string]bool{}, map[string]int{}, 0, 0)
	if len(out.gate) != 1 || strings.Contains(out.gate[0].key, ",") {
		t.Fatalf("candidates %+v", out.gate)
	}
}
