package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// oneAsset is the inventory with one asset.
type oneAsset struct {
	fakeAssetList
	asset *assetdom.Asset
}

func (o *oneAsset) GetAsset(context.Context, string, string) (*assetdom.Asset, error) {
	if o.asset == nil {
		return nil, shared.ErrNotFound
	}
	return o.asset, nil
}

func (o *oneAsset) GetAssets(_ context.Context, _ string, ids []shared.ID) (map[shared.ID]*assetdom.Asset, error) {
	if o.asset == nil {
		return nil, shared.ErrNotFound
	}
	return map[shared.ID]*assetdom.Asset{ids[0]: o.asset}, nil
}

// get_finding names where the finding can be tested, or nothing: never a cut
// address, a guessed protocol or a place in code (docs/specs/verify-a-finding.md).
func TestMCP_FindingTarget(t *testing.T) {
	const (
		dast = vulnerability.FindingSourceDAST
		va   = vulnerability.FindingSourceVA
		hand = vulnerability.FindingSourceManual
	)
	host := "shop.example.com"
	address := func(n int) string {
		base := "https://" + host + "/"
		return base + strings.Repeat("a", n-len(base))
	}
	secret := "ghp_" + strings.Repeat("aB3dE6gH9", 4)
	tests := map[string]struct {
		source   vulnerability.FindingSource
		kind     assetdom.AssetType
		asset    string
		at       string
		line     int
		net      vulnerability.NetworkLocation
		target   string
		protocol string
	}{
		"web address":                      {source: dast, kind: assetdom.AssetTypeDomain, asset: host, at: "https://shop.example.com/login?next=/a,b", target: "https://shop.example.com/login?next=/a,b", protocol: "https"},
		"web address on another port":      {source: dast, kind: assetdom.AssetTypeDomain, asset: host, at: "http://shop.example.com:8080/", net: vulnerability.NetworkLocation{Port: 443, Service: "https"}, target: "http://shop.example.com:8080/", protocol: "http"},
		"port, protocol named":             {source: va, kind: assetdom.AssetTypeHost, asset: "db.example.com", net: vulnerability.NetworkLocation{Port: 2222, Transport: "tcp", Service: "ssh"}, target: "db.example.com:2222", protocol: "ssh"},
		"port, protocol not named":         {source: va, kind: assetdom.AssetTypeHost, asset: "db.example.com", net: vulnerability.NetworkLocation{Port: 443, Transport: "tcp"}, target: "db.example.com:443", protocol: "unknown"},
		"a scanner's word for not knowing": {source: va, kind: assetdom.AssetTypeHost, asset: "db.example.com", net: vulnerability.NetworkLocation{Port: 8443, Service: "general"}, target: "db.example.com:8443", protocol: "unknown"},
		"host without a port":              {source: va, kind: assetdom.AssetTypeHost, asset: "db.example.com", target: "db.example.com", protocol: "unknown"},
		"ipv6":                             {source: va, kind: assetdom.AssetTypeIPAddress, asset: "2001:db8::7", net: vulnerability.NetworkLocation{Port: 22}, target: "[2001:db8::7]:22", protocol: "unknown"},
		"asset unknown":                    {source: va, net: vulnerability.NetworkLocation{Port: 22}},
		"250 characters":                   {source: dast, kind: assetdom.AssetTypeDomain, asset: host, at: address(250), target: address(250), protocol: "https"},
		"251 characters":                   {source: dast, kind: assetdom.AssetTypeDomain, asset: host, at: address(251)},
		"static analysis":                  {source: vulnerability.FindingSourceSAST, kind: assetdom.AssetTypeRepository, asset: "example/payments", at: "cmd/main.go", line: 12},
		"secret, link to the code host":    {source: vulnerability.FindingSourceSecret, kind: assetdom.AssetTypeRepository, asset: "example/payments", at: "https://git.example.com/payments/blob/main/a.env"},
		"dependency on a host":             {source: vulnerability.FindingSourceSCA, kind: assetdom.AssetTypeHost, asset: "db.example.com", at: "usr/lib/libssl.so"},
		"infrastructure as code":           {source: vulnerability.FindingSourceIaC, kind: assetdom.AssetTypeHost, asset: "db.example.com", at: "main.tf"},
		"by hand on a repository":          {source: hand, kind: assetdom.AssetTypeRepository, asset: "payments"},
		"by hand, a line of a file":        {source: hand, kind: assetdom.AssetTypeHost, asset: "db.example.com", at: "cmd/main.go", line: 3},
		"cloud account":                    {source: vulnerability.FindingSourceCSPM, kind: assetdom.AssetTypeCloudAccount, asset: "123456789012"},
		"network range":                    {source: va, kind: assetdom.AssetTypeNetwork, asset: "192.0.2.0/24"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			f := findingForTarget(t, tc.source, tc.at, tc.line, tc.net)
			got := findingAnswer(t, f, tc.kind, tc.asset)
			target, protocol := got["target"], got["target_protocol"]
			if tc.target == "" {
				if target != nil || protocol != nil {
					t.Fatalf("got %v, %v; want neither field", target, protocol)
				}
				return
			}
			if target != tc.target || protocol != tc.protocol {
				t.Errorf("got %v, %v; want %s, %s", target, protocol, tc.target, tc.protocol)
			}
		})
	}

	t.Run("a secret in the address is masked as in display_title", func(t *testing.T) {
		at := "https://user:" + "hunter2horse@" + host + "/x?access_token=" + secret
		got := findingAnswer(t, findingForTarget(t, dast, at, 0, vulnerability.NetworkLocation{}), assetdom.AssetTypeDomain, host)
		target, _ := got["target"].(string)
		title, _ := got["display_title"].(string)
		if target == "" || !strings.HasSuffix(title, " on "+target) || strings.Contains(target, secret) || strings.Contains(target, "hunter2horse") {
			t.Errorf("target %q, display_title %q", target, title)
		}
	})
}

// The target belongs to the finding, not to a part: it is there with every
// part asked for as without any.
func TestMCP_FindingTargetWithParts(t *testing.T) {
	f := findingForTarget(t, vulnerability.FindingSourceDAST, "https://shop.example.com/login", 0, vulnerability.NetworkLocation{})
	alone := findingAnswer(t, f, assetdom.AssetTypeDomain, "shop.example.com")
	with := findingAnswer(t, f, assetdom.AssetTypeDomain, "shop.example.com", findingParts...)
	parts, _ := with["parts"].(map[string]any)
	if alone["parts"] != nil || len(parts) != len(findingParts) {
		t.Fatalf("parts: %v without, %v with", alone["parts"], with["parts"])
	}
	for _, got := range []map[string]any{alone, with} {
		if got["target"] != "https://shop.example.com/login" || got["target_protocol"] != "https" || got["display_title"] != alone["display_title"] {
			t.Errorf("got %v, %v, %v", got["target"], got["target_protocol"], got["display_title"])
		}
	}
}

func findingForTarget(t *testing.T, source vulnerability.FindingSource, at string, line int, n vulnerability.NetworkLocation) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "scanner", vulnerability.SeverityHigh, "Weak setting")
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle("Weak setting")
	f.SetLocation(at, line, line, 0, 0)
	f.SetNetwork(n)
	return f
}

// findingAnswer is the untrusted_data of get_finding for f on an asset.
func findingAnswer(t *testing.T, f *vulnerability.Finding, kind assetdom.AssetType, name string, include ...string) map[string]any {
	t.Helper()
	inventory := &oneAsset{}
	if name != "" {
		a, err := assetdom.NewAsset(name, kind, assetdom.CriticalityHigh)
		if err != nil {
			t.Fatal(err)
		}
		inventory.asset = a
	}
	h := newTestMCP(&fakeFindingReader{finding: f})
	h.assets = inventory
	h.priority = dirtyExplainer{}
	args, err := json.Marshal(map[string]any{"finding_id": f.ID().String(), "include": include})
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.toolGetFinding(context.WithValue(t.Context(), middleware.PermissionsKey, allReadScopes), f.TenantID().String(), args)
	if err != nil {
		t.Fatal(err)
	}
	answer, _ := out.(map[string]any)
	data, ok := answer["untrusted_data"].(map[string]any)
	if !ok {
		t.Fatalf("answer: %v", out)
	}
	return data
}

// An address follows the switch: user and password never, values and fragment
// only for a connection that may read the details of the finding.
func TestMCP_AddressOfAFinding(t *testing.T) {
	const (
		stored = "https://webuser:pw77horse@shop.example.com/cart?view=zq81&next#frag9"
		short  = "https://shop.example.com/cart?view="
		whole  = "https://shop.example.com/cart?view=zq81&next#frag9"
	)
	for _, tc := range []struct {
		access mcpoauthapp.DetailsAccess
		source vulnerability.FindingSource
		want   string
	}{
		{mcpoauthapp.DetailsOff, vulnerability.FindingSourceDAST, short},
		{mcpoauthapp.DetailsNotConsented, vulnerability.FindingSourceDAST, short},
		{mcpoauthapp.DetailsUnverified, vulnerability.FindingSourceDAST, short},
		{mcpoauthapp.DetailsAllowed, vulnerability.FindingSourceDAST, whole},
		{mcpoauthapp.DetailsAllowed, vulnerability.FindingSourcePentest, short},
	} {
		h, _, _ := detailsHandler(t, tc.source)
		f := findingForTarget(t, tc.source, stored, 0, vulnerability.NetworkLocation{})
		f.SetTitle("Open cart at " + stored)
		may := h.wholeAddresses(connectionCtx(t, tc.access, allReadScopes), f)
		target, dto := toFindingTarget(f, nil, may), toFindingDTO(f, "shop.example.com", may)
		if target.Target != tc.want || !target.TargetIncomplete || target.TargetProtocol != "https" {
			t.Errorf("%s, %s: target %+v", tc.access, tc.source, target)
		}
		if title := "Open cart at " + tc.want; dto.Title != title || dto.DisplayTitle != title+" on "+tc.want {
			t.Errorf("%s, %s: %q, %q", tc.access, tc.source, dto.Title, dto.DisplayTitle)
		}
	}
	f := findingForTarget(t, vulnerability.FindingSourceDAST, "https://shop.example.com/cart?view=", 0, vulnerability.NetworkLocation{})
	if got := toFindingTarget(f, nil, false); got.TargetIncomplete || got.Target != f.FilePath() {
		t.Errorf("nothing was left out: %+v", got)
	}
}
