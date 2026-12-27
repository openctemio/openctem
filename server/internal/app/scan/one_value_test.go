package scan

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Group members are inventory names nobody typed: a URL among them is sent
// as one value, and a name that is not one target goes to no network tool.
func TestResolveScanTargets_EveryTargetIsOneValue(t *testing.T) {
	names := []string{"https://app.example.com/a,b", "https://app.example.com/x?ids=1,2", "203.0.113.5:80,198.51.100.7",
		"203.0.113.0/24 198.51.100.0/24", "app.example.com"}
	newSvc := func() *Service {
		repo := &typedMembersRepo{}
		for i, n := range names {
			typ := asset.AssetTypeWebsite
			if i > 1 {
				typ = asset.AssetTypeHost
			}
			repo.members = append(repo.members, member(n, typ, ""))
		}
		return allowAllChecks(&Service{assetGroupRepo: repo, logger: logger.NewNop()})
	}
	for _, scanner := range []string{"nuclei", "httpx", "katana", "naabu", "a-tool-of-ours"} {
		svc := newSvc()
		sc := testScan(scanner, "https://typed.example.com/c,d")
		sc.AssetGroupID = shared.NewID()
		got, err := svc.resolveScanTargets(context.Background(), sc)
		if err != nil {
			t.Fatalf("%s: %v", scanner, err)
		}
		for _, target := range got.Targets {
			if strings.ContainsAny(target, ", ") {
				t.Errorf("%s is sent %q", scanner, target)
			}
		}
		if scanner == "nuclei" {
			want := []string{"https://typed.example.com/c%2Cd", "https://app.example.com/a%2Cb", "https://app.example.com/x?ids=1%2C2", "app.example.com"}
			if !reflect.DeepEqual(got.Targets, want) {
				t.Errorf("targets %q, want %q", got.Targets, want)
			}
			// What is left out is counted and said, never silent.
			if len(got.SkippedNames["not_one_target"]) != 2 || !strings.Contains(strings.Join(got.Warnings, "\n"), "one target per entry") {
				t.Errorf("left out %q, warnings %q", got.SkippedNames, got.Warnings)
			}
			for _, target := range got.Targets[1:] {
				if _, ok := got.Inventory[strings.ToLower(target)]; !ok {
					t.Errorf("%q lost its asset", target)
				}
			}
		}
	}
	// A run with nothing else to scan is refused in plain words.
	only := &typedMembersRepo{members: []*assetgroup.ScanMember{member("203.0.113.5:80,198.51.100.7", asset.AssetTypeHost, "")}}
	noneLeft := allowAllChecks(&Service{assetGroupRepo: only, logger: logger.NewNop()})
	none := testScan("naabu")
	none.AssetGroupID = shared.NewID()
	if left, err := noneLeft.resolveScanTargets(context.Background(), none); err != nil {
		t.Error(err)
	} else {
		var de *shared.DomainError
		if err := recordResolvedTargets(none, left, map[string]any{}); !errors.As(err, &de) || de.Code != "TARGET_NOT_ONE_VALUE" ||
			!strings.Contains(de.Message, "one target per entry") {
			t.Errorf("nothing left to scan: %v", err)
		}
	}

	// A tool that scans code takes a repository under any name.
	repo := &typedMembersRepo{members: []*assetgroup.ScanMember{member("payments, core", asset.AssetTypeRepository, "")}}
	svc := allowAllChecks(&Service{assetGroupRepo: repo, logger: logger.NewNop()})
	sc := testScan("semgrep")
	sc.AssetGroupID = shared.NewID()
	got, err := svc.resolveScanTargets(context.Background(), sc)
	if err != nil || !reflect.DeepEqual(got.Targets, []string{"payments, core"}) {
		t.Errorf("code scan: %+v, %v", got, err)
	}
}

// The gate itself refuses text that is not one value, whoever calls it, and
// says so; it never answers with a text the caller did not ask about.
func TestResolveDispatchTargets_RefusesWhatIsNotOneValue(t *testing.T) {
	svc := &Service{scopeExclusions: &stubExclusions{}, attributionGate: &stubGate{}, zones: &gateZones{}, logger: logger.NewNop()}
	bad := []string{"https://app.example.com/a,b", "https://app.example.com,198.51.100.7/", "app.example.com:443,198.51.100.7"}
	for _, nonNetwork := range []bool{false, true} {
		got, err := svc.ResolveDispatchTargets(context.Background(), DispatchTargetsInput{TenantID: shared.NewID(),
			Targets: append([]string{"app.example.com"}, bad[:2]...), AllowNonNetworkTargets: nonNetwork})
		if err != nil {
			t.Fatal(err)
		}
		codes := refusalCodes(got)
		if !reflect.DeepEqual(got.Allowed, []string{"app.example.com"}) || codes[bad[0]] != "not_one_target" || codes[bad[1]] != "not_one_target" {
			t.Errorf("non network %v: allowed %q refused %v", nonNetwork, got.Allowed, got.Refused)
		}
	}
	got, err := svc.ResolveDispatchTargets(context.Background(), DispatchTargetsInput{TenantID: shared.NewID(), Targets: bad})
	if err != nil || len(got.Allowed) != 0 || len(got.Refused) != len(bad) {
		t.Errorf("allowed %v refused %v, %v", got, got.Refused, err)
	}
}

// A workflow step's tool gets no such target from the run's list either.
func TestFilterStepTargets_EveryTargetIsOneValue(t *testing.T) {
	svc := allowAllChecks(&Service{logger: logger.NewNop()})
	rc := map[string]any{"targets": []string{"app.example.com", "office network", "203.0.113.5:80,198.51.100.7"},
		RunContextKeyTargetTypes: map[string]string{"office network": "network", "203.0.113.5:80,198.51.100.7": "host"}}
	got, err := svc.FilterStepTargets(context.Background(), shared.NewID(), "naabu", rc)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Targets, []string{"app.example.com"}) || got.Refused != 2 || !strings.Contains(got.Reason, "one target per entry") {
		t.Errorf("step targets %+v", got)
	}
}

// The approval rules and the approver see the text that is sent.
func TestGovernanceSubjectOf_SeesTheTextThatIsSent(t *testing.T) {
	assets := &stubApprovalAssets{}
	s := allowAllChecks(&Service{logger: logger.NewNop()})
	s.SetApprovalGate(nil, assets)
	sc := testScan("nuclei", "https://app.example.com/a,b", "app.example.com:443")
	def, _, err := s.GovernanceSubjectOf(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := s.resolveScanTargets(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(def.Targets, sent.Targets) || sent.Targets[0] != "https://app.example.com/a%2Cb" {
		t.Errorf("approval sees %q, the sensor gets %q", def.Targets, sent.Targets)
	}
}

// A scan command from the API carries the checked text.
func TestCommandTargets_OneValue(t *testing.T) {
	_, got, err := commandTargets(json.RawMessage(`{"target":"https://app.example.com/a,b","targets":["https://app.example.com/a%2Cb","app.example.com"]}`))
	if err != nil || !reflect.DeepEqual(got, []string{"https://app.example.com/a%2Cb", "app.example.com"}) {
		t.Errorf("targets %q, %v", got, err)
	}
	for _, p := range []string{`{"target":"203.0.113.5:80,198.51.100.7"}`, `{"targets":["203.0.113.5 198.51.100.7"]}`, `{"targets":["https://app.example.com%2C198.51.100.7/"]}`} {
		if _, got, err := commandTargets(json.RawMessage(p)); err == nil {
			t.Errorf("%s accepted as %q", p, got)
		}
	}
}

// The rule is about network targets. A tool that declares only other types (a
// cloud account, a storage bucket) gets its assets under any name; one that
// takes a network type, or declares nothing the platform knows, does not.
func TestEveryTargetIsOneValue_OnlyForNetworkTools(t *testing.T) {
	tools := &stubTools{tools: map[string]*tool.Tool{
		"cloud":  {Name: "cloud", SupportedTargets: []string{"cloud_account", "storage"}},
		"images": {Name: "images", SupportedTargets: []string{"container"}},
		"mixed":  {Name: "mixed", SupportedTargets: []string{"cloud_account", "host"}},
		"nets":   {Name: "nets", SupportedTargets: []string{"network"}},
		"silent": {Name: "silent"},
		"odd":    {Name: "odd", SupportedTargets: []string{"something-else"}},
	}}
	for _, c := range []struct {
		tool, name string
		typ        asset.AssetType
		sent       bool
	}{
		{"cloud", "Prod account", asset.AssetTypeCloudAccount, true},
		{"images", "payments, core", asset.AssetTypeContainer, true},
		{"mixed", "Prod account", asset.AssetTypeCloudAccount, false},
		{"nets", "office network", asset.AssetTypeNetwork, false},
		{"silent", "Prod account", asset.AssetTypeCloudAccount, false},
		{"odd", "Prod account", asset.AssetTypeCloudAccount, false},
		{"unknown", "Prod account", asset.AssetTypeCloudAccount, false},
	} {
		want := []string{}
		if c.sent {
			want = []string{c.name}
		}
		repo := &typedMembersRepo{members: []*assetgroup.ScanMember{member(c.name, c.typ, "")}}
		svc := allowAllChecks(&Service{assetGroupRepo: repo, toolRepo: tools, zones: &gateZones{}, attributionGate: &constraintGate{}, logger: logger.NewNop()})
		sc := testScan(c.tool)
		sc.AssetGroupID = shared.NewID()
		run, err := svc.resolveScanTargets(context.Background(), sc)
		if err != nil {
			t.Fatalf("%s: %v", c.tool, err)
		}
		if !slices.Equal(run.Targets, want) || (run.NotOne == 1) == c.sent {
			t.Errorf("a run of %s is sent %q, %d left out; want %q", c.tool, run.Targets, run.NotOne, want)
		}
		rc := map[string]any{"targets": []string{c.name}, RunContextKeyTargetTypes: map[string]string{c.name: string(c.typ)}}
		step, err := svc.FilterStepTargets(context.Background(), shared.NewID(), c.tool, rc)
		if (err == nil) != c.sent || c.sent && !slices.Equal(step.Targets, want) {
			t.Errorf("a step of %s: %+v, %v; want %q", c.tool, step, err, want)
		}
		claim, err := svc.ResolveDispatchTargets(context.Background(), DispatchTargetsInput{TenantID: shared.NewID(), Targets: []string{c.name},
			AllowNonNetworkTargets: true, Job: &scopedom.JobShape{Tool: c.tool}})
		if err != nil || !slices.Equal(claim.Allowed, want) {
			t.Errorf("a job of %s at claim: %+v, %v; want %q", c.tool, claim, err, want)
		}
	}
}
