// Package stage is the scan stage catalog: the code-reviewed type system
// of scan composition. Design: docs/rfcs/RFC-046-scans-redesign.md (§5, the
// stage catalog) and research/27 §4-§6 (owner decisions G1-G12).
//
// A stage is one capability ("discover.subdomains", "probe.http", ...). It
// declares the asset types it consumes and produces, its intrusiveness tier
// and the tools that implement it. The platform connects one stage's
// outputs to the next stage's inputs by type, through the inventory and the
// per-hop gate; a sensor never feeds another sensor.
//
// The catalog is platform data. A tenant, a sensor or a report cannot
// widen it: a sensor's manifest may only narrow what it runs, and a report
// bound to a stage may only create the asset types the stage declares.
package stage

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/openctemio/contract/capability"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// Key is a stage's capability key, "<verb>.<object>".
type Key string

// Stage keys of catalog v1.
const (
	DiscoverSubdomains Key = "discover.subdomains"
	// EnumerateSubdomains is the active counterpart of DiscoverSubdomains:
	// candidate names from a label list, kept only when they resolve.
	EnumerateSubdomains Key = "enumerate.subdomains"
	ResolveDNS          Key = "resolve.dns"
	LookupRDAP          Key = "lookup.rdap"
	LookupASN           Key = "lookup.asn"
	// LookupCT asks Certificate Transparency which certificates name a
	// root domain. Cross-cutting: the platform's certificate monitoring runs
	// it as a lookup job on a platform sensor, never as a workflow step.
	LookupCT Key = "lookup.ct"
	// CheckDNSPosture collects the DNS answers of the attack-surface DNS
	// checks. Cross-cutting: a lookup job on a platform sensor, never a
	// workflow step.
	CheckDNSPosture Key = "check.dns_posture"
	DiscoverHosts   Key = "discover.hosts"
	ScanPorts       Key = "scan.ports"
	ProbeHTTP       Key = "probe.http"
	CrawlWeb        Key = "crawl.web"
	// EnumerateWebPaths requests candidate paths the platform lists on a
	// web origin, GET and HEAD only (path discovery).
	EnumerateWebPaths Key = "enumerate.web_paths"
	VulnTemplates     Key = "vuln.templates"
	// CheckTakeover finds names whose alias points at an unclaimed
	// third-party resource (nuclei's takeover templates).
	CheckTakeover Key = "check.takeover"
	// MonitorWebContent fetches listed URLs and reports the response so a
	// change in a page or script can be detected (RFC-138).
	MonitorWebContent Key = "monitor.web_content"
	// CaptureScreenshot takes a picture of a web service; the result is the
	// web_evidence property of the asset it was given (RFC-081).
	CaptureScreenshot  Key = "capture.screenshot"
	DASTWeb            Key = "dast.web"
	SecretsCode        Key = "secrets.code"
	SASTCode           Key = "sast.code"
	SCADeps            Key = "sca.deps"
	IaCMisconfig       Key = "iac.misconfig"
	ContainerImage     Key = "container.image"
	NetworkVAConnector Key = "network_va.connector"
)

// toolWebguess runs path discovery.
const toolWebguess = "webguess"

// Tier is how intrusive a stage is toward its targets.
type Tier int

const (
	// TierPassive (T0): no traffic to the target beyond DNS, or no target
	// traffic at all (third-party sources, code and image analysis). A T0
	// stage may take names that are not confirmed yet (discovered,
	// needs_review, candidate); it never takes a rejected or tombstoned
	// name.
	TierPassive Tier = 0
	// TierActive (T1): non-intrusive active checks (connect scans, HTTP
	// probes, crawling, non-intrusive templates). A T1 stage takes only
	// what the active-scan ownership gate allows.
	TierActive Tier = 1
	// TierIntrusive (T2): intrusive checks (fuzzing, intrusive templates).
	// Needs an approver and a verified seed (RFC-036 O3); not planned by
	// the P0 router.
	TierIntrusive Tier = 2
)

// String is the tier's label ("T0", "T1", "T2").
func (t Tier) String() string { return fmt.Sprintf("T%d", int(t)) }

// Passive reports whether the tier sends no active traffic (T0).
func (t Tier) Passive() bool { return t == TierPassive }

// Implementation is one tool that runs a stage.
type Implementation struct {
	// Tool is the tool registry name.
	Tool string `json:"tool"`
	// Default marks the implementation the planner picks for a step that
	// names only the capability. Exactly one per stage.
	Default bool `json:"default"`
	// Batch: the tool takes a list of targets in one task; otherwise one
	// target per task (contract.go batchTools).
	Batch bool `json:"batch"`
	// ByCapability: the tool runs this stage only for a step or job that
	// names the capability. A step that pins the tool without naming a
	// capability runs the tool's other stage (naabu: a port scan, not host
	// discovery).
	ByCapability bool `json:"by_capability,omitempty"`
	// Params maps the capability's standard params this tool accepts to
	// the tool's own config key (contract.go toolParams).
	Params map[string]string `json:"params"`
}

// Stage is one catalog entry.
type Stage struct {
	Key         Key    `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Inputs are the stored (type, sub_type) pairs the stage may be handed
	// as targets; an empty SubType matches any sub-type.
	Inputs []asset.TypeRef `json:"inputs"`
	// Outputs are the stored pairs a report of the stage may create.
	Outputs []asset.TypeRef `json:"outputs"`
	// Relations are the relationship types the stage's outputs carry.
	Relations []string `json:"relations,omitempty"`
	// Findings: the stage reports findings.
	Findings bool `json:"findings"`
	// Endpoints: the stage reports web endpoints (CTIS 1.6 endpoints[]).
	Endpoints bool `json:"endpoints,omitempty"`
	Tier      Tier `json:"tier"`
	// Implementations, the default first.
	Implementations []Implementation `json:"implementations"`
	// MaxFanout bounds how many derived targets one run hands this stage.
	// An engine may lower it, never raise it.
	MaxFanout int `json:"max_fanout"`
	// MaxPerParent bounds how many derived targets one parent may
	// contribute (a domain with more subdomains than this is a suspected
	// wildcard); 0 means MaxFanout.
	MaxPerParent int `json:"max_per_parent,omitempty"`
	// Legacy are the capability words of the pre-catalog vocabulary
	// (tools.capabilities, workflow step capabilities) that name this stage
	// on their own.
	Legacy []string `json:"-"`

	// The capability contract (contract.go): major version, typed ports,
	// standard params and the fields a report must carry. Tier is the
	// contract's tier floor.
	Version              int        `json:"version"`
	InPorts              []PortType `json:"in_ports"`
	OutPorts             []PortType `json:"out_ports"`
	Params               []Param    `json:"params"`
	RequiredOutputFields []string   `json:"required_output_fields"`
	// ChunkSize is how many targets one task of a list-taking tool gets
	// when a workflow step's targets are cut into chunks that any eligible
	// sensor may claim (0: the step stays one task).
	ChunkSize int `json:"chunk_size,omitempty"`
	// CrossCutting capabilities (verify.finding) are used by other flows,
	// never as a workflow node.
	CrossCutting bool `json:"cross_cutting,omitempty"`

	// From the capability taxonomy (contract/capability): the engagement phase
	// and its CTEM stage, the MITRE ATT&CK techniques and D3FEND functions
	// of the act, and the required-output rules a report is checked
	// against.
	Phase          string            `json:"phase,omitempty"`
	CTEMStage      string            `json:"ctem_stage,omitempty"`
	Attack         []string          `json:"attack,omitempty"`
	D3FEND         []string          `json:"d3fend,omitempty"`
	RequiredOutput []capability.Rule `json:"required_output,omitempty"`
}

// Fan-out caps (research/27 §5.6). The run cap stays the dispatch cap of a
// scan run (10 000 targets).
const (
	RunFanoutCap       = 10000
	DefaultPerParent   = 5000
	webFanoutCap       = 5000
	connectorFanoutCap = 2000
)

// Run-wide chain depth (owner decision G5): how many discovery hops a
// derived target may be from the run's seeds.
const MaxHops = 3

// Stored pairs of catalog v1. Alias type names (http_service, open_port,
// website, ...) are input-only (RFC-042 §6.3.8): the catalog names the
// stored pair they resolve to.
var (
	tDomain        = asset.TypeRef{Type: asset.AssetTypeDomain}
	tSubdomain     = asset.TypeRef{Type: asset.AssetTypeSubdomain}
	tIP            = asset.TypeRef{Type: asset.AssetTypeIPAddress}
	tHost          = asset.TypeRef{Type: asset.AssetTypeHost}
	tCertificate   = asset.TypeRef{Type: asset.AssetTypeCertificate}
	tNetwork       = asset.TypeRef{Type: asset.AssetTypeNetwork}
	tContainer     = asset.TypeRef{Type: asset.AssetTypeContainer}
	tHTTPService   = asset.TypeRef{Type: asset.AssetTypeService, SubType: "http"}
	tOpenPort      = asset.TypeRef{Type: asset.AssetTypeService, SubType: "open_port"}
	tDiscoveredURL = asset.TypeRef{Type: asset.AssetTypeService, SubType: "discovered_url"}
	tWebsite       = asset.TypeRef{Type: asset.AssetTypeApplication, SubType: "website"}
	tAPI           = asset.TypeRef{Type: asset.AssetTypeApplication, SubType: "api"}

	dnsNames   = []asset.TypeRef{tDomain, tSubdomain}
	codeInputs = []asset.TypeRef{canonical(asset.AssetTypeRepository)}
)

// canonical is the stored pair of a type name (a core type is itself).
func canonical(t asset.AssetType) asset.TypeRef { return asset.CanonicalPair(t, "") }

// catalog is catalog v1 (research/27 §6.1). Order is display order.
var catalog = []Stage{
	{
		Key: DiscoverSubdomains, Name: "Subdomain discovery",
		Description: "Find subdomains of a root domain from passive sources.",
		Inputs:      []asset.TypeRef{tDomain},
		Outputs:     dnsNames,
		Relations:   []string{"subdomain_of"},
		Tier:        TierPassive,
		Implementations: []Implementation{
			{Tool: "subfinder", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
		Legacy: []string{"subdomain"},
	},
	{
		// Active (T1): every candidate is a DNS query for <label>.<root>, so
		// it runs only on a root the active-scan gate allows (a scope
		// entry). The label list is the platform's wordlist pack plus the
		// labels learned from the organization's own names (ToolWordlists,
		// contentpin); the tool has no list of its own. One root per task.
		Key: EnumerateSubdomains, Name: "Subdomain enumeration",
		Description: "Find subdomains of a root domain by querying DNS for candidate names from a label list, keeping only the names that resolve.",
		Inputs:      []asset.TypeRef{tDomain},
		Outputs:     dnsNames,
		Relations:   []string{"subdomain_of"},
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: "dnsx-enum", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: ResolveDNS, Name: "DNS resolution",
		Description: "Resolve names to addresses and aliases.",
		Inputs:      dnsNames,
		Outputs:     []asset.TypeRef{tDomain, tSubdomain, tIP},
		Relations:   []string{string(asset.RelTypeResolvesTo), string(asset.RelTypeCnameOf)},
		Tier:        TierPassive,
		Implementations: []Implementation{
			{Tool: "dnsx", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
		Legacy: []string{"dns"},
	},
	{
		Key: LookupRDAP, Name: "Domain registration lookup",
		Description: "Registrar, registrant organization, name servers and registration dates of a root domain, from the RDAP service of its registry.",
		Inputs:      []asset.TypeRef{tDomain},
		Outputs:     []asset.TypeRef{tDomain},
		Tier:        TierPassive,
		Implementations: []Implementation{
			{Tool: "rdap", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: LookupASN, Name: "Network ownership lookup",
		Description: "Origin autonomous system, holder and announced range of an address or network, from public routing data.",
		Inputs:      []asset.TypeRef{tIP, tNetwork},
		Outputs:     []asset.TypeRef{tIP, tNetwork},
		Tier:        TierPassive,
		Implementations: []Implementation{
			{Tool: "asn", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: LookupCT, Name: "Certificate Transparency lookup",
		Description: "Certificates that public Certificate Transparency search services list for a root domain and the names under it. Run by a platform sensor for certificate monitoring, not as a workflow step.",
		Inputs:      []asset.TypeRef{tDomain},
		Outputs:     []asset.TypeRef{tDomain},
		Tier:        TierPassive,
		Implementations: []Implementation{
			{Tool: "ctlog", Default: true},
		},
		CrossCutting: true,
		MaxFanout:    RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: CheckDNSPosture, Name: "DNS posture",
		Description: "What DNS answers about a registered domain and names under it: aliases, delegations, mail records, DNSSEC, CAA and DKIM. Run by a platform sensor for the DNS checks, not as a workflow step.",
		Inputs:      []asset.TypeRef{tDomain},
		Outputs:     []asset.TypeRef{tDomain},
		Tier:        TierPassive,
		Implementations: []Implementation{
			{Tool: "dnsposture", Default: true},
		},
		CrossCutting: true,
		MaxFanout:    RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: DiscoverHosts, Name: "Host discovery",
		Description: "Find the live addresses of a range or an address list with light probes before deeper scans.",
		Inputs:      []asset.TypeRef{tIP, tNetwork},
		Outputs:     []asset.TypeRef{tIP},
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: "naabu", Default: true, ByCapability: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: ScanPorts, Name: "Port scan",
		Description: "Find open TCP ports (connect scan).",
		Inputs:      []asset.TypeRef{tDomain, tSubdomain, tIP, tHost},
		Outputs:     []asset.TypeRef{tIP, tHost, tOpenPort},
		Relations:   []string{string(asset.RelTypeExposes)},
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: "naabu", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
		Legacy: []string{"portscan"},
	},
	{
		Key: ProbeHTTP, Name: "HTTP probe",
		Description: "Probe web services: status, title, technologies, TLS certificate.",
		Inputs: []asset.TypeRef{
			tDomain, tSubdomain, tIP,
			tHost, tOpenPort, tHTTPService,
		},
		Outputs: []asset.TypeRef{
			tHTTPService, tCertificate, tIP,
		},
		Relations: []string{"serves_certificate", "hosted_by"},
		Tier:      TierActive,
		Implementations: []Implementation{
			{Tool: "httpx", Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
		Legacy: []string{"http"},
	},
	{
		Key: CrawlWeb, Name: "Web crawl",
		Description: "Crawl web services for URLs, staying on the same host.",
		Inputs:      []asset.TypeRef{tHTTPService, tDiscoveredURL, tWebsite},
		Outputs:     []asset.TypeRef{tHTTPService},
		Endpoints:   true,
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: "katana", Default: true},
		},
		MaxFanout: webFanoutCap,
		Legacy:    []string{"crawler", "url_discovery"},
	},
	{
		// Active (T1): GET and HEAD only, locked by the job's web scope,
		// which also carries the per-origin request cap the sensor's
		// forwarder enforces. The candidates are the platform's: a list
		// derived from the organization's own inventory (contentpin), never
		// the tool's own; the tool never recurses or follows redirects.
		Key: EnumerateWebPaths, Name: "Web path discovery",
		Description: "Request candidate paths the platform lists on a web origin with GET or HEAD, keeping the ones that answer differently from the origin's not-found response.",
		Inputs:      []asset.TypeRef{tHTTPService},
		Outputs:     []asset.TypeRef{tHTTPService},
		Endpoints:   true,
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: toolWebguess, Default: true},
		},
		MaxFanout: webFanoutCap,
	},
	{
		Key: VulnTemplates, Name: "Vulnerability templates",
		Description: "Run non-intrusive vulnerability templates.",
		Inputs: []asset.TypeRef{
			tHTTPService, tDiscoveredURL, tOpenPort,
			tDomain, tSubdomain, tIP,
			tWebsite, tAPI,
		},
		Findings: true,
		Tier:     TierActive,
		Implementations: []Implementation{
			{Tool: "nuclei", Default: true},
		},
		MaxFanout: RunFanoutCap,
	},
	{
		Key: CheckTakeover, Name: "Subdomain takeover check",
		Description: "Find names whose alias points at an unclaimed third-party resource.",
		Inputs:      dnsNames,
		Findings:    true,
		Tier:        TierActive,
		// nuclei runs only its takeover templates for this capability
		// (stageToolConfig); a step that pins nuclei without naming the
		// capability runs vulnerability templates.
		Implementations: []Implementation{
			{Tool: "nuclei", Default: true, ByCapability: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		// Active (T1): one GET per listed URL, nothing executed. The result
		// is the web_content property of the web asset the URL belongs to, so
		// the stage has no output port of its own. httpx runs it only for a step or
		// job that names the capability (a step that pins httpx alone still
		// runs the HTTP probe).
		Key: MonitorWebContent, Name: "Web content monitoring",
		Description: "Fetch listed web pages and scripts and report the response so changes can be detected.",
		Inputs:      []asset.TypeRef{tHTTPService, tDiscoveredURL, tWebsite},
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: "httpx", Default: true, ByCapability: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		// Active (T1): one GET per origin in a headless browser. The result
		// is the web_evidence property of the origin the sensor re-reports,
		// so the stage has no output port of its own. While the organization
		// has screenshots off the capability is not planned for it (coverage
		// readiness): no picture is taken.
		Key: CaptureScreenshot, Name: "Screenshot",
		Description: "Take a picture of a web page and keep it as evidence on the web service.",
		Inputs:      []asset.TypeRef{tHTTPService},
		Tier:        TierActive,
		Implementations: []Implementation{
			{Tool: toolWebshot, Default: true},
		},
		MaxFanout: RunFanoutCap, MaxPerParent: DefaultPerParent,
	},
	{
		Key: DASTWeb, Name: "Web application scan",
		Description: "Dynamic application security testing of a web application.",
		Inputs:      []asset.TypeRef{tWebsite, tAPI, tHTTPService, tDiscoveredURL},
		Findings:    true,
		Endpoints:   true,
		// An active DAST scan sends attack payloads: intrusive.
		Tier: TierIntrusive,
		Implementations: []Implementation{
			{Tool: "zap", Default: true},
		},
		MaxFanout: webFanoutCap,
	},
	{
		Key: SecretsCode, Name: "Secrets in code",
		Description: "Find committed secrets in a repository.",
		Inputs:      codeInputs, Findings: true, Tier: TierPassive,
		Implementations: []Implementation{
			{Tool: "betterleaks", Default: true},
			{Tool: "trufflehog"},
			{Tool: "gitleaks"},
		},
		MaxFanout: RunFanoutCap,
		Legacy:    []string{"secrets"},
	},
	{
		Key: SASTCode, Name: "Static analysis",
		Description: "Static application security testing of source code.",
		Inputs:      codeInputs, Findings: true, Tier: TierPassive,
		Implementations: []Implementation{
			{Tool: "semgrep", Default: true},
			{Tool: "opengrep"},
			{Tool: "codeql"},
		},
		MaxFanout: RunFanoutCap,
		Legacy:    []string{"sast"},
	},
	{
		Key: SCADeps, Name: "Dependency scan",
		Description: "Find vulnerable dependencies and build a component inventory.",
		Inputs:      []asset.TypeRef{canonical(asset.AssetTypeRepository), tContainer},
		Findings:    true, Tier: TierPassive,
		Implementations: []Implementation{
			{Tool: "trivy", Default: true},
			{Tool: "osv-scanner"},
			{Tool: "grype"},
		},
		MaxFanout: RunFanoutCap,
		Legacy:    []string{"sca"},
	},
	{
		Key: IaCMisconfig, Name: "Infrastructure-as-code misconfiguration",
		Description: "Find misconfigurations in infrastructure-as-code files.",
		Inputs:      codeInputs, Findings: true, Tier: TierPassive,
		Implementations: []Implementation{
			{Tool: "checkov", Default: true},
			{Tool: "kics"},
			{Tool: "trivy"},
		},
		MaxFanout: RunFanoutCap,
		Legacy:    []string{"iac"},
	},
	{
		Key: ContainerImage, Name: "Container image scan",
		Description: "Find vulnerabilities in a container image.",
		Inputs:      []asset.TypeRef{tContainer},
		Findings:    true, Tier: TierPassive,
		Implementations: []Implementation{
			{Tool: "trivy", Default: true},
			{Tool: "grype"},
		},
		MaxFanout: RunFanoutCap,
		Legacy:    []string{"container"},
	},
	{
		Key: NetworkVAConnector, Name: "Network vulnerability assessment (connector)",
		Description: "Run a network vulnerability scan through a connected scanner product.",
		Inputs:      []asset.TypeRef{tIP, tHost, tNetwork},
		Findings:    true, Tier: TierActive,
		Implementations: []Implementation{
			{Tool: "tenable_sc", Default: true},
		},
		MaxFanout: connectorFanoutCap,
	},
}

// All returns a copy of the catalog, in display order.
func All() []Stage {
	out := make([]Stage, len(catalog))
	for i, s := range catalog {
		out[i] = s.clone()
	}
	return out
}

func (s Stage) clone() Stage {
	s.Inputs = slices.Clone(s.Inputs)
	s.Outputs = slices.Clone(s.Outputs)
	s.Relations = slices.Clone(s.Relations)
	s.Implementations = slices.Clone(s.Implementations)
	for i := range s.Implementations {
		s.Implementations[i].Params = maps.Clone(s.Implementations[i].Params)
	}
	s.Legacy = slices.Clone(s.Legacy)
	s.InPorts = slices.Clone(s.InPorts)
	s.OutPorts = slices.Clone(s.OutPorts)
	s.Params = slices.Clone(s.Params)
	s.RequiredOutputFields = slices.Clone(s.RequiredOutputFields)
	s.Attack = slices.Clone(s.Attack)
	s.D3FEND = slices.Clone(s.D3FEND)
	s.RequiredOutput = slices.Clone(s.RequiredOutput)
	return s
}

// Lookup returns the stage with this key.
func Lookup(k Key) (Stage, bool) {
	for _, s := range catalog {
		if s.Key == k {
			return s.clone(), true
		}
	}
	return Stage{}, false
}

// DefaultTool is the stage's default implementation.
func (s Stage) DefaultTool() string {
	for _, i := range s.Implementations {
		if i.Default {
			return i.Tool
		}
	}
	if len(s.Implementations) > 0 {
		return s.Implementations[0].Tool
	}
	return ""
}

// Tools are the stage's implementations, the default first.
func (s Stage) Tools() []string {
	out := make([]string, 0, len(s.Implementations))
	if d := s.DefaultTool(); d != "" {
		out = append(out, d)
	}
	for _, i := range s.Implementations {
		if i.Tool != "" && !slices.Contains(out, i.Tool) {
			out = append(out, i.Tool)
		}
	}
	return out
}

// Implements reports whether tool implements the stage.
func (s Stage) Implements(tool string) bool {
	tool = normalizeTool(tool)
	for _, i := range s.Implementations {
		if i.Tool == tool {
			return true
		}
	}
	return false
}

// Accepts reports whether the stage takes a target of the stored pair.
func (s Stage) Accepts(ref asset.TypeRef) bool { return typeIn(ref, s.Inputs) }

// Produces reports whether a report of the stage may create an asset of the
// stored pair.
func (s Stage) Produces(ref asset.TypeRef) bool { return typeIn(ref, s.Outputs) }

// MayReport reports whether a report bound to the stage may carry an asset
// of the stored pair: what the stage produces, and the inputs it re-observes
// (research/27 §5.2).
func (s Stage) MayReport(ref asset.TypeRef) bool { return s.Produces(ref) || s.Accepts(ref) }

// PerParentCap is the per-parent derived-target cap.
func (s Stage) PerParentCap() int {
	if s.MaxPerParent > 0 {
		return s.MaxPerParent
	}
	return s.MaxFanout
}

// typeIn reports whether the pair ref is one of types, comparing canonical
// pairs: an input name such as "http_service" is the stored service/http.
// A type with no sub-type matches any sub-type of it.
func typeIn(ref asset.TypeRef, types []asset.TypeRef) bool {
	got := asset.CanonicalPair(ref.Type, ref.SubType)
	for _, t := range types {
		want := asset.CanonicalPair(t.Type, t.SubType)
		if want.Type != got.Type {
			continue
		}
		if want.SubType == "" || want.SubType == got.SubType {
			return true
		}
	}
	return false
}

// Label is a pair's label: "type" or "type/sub_type" (the form run
// contexts and tools.output_types use).
func Label(ref asset.TypeRef) string {
	if ref.SubType == "" {
		return string(ref.Type)
	}
	return string(ref.Type) + "/" + ref.SubType
}

// normalizeTool is the registry spelling of a tool name.
func normalizeTool(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// ForTool returns the stages a tool implements, in catalog order.
func ForTool(tool string) []Stage {
	var out []Stage
	for _, s := range catalog {
		if s.Implements(tool) {
			out = append(out, s.clone())
		}
	}
	return out
}

// ProbeTier is the highest tier among the stages a tool implements: what a
// run of the tool may send at its targets. A tool the catalog does not know
// counts as an active (T1) probe; it is never treated as passive.
func ProbeTier(tool string) Tier {
	stages := ForTool(tool)
	if len(stages) == 0 {
		return TierActive
	}
	t := TierPassive
	for _, s := range stages {
		if s.Tier > t {
			t = s.Tier
		}
	}
	return t
}

// PassiveTool reports whether every stage the tool implements is passive
// (T0): it sends no traffic to its targets. A tool the catalog does not know
// is not passive.
func PassiveTool(tool string) bool {
	stages := ForTool(tool)
	if len(stages) == 0 {
		return false
	}
	for _, s := range stages {
		if !s.Tier.Passive() {
			return false
		}
	}
	return true
}

// PassiveTools returns every tool for which PassiveTool holds, sorted.
func PassiveTools() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range catalog {
		for _, impl := range s.Implementations {
			t := normalizeTool(impl.Tool)
			if !seen[t] && PassiveTool(t) {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return out
}

// LookupTools returns every passive tool that only looks names, registrations
// or networks up, sorted: unlike code and image analysis, its report does not
// show that the target is in use.
func LookupTools() []string {
	var out []string
	for _, t := range PassiveTools() {
		if !slices.ContainsFunc(ForTool(t), func(s Stage) bool { return s.Findings }) {
			out = append(out, t)
		}
	}
	return out
}

// ToolsOf returns the tools that implement the stage, in catalog order.
func ToolsOf(k Key) []string {
	var out []string
	for _, s := range catalog {
		if s.Key == k {
			for _, impl := range s.Implementations {
				out = append(out, normalizeTool(impl.Tool))
			}
		}
	}
	return out
}

// OutputTypes is the union of the asset types a tool's stages produce, sorted
// (what tools.output_types records for a platform tool). Nil for a tool the
// catalog does not know.
func OutputTypes(tool string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ForTool(tool) {
		for _, t := range s.Outputs {
			if l := Label(t); !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Resolution errors.
var (
	// ErrUnknownCapability: no stage matches the capabilities.
	ErrUnknownCapability = fmt.Errorf("no catalog stage matches these capabilities")
	// ErrAmbiguousCapability: the capabilities name more than one stage.
	ErrAmbiguousCapability = fmt.Errorf("these capabilities name more than one catalog stage; pin a tool or name one capability")
)

// ForCapabilities maps a step's capability list to its stage: a stage key
// ("probe.http") names the stage directly; otherwise the pre-catalog words
// that name exactly one stage ("portscan", "dns", ...) do. Qualifier words
// ("recon", "web", "tech_detect") name no stage on their own.
func ForCapabilities(caps []string) (Stage, error) {
	matched := map[Key]bool{}
	for _, c := range caps {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		for _, s := range catalog {
			if string(s.Key) == c || slices.Contains(s.Legacy, c) {
				matched[s.Key] = true
			}
		}
	}
	switch len(matched) {
	case 0:
		return Stage{}, ErrUnknownCapability
	case 1:
		for k := range matched {
			s, _ := Lookup(k)
			return s, nil
		}
	}
	return Stage{}, ErrAmbiguousCapability
}

// ForWord is the stage one capability word names: a stage key
// ("resolve.dns") or a pre-catalog word that names exactly one stage
// ("dns"). Qualifier words ("recon", "scan") name none.
func ForWord(word string) (Stage, bool) {
	s, err := ForCapabilities([]string{word})
	return s, err == nil
}

// ToolCanRun reports whether a tool can run a step's capability word. The
// two vocabularies map onto each other through the catalog: the word is one
// the tool declares (toolCaps, lowercase), or it names a stage that the
// catalog has the tool implement, or that the tool declares under the
// stage's key or one of its pre-catalog words. So "resolve.dns" fits a tool
// declaring "dns", and "dns" fits a tool declaring "resolve.dns".
//
// This only decides whether the step is valid. Where a step runs and what it
// may chain into is still placed by ForStep, from the catalog alone, so a
// tenant tool declaring a word never gains a catalog contract.
func ToolCanRun(tool string, toolCaps []string, word string) bool {
	word = strings.ToLower(strings.TrimSpace(word))
	if word == "" {
		return false
	}
	if slices.Contains(toolCaps, word) {
		return true
	}
	s, ok := ForWord(word)
	if !ok {
		return false
	}
	if s.Implements(tool) || slices.Contains(toolCaps, string(s.Key)) {
		return true
	}
	for _, l := range s.Legacy {
		if slices.Contains(toolCaps, l) {
			return true
		}
	}
	return false
}

// ForStep is the stage a workflow step runs: its pinned tool's stage when
// the tool implements exactly one, else the one its capabilities name and
// the tool implements, else the one its capabilities name. ok is false for a
// step the catalog cannot place (a tenant tool, a tool with several stages
// and no capability naming one); such a step never chains.
func ForStep(tool string, caps []string) (Stage, bool) {
	byCaps, capErr := ForCapabilities(caps)
	if tool == "" {
		return byCaps, capErr == nil
	}
	stages := ForTool(tool)
	switch {
	case len(stages) == 1:
		return stages[0], true
	case len(stages) > 1 && capErr == nil && byCaps.Implements(tool):
		return byCaps, true
	case len(stages) > 1:
		// A pinned tool whose capabilities name none of its stages runs
		// its one stage that is not reached by capability only.
		if own := withoutByCapability(stages, tool); len(own) == 1 {
			return own[0], true
		}
	}
	return Stage{}, false
}

// withoutByCapability keeps the stages tool runs without being asked for
// the capability (Implementation.ByCapability).
func withoutByCapability(stages []Stage, tool string) []Stage {
	tool = normalizeTool(tool)
	var out []Stage
	for _, st := range stages {
		byCap := false
		for _, im := range st.Implementations {
			if im.Tool == tool && im.ByCapability {
				byCap = true
			}
		}
		if !byCap {
			out = append(out, st)
		}
	}
	return out
}
