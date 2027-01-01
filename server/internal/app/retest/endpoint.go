package retest

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Where a re-check aims (docs/architecture/continuous-retest.md, "Target").
// A host that answers on 80 and 443 is two endpoints: a check sent to the bare
// host lets the tool pick one, and the answer of the other proves nothing.

// EndpointSource says where a retest's endpoint was read from (stable API
// values, on the run's subject and the retest's timeline entry).
type EndpointSource = retestdom.EndpointSource

// Endpoint sources, in the order they are tried.
const (
	EndpointRecorded = retestdom.EndpointRecorded
	EndpointEvidence = retestdom.EndpointEvidence
	EndpointService  = retestdom.EndpointService
	EndpointAsset    = retestdom.EndpointAsset
)

// maxDetectionURLs bounds how many of the newest detection requests are read.
const maxDetectionURLs = 10

// DetectionURLs reads the request URLs of a finding's detection evidence,
// newest first (never of a retest attempt or of what a person recorded).
type DetectionURLs interface {
	DetectionRequestURLs(ctx context.Context, tenantID, findingID shared.ID, limit int) ([]string, error)
}

// SetDetectionURLs wires the finding evidence. Nil: evidence names no endpoint.
func (s *Service) SetDetectionURLs(d DetectionURLs) { s.detections = d }

// endpointFacts is what is known about where a finding was seen.
type endpointFacts struct {
	recorded  string   // the finding's own location (its matched-at URL)
	detected  []string // request URLs of its detection evidence, newest first
	port      int      // its network location
	service   string
	transport string
	asset     string // the asset's name
}

// endpointFor picks the target: the first of the recorded location, the
// detection evidence and the recorded web service that names the asset's own
// host, else the asset's name. A source that names another host is passed
// over: no text of a tested system can point a retest away from its asset.
func endpointFor(f endpointFacts) (string, EndpointSource) {
	if t, ok := recordedOrigin(f.recorded, f.asset); ok {
		return t, EndpointRecorded
	}
	if _, err := netip.ParsePrefix(strings.TrimSpace(f.asset)); err == nil {
		// A network is no host: its first address is not where the finding is.
		return strings.TrimSpace(f.asset), EndpointAsset
	}
	for _, raw := range f.detected {
		if t, ok := evidenceOrigin(raw, f); ok {
			return t, EndpointEvidence
		}
	}
	if t, ok := serviceOrigin(f); ok {
		return t, EndpointService
	}
	return strings.TrimSpace(f.asset), EndpointAsset
}

func recordedOrigin(raw, assetName string) (string, bool) {
	e, ok := retestdom.ReadEndpoint(raw)
	if !ok || !e.Web() || !strings.EqualFold(e.Host, hostOf(assetName)) {
		return "", false
	}
	return e.Origin(), true
}

// evidenceOrigin is stricter than recordedOrigin: the URL is a request as a
// tool wrote it down, so a user name, a letter outside ASCII or a port other
// than the finding's own passes it over.
func evidenceOrigin(raw string, f endpointFacts) (string, bool) {
	e, ok := retestdom.ReadEndpoint(raw)
	if !ok || !e.Web() || e.UserInfo || e.OddHost ||
		e.Host != hostOf(f.asset) || f.port > 0 && e.PortNumber() != f.port {
		return "", false
	}
	return e.Origin(), true
}

func serviceOrigin(f endpointFacts) (string, bool) {
	if f.port <= 0 || f.service != "http" && f.service != "https" || f.transport != "" && f.transport != "tcp" {
		return "", false
	}
	raw := f.service + "://" + net.JoinHostPort(hostOf(f.asset), strconv.Itoa(f.port))
	e, ok := retestdom.ReadEndpoint(raw)
	if !ok {
		return "", false
	}
	if (e.Scheme == "http" && f.port == 80) || (e.Scheme == "https" && f.port == 443) {
		e.Port = ""
	}
	return e.Origin(), true
}

// ResolveTarget is the target of a finding whose only known location is
// matchedAt: the origin (scheme://host[:port]) of that URL when its host is
// the asset's own, else the asset's name.
//
// It is the origin, never the matched-at URL itself: a template builds its
// request from the input ({{BaseURL}}/wp-admin/js/theme.js), so re-running it
// with the matched-at URL as the input requests the path twice
// (/wp-admin/js/theme.js/wp-admin/js/theme.js), gets a 404 and reads as
// "did not match" whether or not the issue is fixed. The origin keeps the
// scheme and port the detection used.
func ResolveTarget(matchedAt, assetName string) string {
	t, _ := endpointFor(endpointFacts{recorded: matchedAt, asset: assetName})
	return t
}

// targetOf is the target of a finding's template re-run and its source. Only
// nuclei takes a URL for any finding: another tool keeps the asset's address
// when the finding has no recorded URL.
func (s *Service) targetOf(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, tool, assetName string) (string, EndpointSource) {
	facts := endpointFacts{recorded: f.FilePath(), asset: assetName}
	if tool == nucleiTool {
		if _, ok := recordedOrigin(facts.recorded, assetName); !ok {
			n := f.Network()
			facts.port, facts.service, facts.transport = n.Port, n.Service, n.Transport
			facts.detected = s.detectionURLs(ctx, tenantID, f.ID())
		}
	}
	return endpointFor(facts)
}

// detectionURLs reads the evidence. When it cannot be read the next source is
// used, which never closes a finding by itself.
func (s *Service) detectionURLs(ctx context.Context, tenantID, findingID shared.ID) []string {
	if s.detections == nil {
		return nil
	}
	urls, err := s.detections.DetectionRequestURLs(ctx, tenantID, findingID, maxDetectionURLs)
	if err != nil {
		s.logger.Warn("retest: cannot read the finding's detection evidence", "finding_id", findingID.String(), "error", err)
		return nil
	}
	return urls
}

// matchedAt is the endpoint the re-run has to prove it requested, and its
// source: the finding's recorded location, else the evidence URL the target
// was taken from. It is "" when neither names one (then no attempt can prove
// the endpoint, so a re-run that finds nothing never closes the finding).
func (s *Service) matchedAt(ctx context.Context, rt *retestdom.Retest) (string, EndpointSource) {
	f, err := s.findings.GetByID(ctx, rt.TenantID, rt.FindingID)
	if err != nil || f == nil {
		return "", ""
	}
	target, isURL := retestdom.ReadEndpoint(rt.Target)
	at := func(raw string) bool {
		e, ok := retestdom.ReadEndpoint(raw)
		return isURL && ok && e.Origin() == target.Origin()
	}
	recorded := f.FilePath()
	if at(recorded) {
		return recorded, EndpointRecorded
	}
	if isURL {
		n := f.Network()
		facts := endpointFacts{asset: target.Host, port: n.Port}
		for _, raw := range s.detectionURLs(ctx, rt.TenantID, rt.FindingID) {
			if _, ok := evidenceOrigin(raw, facts); ok && at(raw) {
				return raw, EndpointEvidence
			}
		}
		return recorded, EndpointService
	}
	return recorded, EndpointAsset
}

// explainSource words what a verdict could not prove because the finding's
// exact place was not recorded, and names the evidence when it was read there.
func explainSource(v retestdom.Verdict, matchedAt string, src EndpointSource, target string) retestdom.Verdict {
	switch {
	case src == EndpointEvidence:
		v.Reason += ". The address was read from the finding's detection evidence"
	case matchedAt != "" || v.Code != retestdom.ReasonEndpointMismatch:
	case src == EndpointService:
		v.Reason = "the path the finding was seen at was not recorded, so a check of " + target + " that finds nothing proves nothing"
	case src == EndpointAsset:
		v.Reason = "no usable endpoint was recorded with the finding: the check ran against the asset's address (" + target +
			"), so finding nothing proves nothing"
	}
	return v
}
