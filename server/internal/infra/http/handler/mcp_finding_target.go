package handler

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// mcpFindingTarget is where a finding can be tested over the network. Both
// fields are absent when there is no such place, or when the address is too
// long to be sent whole: a cut one names another place
// (docs/specs/verify-a-finding.md).
type mcpFindingTarget struct {
	Target string `json:"target,omitempty"`
	// TargetProtocol is the scheme of an address or the protocol the scanner
	// named, else mcpProtocolUnknown. It is never read from the port number.
	TargetProtocol string `json:"target_protocol,omitempty"`
	// TargetIncomplete: a user, query values or a fragment were left out of the
	// address (shownTarget), so it is not the whole one.
	TargetIncomplete bool `json:"target_incomplete,omitempty"`
}

const (
	mcpProtocolUnknown = "unknown"
	// mcpMaxTargetRunes is how much of a target a display title keeps.
	mcpMaxTargetRunes = vulnerability.MaxDisplayTitleRunes / 2
)

// toFindingTarget is the target of f's display title on a (nil when its asset
// could not be read), its address whole or not as shownTarget says.
func toFindingTarget(f *vulnerability.Finding, a *assetdom.Asset, whole bool) mcpFindingTarget {
	name := ""
	var kind assetdom.TypeRef
	if a != nil {
		name, kind = a.Name(), assetdom.CanonicalPair(a.Type(), a.SubType())
		if host, port, _, ok := assetdom.SplitServiceName(name); ok { // "host:443/tcp"
			name = net.JoinHostPort(host, strconv.Itoa(port))
		}
	}
	if findingInCode(f, kind) {
		return mcpFindingTarget{}
	}
	shown, incomplete := shownTarget(f, name, whole)
	target := safetext.SingleLine(shown, mcpMaxTargetRunes+1)
	if target == "" || utf8.RuneCountInString(target) > mcpMaxTargetRunes {
		return mcpFindingTarget{}
	}
	switch stage.ClassifyTarget(target) {
	case stage.KindURL:
		u, err := url.Parse(target)
		if err != nil {
			return mcpFindingTarget{}
		}
		return mcpFindingTarget{Target: target, TargetProtocol: u.Scheme, TargetIncomplete: incomplete}
	case stage.KindService:
	case stage.KindName, stage.KindAddr:
		// Without a port only the asset's type tells a host from any other
		// name ("payments" can be a cloud account).
		if !slices.Contains(stage.NetworkTypes(), kind) {
			return mcpFindingTarget{}
		}
	default:
		return mcpFindingTarget{}
	}
	protocol := strings.TrimSpace(f.Network().Service)
	if !assetdom.ParseServiceProtocol(protocol).Named {
		protocol = mcpProtocolUnknown
	}
	return mcpFindingTarget{Target: target, TargetProtocol: protocol}
}

// wholeAddresses says whether this answer may carry the address of f with its
// query values: under the same conditions as the details of f. The assistant of
// the console sees what its person sees.
func (h *MCPHandler) wholeAddresses(ctx context.Context, f *vulnerability.Finding) bool {
	return !middleware.IsDelegatedCredential(ctx) || h.detailsRefusal(ctx, f) == ""
}

// shownTarget is where f is, for an answer over MCP: an address by the rule of
// findingdetails.Address. incomplete says that something was left out of it.
func shownTarget(f *vulnerability.Finding, assetName string, whole bool) (target string, incomplete bool) {
	target = vulnerability.FindingTarget(assetName, f.Network().Port, f.FilePath())
	if !strings.Contains(target, "://") {
		return target, false
	}
	if shown, incomplete, ok := findingdetails.SecretTarget(f, target); ok {
		return shown, incomplete
	}
	return findingdetails.Address(target, whole)
}

// shownDisplayTitle is the display title of f with shownTarget.
func shownDisplayTitle(f *vulnerability.Finding, assetName string, whole bool) string {
	target, _ := shownTarget(f, assetName, whole)
	return vulnerability.DisplayTitle(findingdetails.Title(f, vulnerability.FindingTitle(f), whole), target)
}

// shownTitle is the title of f in the words of a change, on one line. The
// person who confirms and the application read the same, so an address is never
// whole.
func shownTitle(f *vulnerability.Finding, maxRunes int) string {
	return safetext.SingleLine(findingdetails.Title(f, f.Title(), false), maxRunes)
}

// findingInCode reports whether f is in code, a dependency or an image: its
// address, if any, is a link to the code and nothing to test.
func findingInCode(f *vulnerability.Finding, kind assetdom.TypeRef) bool {
	switch f.Source() {
	case vulnerability.FindingSourceSAST, vulnerability.FindingSourceSCA, vulnerability.FindingSourceSCATool,
		vulnerability.FindingSourceSecret, vulnerability.FindingSourceIaC, vulnerability.FindingSourceContainer,
		vulnerability.FindingSourceSARIF:
		return true
	}
	if stage.IsRepositoryType(kind) {
		return true
	}
	return f.StartLine() > 0 && stage.ClassifyTarget(f.FilePath()) != stage.KindURL
}
