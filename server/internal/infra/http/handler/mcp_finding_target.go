package handler

import (
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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
}

const (
	mcpProtocolUnknown = "unknown"
	// mcpMaxTargetRunes is how much of a target a display title keeps.
	mcpMaxTargetRunes = vulnerability.MaxDisplayTitleRunes / 2
)

// toFindingTarget is the target of f's display title on a (nil when its asset
// could not be read).
func toFindingTarget(f *vulnerability.Finding, a *assetdom.Asset) mcpFindingTarget {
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
	target := safetext.SingleLine(vulnerability.FindingTarget(name, f.Network().Port, f.FilePath()), mcpMaxTargetRunes+1)
	if target == "" || utf8.RuneCountInString(target) > mcpMaxTargetRunes {
		return mcpFindingTarget{}
	}
	switch stage.ClassifyTarget(target) {
	case stage.KindURL:
		u, err := url.Parse(target)
		if err != nil {
			return mcpFindingTarget{}
		}
		return mcpFindingTarget{Target: target, TargetProtocol: u.Scheme}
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
