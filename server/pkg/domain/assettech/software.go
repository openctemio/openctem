package assettech

// Technologies and the software that made findings
// (docs/architecture/asset-technologies.md, "Software and findings").
//
// A version-match finding is built on a software link (asset_software). The
// technology that names the same product records it (ProductID), and a link
// no reconciled set shows still keeps its technology (InSet false), so an
// asset never has findings about a product its Technologies list lacks.

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// SoftwareSourcePrefix starts the source of a technology only a software
// link added: "software:service" (a service banner), "software:open_port",
// "software:os", "software:technology" (a probe reading no set shows).
const SoftwareSourcePrefix = "software:"

// SoftwareSource is the source of a technology a software link added.
func SoftwareSource(linkSource string) string {
	return clip(SoftwareSourcePrefix+cleanText(linkSource), MaxSourceLen)
}

// SoftwareName is the technology name of a software link: for a link a
// technology made (linkSource "technology"), the name the tool gave, read
// from the link's evidence ("Name:version" or "Name version") with the
// link's own version removed; for any other link, the product's name. It is
// "" when the result is not a usable name. Nothing is guessed: a version is
// removed only when it is exactly the link's version.
func SoftwareName(linkSource, evidence, productName, version string) string {
	name := productName
	if linkSource == software.SourceOS {
		// An operating system link keeps the reading: its component's
		// display name ("Linux Kernel", not "linux_kernel").
		if n := software.OSDisplayName(evidence, productName); n != "" {
			name = n
		}
	}
	if linkSource == "technology" {
		if e := strings.TrimSpace(evidence); e != "" {
			name = e
			if v := strings.TrimSpace(version); v != "" && len(e) > len(v)+1 {
				if tail := e[len(e)-len(v)-1:]; tail == ":"+v || tail == " "+v {
					name = e[:len(e)-len(v)-1]
				}
			}
		}
	}
	name = strings.Join(strings.Fields(strings.TrimSpace(name)), " ")
	if Key(name) == "" {
		return ""
	}
	return name
}

// SoftwareLink is one current software link of an asset, as the
// technology sync reads it: one per product (the most recent version).
type SoftwareLink struct {
	AssetID    shared.ID
	ProductID  shared.ID
	Source     string // asset_software.source
	Evidence   string
	Product    string
	Version    string // raw catalog version
	Confidence int
}

// SoftwareFindings is what the open findings on one software product of an
// asset are: how many, the catalog versions they were matched on (the
// findings list filter component_id), and the version of the current link.
type SoftwareFindings struct {
	ProductID    shared.ID
	Open         int
	ComponentIDs []shared.ID
	// Versions are the raw versions of ComponentIDs, in the same order.
	Versions []string
}

// FindingViewer is the caller reading finding counts: an empty MemberUserID
// is an administrator (every finding); otherwise the findings list's member
// visibility rule applies with that user.
type FindingViewer struct {
	MemberUserID string
}

// CleanSource is a stored source name made safe to store again: no control
// characters, at most MaxSourceLen bytes.
func CleanSource(s string) string {
	return clip(cleanText(s), MaxSourceLen)
}
