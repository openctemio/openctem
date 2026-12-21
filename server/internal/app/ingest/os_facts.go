package ingest

// Operating system readings (docs/architecture/asset-technologies.md,
// "Operating systems"): a technology a tool files as an operating system
// ("Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on Rocky Linux release 9.6")
// and the asset's operating system CPE hint are one reading. It is split
// into its components (software.ParseOS) before the technologies set, the
// technology rows and the software inventory read it, so all three name the
// same things the same way: "Rocky Linux 9.6" and "Linux Kernel
// 5.14.0-570.22.1.el9_6", category operating system, each with its CPE. The
// reading itself stays the evidence of the software links.

import (
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// reportTech is one technology a report asset states, an operating system
// reading already split into its components.
type reportTech struct {
	ctis.Technology
	// os is the component of an operating system reading this technology
	// is, nil for any other technology.
	os *software.OSComponent
	// evidence is the reading as the tool wrote it (os only).
	evidence string
	// scannerCPE: the tool gave a CPE for the reading (os only).
	scannerCPE bool
}

// osCategories are the tool categories a split component carries.
var osCategories = []string{string(assettech.CategoryOperatingSystem)}

// reportTechnologies is what the asset states: its technologies, each
// operating system reading replaced by its components. An operating system
// CPE hint joins the first reading; with no reading it is one on its own,
// which adds software but no technology to the set (osHintOnly).
func reportTechnologies(a *ctis.Asset) []reportTech {
	hint := ""
	if a.IdentityHints != nil {
		hint = strings.TrimSpace(a.IdentityHints.OSCPE)
	}
	out := make([]reportTech, 0, len(a.Technologies)+2)
	seen := map[string]bool{}
	hintUsed := false
	for _, t := range a.Technologies {
		if !assettech.IsOperatingSystem(t.Categories) {
			out = append(out, reportTech{Technology: t})
			continue
		}
		reading := strings.TrimSpace(t.Name)
		if v := strings.TrimSpace(t.Version); v != "" && !strings.Contains(reading, v) {
			reading += " " + v
		}
		cpes := []string{t.CPE}
		if !hintUsed && hint != "" {
			cpes = append(cpes, hint)
		}
		comps := software.ParseOS(reading, cpes...)
		if len(comps) == 0 {
			// Not a reading ParseOS knows: kept as the tool named it.
			out = append(out, reportTech{Technology: t})
			continue
		}
		if len(cpes) > 1 {
			hintUsed = true
		}
		for i := range comps {
			c := comps[i]
			k := assettech.Key(c.Name)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, reportTech{
				Technology: ctis.Technology{Name: c.Name, Version: c.DisplayVersion(), CPE: c.CPE(),
					Categories: osCategories, Confidence: t.Confidence},
				os: &c, evidence: reading, scannerCPE: c.FromCPE,
			})
		}
	}
	return out
}

// osHintComponents is the operating system CPE hint of an asset no
// technology reading took up: its components, for the software inventory
// only (the set keeps what tools fingerprinted).
func osHintComponents(a *ctis.Asset, techs []reportTech) []reportTech {
	if a.IdentityHints == nil || strings.TrimSpace(a.IdentityHints.OSCPE) == "" {
		return nil
	}
	for _, t := range techs {
		if t.os != nil {
			return nil
		}
	}
	hint := strings.TrimSpace(a.IdentityHints.OSCPE)
	comps := software.ParseOS("", hint)
	out := make([]reportTech, 0, len(comps))
	for i := range comps {
		c := comps[i]
		out = append(out, reportTech{
			Technology: ctis.Technology{Name: c.Name, Version: c.DisplayVersion(), CPE: c.CPE(), Categories: osCategories},
			os:         &c, evidence: hint, scannerCPE: true,
		})
	}
	return out
}

// osObservation is the software observation of one operating system
// component (software.OSComponent.Observation).
func osObservation(t reportTech) (software.Observation, bool) {
	if t.os == nil {
		return software.Observation{}, false
	}
	c := *t.os
	c.FromCPE = t.scannerCPE
	return c.Observation(t.evidence, t.Confidence)
}
