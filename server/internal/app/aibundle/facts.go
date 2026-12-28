package aibundle

import (
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Fact is something the platform knows about a finding or its asset, the same
// that a person reads on the finding's page.
type Fact struct {
	Field aipolicy.Field
	Name  string
	Value string
	// Written: people can write it, so it is untrusted text and is masked.
	Written bool
}

// uncounted takes a number nobody counted out of the classifier's reason
// (vulnerability.CountedEntryPoints).
var uncounted = strings.NewReplacer("reachable (from 0 entry points)", "reachable", "reachable (from 1 entry points)", "reachable")

// Facts are what every AI prompt about a finding holds, within its data class. A
// fact that is not known is left out: "no" is never said for "nobody said". The
// risk score of the asset is not among them.
func Facts(f *vulnerability.Finding, a *Asset, ransomware bool) []Fact {
	out := []Fact{{Field: aipolicy.FieldFindingExposure, Name: "Reachable from the internet", Value: InternetReach(f, a).String()}}
	add := func(field aipolicy.Field, name, value string, written bool) {
		if value != "" {
			out = append(out, Fact{Field: field, Name: name, Value: value, Written: written})
		}
	}
	if f.IsInKEV() {
		add(aipolicy.FieldFindingKEV, "Known to be exploited", "yes", false)
		if ransomware {
			add(aipolicy.FieldFindingRansomware, "Used by ransomware", "yes", false)
		}
	}
	if e := f.EPSSScore(); e != nil {
		add(aipolicy.FieldFindingEPSS, "EPSS, the chance of exploitation in the next 30 days (0 to 1)", strconv.FormatFloat(*e, 'f', 4, 64), false)
	}
	if pc := f.PriorityClass(); pc != nil {
		add(aipolicy.FieldFindingPriority, "Current priority (P0 is the most urgent)", string(*pc), false)
		add(aipolicy.FieldFindingPriorityReason, "Reason of the priority", uncounted.Replace(f.PriorityClassReason()), true)
	}
	if a != nil {
		add(aipolicy.FieldAssetCriticality, "Criticality of the asset", a.Criticality, false)
		add(aipolicy.FieldAssetExposure, "Exposure of the asset", a.Exposure, false)
	}
	return out
}

// InternetReach is the one rule on a finding and its asset; nil: no asset.
func InternetReach(f *vulnerability.Finding, a *Asset) vulnerability.InternetReach {
	if a == nil {
		return vulnerability.InternetReachOf(f, "", false)
	}
	return vulnerability.InternetReachOf(f, assetdom.Exposure(a.Exposure), a.Reached)
}
