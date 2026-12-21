package ingest

import (
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// nessusOSAsset is a host as the Nessus importer states it: the
// operating-system host property as a technology (with the first OS CPE)
// and the same CPE as the identity hint.
func nessusOSAsset() *ctis.Asset {
	return &ctis.Asset{
		ID: "h1", Type: ctis.AssetTypeIPAddress, Value: "192.0.2.10",
		Technologies: []ctis.Technology{{
			Name:       "Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on Rocky Linux release 9.6 (Blue Onyx)",
			CPE:        "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
			Categories: []string{"operating-system"}, Confidence: 100,
		}, {Name: "OpenSSH", Version: "8.7p1", Categories: []string{"application"}}},
		IdentityHints: &ctis.IdentityHints{OSCPE: "cpe:/o:linux:linux_kernel"},
	}
}

// The reported defect: one versioned, confident OS reading became an opaque
// "Other" technology plus a version-less "linux_kernel" software. It is now
// two operating system components, in the set, the technology rows and the
// software inventory alike, and the hint adds nothing beside them.
func TestOSReadingSplitsIntoComponents(t *testing.T) {
	a := nessusOSAsset()

	elems, _ := technologiesOf(a)
	wantElems := []string{"Rocky Linux:9.6", "Linux Kernel:5.14.0-570.22.1.el9_6", "OpenSSH:8.7p1"}
	if len(elems) != len(wantElems) {
		t.Fatalf("set elements = %v, want %v", elems, wantElems)
	}
	for i := range wantElems {
		if elems[i] != wantElems[i] {
			t.Errorf("element %d = %q, want %q", i, elems[i], wantElems[i])
		}
	}

	techs := technologyObservations(shared.NewID(), a, "nessus", time.Now())
	for _, tech := range techs[:2] {
		if tech.Category != assettech.CategoryOperatingSystem {
			t.Errorf("%s category = %s, want operating_system", tech.Name, tech.Category)
		}
		if tech.Confidence != 100 || tech.CPE == "" {
			t.Errorf("%s confidence %d cpe %q: the reading's confidence and a CPE are kept", tech.Name, tech.Confidence, tech.CPE)
		}
	}

	obs := softwareObservations(a)
	var os []software.Observation
	for _, o := range obs {
		if o.Source == software.SourceOS {
			os = append(os, o)
		}
	}
	if len(os) != 2 {
		t.Fatalf("os observations = %+v, want the system and the kernel only (no version-less hint)", os)
	}
	sys, kern := os[0], os[1]
	if sys.CPE != "cpe:2.3:o:rocky:rocky_linux:9.6:*:*:*:*:*:*:*" || sys.Version != "9.6" {
		t.Errorf("system = %+v", sys)
	}
	if kern.Version != "5.14.0" || kern.Qualifier != "570.22.1.el9_6" || kern.Class != software.ClassProbe {
		t.Errorf("kernel = %+v", kern)
	}
	if kern.Evidence != a.Technologies[0].Name {
		t.Errorf("evidence = %q: the reading is kept as evidence", kern.Evidence)
	}
	p, ok := software.Parse(kern)
	if !ok || p.Version.Raw != "5.14.0" || p.Version.Qualifier != "570.22.1.el9_6" || p.Identity.CPEProduct != "linux_kernel" {
		t.Errorf("kernel parsed = %+v", p)
	}
	if c := software.Confidence(p, kern, false); c != software.ConfidenceCPE {
		t.Errorf("kernel confidence = %d, want %d (a sure scanner reading by CPE)", c, software.ConfidenceCPE)
	}
}

// An unrecognized reading with a scanner CPE takes the CPE identity; a
// version-less reading without one adds no software.
func TestOSHintAloneAndUnknownReading(t *testing.T) {
	a := &ctis.Asset{
		ID: "h2", Type: ctis.AssetTypeIPAddress, Value: "192.0.2.11",
		Technologies:  []ctis.Technology{{Name: "Some Appliance OS", Categories: []string{"operating-system"}}},
		IdentityHints: &ctis.IdentityHints{OSCPE: "cpe:/o:microsoft:windows_server_2019"},
	}
	// The scanner's CPE names what the text does not: it wins.
	elems, _ := technologiesOf(a)
	if len(elems) != 1 || elems[0] != "Microsoft Windows Server 2019" {
		t.Errorf("elements = %v", elems)
	}
	obs := softwareObservations(a)
	if len(obs) != 1 || obs[0].Name != "Microsoft Windows Server 2019" || obs[0].Version != "" ||
		obs[0].Source != software.SourceOS || obs[0].Evidence != "Some Appliance OS" {
		t.Errorf("observations = %+v", obs)
	}
	// Without a hint an unrecognized reading stays as the tool wrote it.
	a.IdentityHints = nil
	if elems, _ := technologiesOf(a); len(elems) != 1 || elems[0] != "Some Appliance OS" {
		t.Errorf("elements = %v", elems)
	}
	// A version-less reading with no scanner CPE adds no software.
	b := &ctis.Asset{ID: "h3", Technologies: []ctis.Technology{{Name: "Ubuntu", Categories: []string{"Operating systems"}}}}
	if obs := softwareObservations(b); len(obs) != 0 {
		t.Errorf("observations = %+v, want none", obs)
	}
}
