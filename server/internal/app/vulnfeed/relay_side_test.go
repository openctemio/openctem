package vulnfeed

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/openctemio/openctem/server/pkg/vulnbundle"
)

// Relay mode only receives the files the server asks for: every side stream
// the import applies has to be one of them.
func TestRelaySideFiles_AsksForSSVCWhenItIsApplied(t *testing.T) {
	rel := ssvcRelease(t, rel0(), ssvcActive)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, vulnbundle.IntelManifestFile), rel.files[vulnbundle.IntelManifestFile], 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := vulnbundle.VerifyKeySet(rel.files[vulnbundle.KeySetFile], rel.rootID, 0, rel.now)
	if err != nil {
		t.Fatal(err)
	}
	ssvc := vulnbundle.IntelFileName(vulnbundle.IntelStreamSSVC)
	asked := func(im *Importer) bool {
		for _, f := range im.relaySideFiles(dir, ks, 9, rel.now) {
			if f.Name == ssvc {
				return true
			}
		}
		return false
	}

	im, _ := ssvcImporter(t, rel, &fakeSSVC{})
	if !asked(im) {
		t.Fatalf("%s is applied by the import but never asked from the relay", ssvc)
	}
	without, _ := intelImporter(t, rel, newFakeIntel())
	if asked(without) {
		t.Fatalf("%s is asked for with no store to apply it", ssvc)
	}
}
