package tenantai

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type catalog struct {
	use   string
	err   error
	reads int
}

func (c *catalog) GetByCVEID(_ context.Context, cve string) (*threatintel.KEVEntry, error) {
	c.reads++
	return threatintel.NewKEVEntry(cve, "v", "p", "n", "d", time.Now(), time.Now(), c.use, "", nil), c.err
}

// "Known" is said; "Unknown", a failed read and a finding that is not known to be
// exploited say nothing, and none of them stops the run.
func TestMaskerInput_Ransomware(t *testing.T) {
	for name, c := range map[string]struct {
		kev  bool
		cat  *catalog
		want bool
	}{
		"used":          {true, &catalog{use: "Known"}, true},
		"not known":     {true, &catalog{use: "Unknown"}, false},
		"not readable":  {true, &catalog{use: "Known", err: errors.New("down")}, false},
		"not exploited": {false, &catalog{use: "Known"}, false},
	} {
		s, repo, _, tid, f, _ := realDataFixture(t, ownModel())
		s.SetKnownExploited(c.cat)
		if err := f.SetClassification("CVE-2026-0001", nil, "", nil, nil); err != nil {
			t.Fatal(err)
		}
		f.SetIsInKEV(c.kev)
		in, err := s.MaskerInput(t.Context(), tid, f, aipolicy.ClassRestricted, *repo.conn, make([]byte, aimask.KeySize))
		if err != nil || in.Ransomware != c.want {
			t.Errorf("%s: %v %v", name, in.Ransomware, err)
		}
		if !c.kev && c.cat.reads != 0 {
			t.Errorf("%s: read for nothing", name)
		}
	}
}

type oneAsset struct {
	a   *assetdom.Asset
	err error
}

func (o oneAsset) GetByID(context.Context, shared.ID, shared.ID) (*assetdom.Asset, error) {
	return o.a, o.err
}

// The answer that can carry a lower severity is read from the asset as it is now.
func TestInternetReach_ReadsTheAsset(t *testing.T) {
	s, _, _, tid, f, _ := realDataFixture(t, ownModel())
	a, err := assetdom.NewAsset("portal", assetdom.AssetTypeDomain, assetdom.CriticalityHigh)
	if err != nil {
		t.Fatal(err)
	}
	s.assets = oneAsset{a: a}
	for exposure, want := range map[assetdom.Exposure]vulnerability.InternetReachState{assetdom.ExposurePublic: vulnerability.InternetReachable,
		assetdom.ExposurePrivate: vulnerability.InternetNotReachable, assetdom.ExposureUnknown: vulnerability.InternetReachUnknown} {
		if err := a.UpdateExposure(exposure); err != nil {
			t.Fatal(err)
		}
		if got, err := s.InternetReach(t.Context(), tid, f); err != nil || got.State != want {
			t.Errorf("%s: %s %v", exposure, got, err)
		}
	}
	_ = a.UpdateExposure(assetdom.ExposurePrivate)
	a.SetInternetAccessible(true)
	if got, _ := s.InternetReach(t.Context(), tid, f); got.State != vulnerability.InternetReachable {
		t.Errorf("reached from the internet: %s", got)
	}
	s.assets = oneAsset{err: errors.New("down")}
	if got, err := s.InternetReach(t.Context(), tid, f); err == nil || got.State != vulnerability.InternetReachUnknown {
		t.Errorf("an asset that cannot be read: %s %v", got, err)
	}
}
