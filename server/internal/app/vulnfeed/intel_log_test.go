package vulnfeed

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// One refused stream is not "KEV and EPSS not applied": the others were.
func TestSyncIntel_RefusalLogNamesWhatFailed(t *testing.T) {
	rel := ssvcRelease(t, rel0(), strings.Replace(ssvcActive, `"active"`, `"x"`, 1))
	ap := newFakeIntel()
	im, _ := ssvcImporter(t, rel, &fakeSSVC{})
	im.WithIntel(ap)
	var out bytes.Buffer
	im.logger = logger.New(logger.Config{Level: "warn", Format: "json", Output: &out})

	im.syncIntel(context.Background(), rel.files, 9, 0)

	if ap.kev != 2 || ap.epss != 1 {
		t.Fatalf("KEV and EPSS were expected to apply: %d %d", ap.kev, ap.epss)
	}
	got := out.String()
	if strings.Contains(got, "KEV and EPSS not applied") {
		t.Fatalf("the log claims KEV and EPSS were not applied: %s", got)
	}
	if !strings.Contains(got, "side data not fully applied") || !strings.Contains(got, "ssvc:") {
		t.Fatalf("the log does not name what failed: %s", got)
	}
}
