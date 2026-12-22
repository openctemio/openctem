package easm

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
)

// The weekly digest names an expiring domain as what it is.
func TestDomainExpiryInTheWeeklyDigest(t *testing.T) {
	to := time.Date(2026, 10, 12, 8, 0, 0, 0, time.UTC)
	items := []easmchange.Change{{Kind: easmchange.KindDomainExpiring, AssetName: "example.com"}}
	_, body, _ := digestMessage(map[easmchange.Kind]int{easmchange.KindDomainExpiring: 1}, 1, items, to.AddDate(0, 0, -7), to)
	if !strings.Contains(body, "1 expiring or expired domain.") || !strings.Contains(body, "- expiring or expired domain: example.com") {
		t.Fatalf("body = %q", body)
	}
	found := false
	for _, k := range digestHighlights {
		found = found || k == easmchange.KindDomainExpiring
	}
	if !found {
		t.Fatal("the digest never names an expiring domain")
	}
}
