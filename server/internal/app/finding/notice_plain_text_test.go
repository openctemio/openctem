package finding

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Finding notices word tiers, statuses and counts plainly: never "Tier
// peer", "approval(s)", "in_progress" or "1500 findings".
func TestFindingNoticeText_PlainWords(t *testing.T) {
	for _, tier := range approvalpolicy.Tiers {
		for _, n := range []int{1, 2} {
			s := batchRequestBody(tier, n)
			if p := notifymsg.RawTextProblems(s); len(p) != 0 || tier.Label() == "Review" {
				t.Errorf("%s/%d: %q (raw %q)", tier, n, s, p)
			}
		}
	}
	if got := batchRequestBody(approvalpolicy.TierPeer, 1); got != "Peer review, 1 approval needed." {
		t.Errorf("peer: %q", got)
	}

	for _, st := range []vulnerability.FindingStatus{
		vulnerability.FindingStatusNew, vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInProgress,
		vulnerability.FindingStatusFixApplied, vulnerability.FindingStatusResolved, vulnerability.FindingStatusFalsePositive,
		vulnerability.FindingStatusAccepted, vulnerability.FindingStatusDuplicate, vulnerability.FindingStatusDraft,
		vulnerability.FindingStatusInReview,
	} {
		if l := statusLabel(string(st)); len(notifymsg.RawTextProblems(l)) != 0 {
			t.Errorf("%s: label %q", st, l)
		}
	}

	many := make([]*vulnerability.Finding, 1500)
	d := &statusDigest{findings: many, statuses: map[vulnerability.FindingStatus]struct{}{vulnerability.FindingStatusInProgress: {}}}
	if title, _ := statusDigestText(d); title != "1,500 findings moved to in progress" {
		t.Errorf("digest: %q", title)
	}
	one := &statusDigest{findings: many[:1], statuses: map[vulnerability.FindingStatus]struct{}{
		vulnerability.FindingStatusResolved: {}, vulnerability.FindingStatusFalsePositive: {},
	}}
	if title, _ := statusDigestText(one); title != "1 finding changed status" {
		t.Errorf("digest of one: %q", title)
	}
}
