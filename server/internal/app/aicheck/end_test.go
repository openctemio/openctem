package aicheck

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
)

// What only a person can change stops the check after a few in a row. It is not
// asked again for every one of thousands of findings.
func TestEndOf_AConnectionThatIsNotRight(t *testing.T) {
	for _, code := range []string{
		aitriage.FailAuth, aitriage.FailQuota, aitriage.FailModelNotAvailable, aitriage.FailPlatformModelNotAvailable,
		aitriage.FailWrongAddress, aitriage.FailNotAnAIAnswer, aitriage.FailCertificate,
	} {
		if got := EndOf(code); got != (End{Outcome: aicheckdom.Refused}) {
			t.Errorf("%s: %+v, want refused", code, got)
		}
	}
	// These can be the fault of one question; a rate limit cannot.
	for _, code := range []string{aitriage.FailUnavailable, aitriage.FailTimeout, aitriage.FailNotSupported, aitriage.FailAccessDenied,
		aitriage.FailInternal, aitriage.FailStuck} {
		if !EndOf(code).Doubt {
			t.Errorf("%s: no doubt", code)
		}
	}
	for _, code := range []string{aitriage.FailRateLimited, aitriage.FailWaitedTooLong} {
		if got := EndOf(code); got != (End{Outcome: aicheckdom.NotAsked, Held: aicheckdom.HeldAway}) {
			t.Errorf("%s: %+v", code, got)
		}
	}
	// One finding is too large: it is named with that reason, not asked again,
	// and says nothing about the connection.
	if got := EndOf(aitriage.FailInputTooLarge); got != (End{Outcome: aicheckdom.NotAsked, LeftOut: aicheckdom.LeftOutTooLarge}) {
		t.Errorf("too large: %+v", got)
	}
	// Its answer cannot be used: the others go on.
	for _, code := range []string{aitriage.FailInvalidResponse, aitriage.FailContentBlocked, aitriage.FailAnswerCut, "something new"} {
		if got := EndOf(code); got.Outcome != aicheckdom.Failed || got.Held != "" {
			t.Errorf("%s: %+v, want failed", code, got)
		}
	}
}
