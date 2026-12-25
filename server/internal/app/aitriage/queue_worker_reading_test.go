package aitriage

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	_ "unsafe" // go:linkname

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/aimask"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// beforeReading of package aimask runs before an answer is searched for the
// values that were sent.
//
//go:linkname beforeReading github.com/openctemio/openctem/server/pkg/aimask.beforeReading
var beforeReading func()

// The time of a run ends while its answer is searched for sent values: it is tried
// once more, ends with its reason, and nothing of the answer is kept or logged.
func TestQueueWorker_TheTimeEndsWhileAnAnswerIsRead(t *testing.T) {
	const mark = "quillwort meadow"
	defer func() { beforeReading = nil }()
	synctest.Test(t, func(t *testing.T) {
		r := newWorkerRig(t, &smallModel{size: 1, says: strings.ReplaceAll(validTriageJSON, `"summary":"s"`, `"summary":"The `+mark+` shows Sup3rSecret!"`)})
		var out strings.Builder
		r.svc.logger = logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})
		r.svc.SetMaskingInputs(&fakeMaskingInputs{policy: aimask.RealPolicy(true)})
		x := r.press(aitriagedom.LanePress, shared.NewID())
		f := r.findings[x.Finding]
		f.SetDescription("Login with password=Sup3rSecret! works.")
		status := f.Status()
		slept := int64(0) // once in each answer
		beforeReading = func() {
			if n := r.model.calls.Load(); n > slept {
				slept = n
				time.Sleep(aitriagedom.MaxClaimTime + time.Minute)
			}
		}
		w := r.replica(t.Context())
		r.until(aitriagedom.MaxClaims*(aitriagedom.MaxClaimTime+3*time.Minute), r.settled)
		w.Stop()
		require.EqualValues(t, 1+maxTimeoutRetries, slept)
		require.Equal(t, aitriagedom.TriageStatusFailed, x.row.Status())
		require.Equal(t, FailTimeout, x.row.ErrorMessage())
		raw, err := json.Marshal(x.row.RawResponse())
		require.NoError(t, err)
		require.NotContains(t, string(raw)+x.row.AnalysisSummary()+out.String(), mark)
		require.NotContains(t, out.String(), "Sup3rSecret!")
		require.Equal(t, status, f.Status())
	})
}
