package ingest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

type replayJobs struct{ ingestjob.V2Repository }

type replayReports struct {
	ingestreport.Repository
	again   []ingestreport.Attempt
	refuses bool // a job of the report still runs
	rep     *ingestreport.Report
}

func (r *replayReports) RunAgain(_ context.Context, _ ingestreport.FailedReport, a ingestreport.Attempt) (bool, error) {
	r.again = append(r.again, a)
	return !r.refuses, nil
}

func (r *replayReports) GetByID(context.Context, shared.ID) (*ingestreport.Report, error) {
	return r.rep, nil
}

type fixedDepth int

func (d fixedDepth) TenantDepth(context.Context, shared.ID, time.Time) (int, int, error) {
	return int(d), 0, nil
}

// Replaying a segment of a failed report puts its jobs back on the queue, so
// it is admitted like any continuation: at the tenant's ceiling it is refused
// before anything is queued.
func TestV2Replay_FailedReportIsAdmitted(t *testing.T) {
	digest := "sha-256=:AAAA:"
	existing := ingestjob.NewV2Job(shared.NewID(), nil, "r", ingestjob.V2Segment{ContentDigest: digest}, nil)
	body := V2Body{Digest: digest}
	rep := &ingestreport.Report{ID: shared.NewID(), TenantID: shared.NewID(), State: protov2.StateFailed}

	run := func(depth int, refuses bool) (*replayReports, error) {
		reports := &replayReports{rep: rep, refuses: refuses}
		v := &V2Receiver{reports: reports, jobs: &replayJobs{}, queue: fixedDepth(depth), maxPending: 5,
			limits: protov2.DefaultLimits(), logger: logger.NewNop(), now: time.Now}
		_, err := v.replay(context.Background(), rep, existing, body, time.Now())
		return reports, err
	}

	// maxPending 5, continuation ceiling 10: at 10 unfinished it is refused.
	reports, err := run(10, false)
	var re *V2ReportError
	if !errors.As(err, &re) || re.Problem != protov2.ProblemQueueFull {
		t.Fatalf("at the ceiling: %v, want queue-full", err)
	}
	if len(reports.again) != 0 {
		t.Fatalf("a refused replay still ran the report again: %+v", reports.again)
	}

	// Past the new-report limit but under the ceiling it is let through.
	reports, err = run(7, false)
	if err != nil || len(reports.again) != 1 || reports.again[0].Automatic {
		t.Fatalf("under the ceiling: err=%v again=%+v", err, reports.again)
	}

	// A job of the report still runs: the sensor is told to try again, not
	// that the report was queued.
	if _, err = run(7, true); !errors.As(err, &re) || re.Problem != protov2.ProblemUnavailable {
		t.Fatalf("while a job still runs: %v, want unavailable", err)
	}
}
