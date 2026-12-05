package controller

// Bounded draining of an asset work queue whose batch claims rows, does the
// work and deletes them in one transaction (asset-ports,
// asset-domain-membership; docs/architecture/asset-ports.md, "A batch that
// cannot finish"). A batch that runs out of time is rolled back, so the next
// tick would claim the same rows and stop again forever. Here every batch is
// bounded below the tick, a stopped batch is cut to a quarter (and grows
// back by doubling after batches that finish), and when a batch of one still
// stops, that asset is deferred so the rest of the queue drains.

import (
	"context"
	"errors"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// queueMinBound: no batch starts with less time left in the tick.
	queueMinBound = time.Second
	// queueDeferDelay is how long a deferred asset waits before it is
	// claimed again.
	queueDeferDelay = 5 * time.Minute
)

var (
	queueBatchStops = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: assetDomainMetricsNamespace, Subsystem: "asset_queue", Name: "batch_stops_total",
		Help: "Asset work queue batches stopped at their statement bound and rolled back, by queue",
	}, []string{"queue"})
	queueDeferred = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: assetDomainMetricsNamespace, Subsystem: "asset_queue", Name: "deferred_total",
		Help: "Queued assets moved back because a batch of one could not finish within the bound, by queue",
	}, []string{"queue"})
)

// queueBatch runs one batch of up to limit rows whose statements stop at
// bound; a stop returns an error wrapping shared.ErrQueryTimeout.
type queueBatch func(ctx context.Context, limit int, bound time.Duration) (claimed, refreshed int, err error)

// queueDefer moves the oldest due row delay into the future.
type queueDefer func(ctx context.Context, delay time.Duration) (tenantID, assetID string, ok bool, err error)

// boundedQueue drains one queue within a tick. It keeps the batch size
// between ticks; one replica's controller owns one instance.
type boundedQueue struct {
	name  string
	full  int
	size  int
	bound time.Duration
	now   func() time.Time
	log   *logger.Logger
}

func newBoundedQueue(name string, full int, log *logger.Logger) *boundedQueue {
	if log == nil {
		log = logger.NewNop()
	}
	return &boundedQueue{name: name, full: full, size: full, bound: 30 * time.Second, now: time.Now, log: log}
}

// drain runs batches until the queue has nothing due, deadline comes, or a
// batch fails for another reason. Every batch ends before deadline.
func (q *boundedQueue) drain(ctx context.Context, deadline time.Time, batch queueBatch, deferHead queueDefer) (int, error) {
	total := 0
	for ctx.Err() == nil {
		bound := min(q.bound, deadline.Sub(q.now()))
		if bound < queueMinBound {
			return total, nil
		}
		size := q.size
		claimed, refreshed, err := batch(ctx, size, bound)
		total += refreshed
		if errors.Is(err, shared.ErrQueryTimeout) && ctx.Err() == nil {
			queueBatchStops.WithLabelValues(q.name).Inc()
			if err := q.stopped(ctx, size, deferHead); err != nil {
				return total, err
			}
			continue
		}
		if err != nil {
			return total, err
		}
		if q.size < q.full {
			q.size = min(size*2, q.full)
		}
		if claimed < size {
			return total, nil
		}
	}
	return total, nil
}

// stopped cuts a larger batch to a quarter; a batch of one defers its asset.
func (q *boundedQueue) stopped(ctx context.Context, size int, deferHead queueDefer) error {
	if size > 1 {
		q.size = max(size/4, 1)
		q.log.Warn("asset queue batch stopped at its bound, claiming fewer",
			"queue", q.name, "batch", size, "next_batch", q.size)
		return nil
	}
	tid, aid, ok, err := deferHead(ctx, queueDeferDelay)
	if err != nil {
		return err
	}
	if ok {
		queueDeferred.WithLabelValues(q.name).Inc()
		q.log.Warn("asset queue: asset deferred, it could not be processed within the bound",
			"queue", q.name, "tenant_id", tid, "asset_id", aid, "retry_in", queueDeferDelay.String())
	}
	return nil
}
