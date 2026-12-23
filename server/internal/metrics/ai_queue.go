package metrics

// AI work (docs/architecture/ai-triage.md, "The queue"). No organization,
// person or connection in a label.

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// AITriageRunsTotal counts AI triage runs that ended, by outcome:
	// "completed" or the failure code (a closed set).
	AITriageRunsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "openctem_ai_triage_runs_total",
			Help: "AI triage runs that ended, by outcome (completed, or the failure code)",
		},
		[]string{"outcome"}, //nolint:goconst // a label name, as in the other metrics
	)

	// AICallsInFlight is how many places at AI models this replica holds.
	AICallsInFlight = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "openctem_ai_calls_in_flight",
			Help: "Places at AI models this replica holds now (one per call)",
		},
	)
)
