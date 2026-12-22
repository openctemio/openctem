package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// AssistantQuestionsTotal counts questions to the in-product assistant by
	// how the answer ended.
	AssistantQuestionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "openctem_assistant_questions_total",
		Help: "Questions to the in-product assistant, by how the answer ended (complete, partial, canceled, failed)",
	}, []string{"status"})

	// AssistantUncheckedNumbersTotal counts answers holding a number that no
	// tool result of the run contains.
	AssistantUncheckedNumbersTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "openctem_assistant_unchecked_numbers_total",
		Help: "Assistant answers with a number that was not found in the data they read",
	})
)
