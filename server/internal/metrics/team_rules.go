package metrics

// Teams filled by rules (docs/architecture/access-control-rules.md).

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// TeamRuleFailuresTotal counts passes over a team's rules that could not
// finish, by step: rule (one rule was not read or applied), asset_groups (the
// asset groups of an asset were not read), current (the team's assets were not
// read), remove (assets no rule gives any more were not removed). The team
// keeps its assets until a later pass finishes.
var TeamRuleFailuresTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "openctem_team_rule_failures_total",
		Help: "Passes over the rules that fill a team that could not finish, by step; the team keeps its assets",
	},
	[]string{"step"},
)
