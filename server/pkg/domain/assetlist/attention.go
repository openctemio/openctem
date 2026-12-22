package assetlist

// The asset reasons of Assets > Needs attention, each as the list query the
// queue's rows read. The queue lists a reason with GET /assets and these
// params, and the summary (GET /assets/attention/summary) counts the same
// params, so a reason's number and its list cannot disagree.

// AttentionReason is one asset reason: its id (the web's reason id) and the
// GET /assets params that select its assets.
type AttentionReason struct {
	ID     string
	Params string
}

// attentionAttribution is every attribution state: the inventory's default
// leaves names awaiting review out, and a decision reason must not.
const attentionAttribution = "attribution=confirmed,discovered,unknown,needs_review,candidate,dependency,monitor_only,rejected,provider_address"

// attentionUndecided is the monitoring states that wait for a person: a name
// awaiting review, or a discovered one with too little evidence.
const attentionUndecided = "monitoring_state=pending_decision,unvalidated&" + attentionAttribution

// AttentionReasons are the asset reasons, in the order of the summary.
var AttentionReasons = []AttentionReason{
	{ID: "validate_primary", Params: attentionUndecided + "&primary=true"},
	{ID: "decide_monitoring", Params: attentionUndecided},
	{ID: "unscanned", Params: "coverage=uncovered&attribution=approved"},
	{ID: "no_owner", Params: "has_owner=false&attribution=approved"},
	{ID: "context", Params: "criticality=none&attribution=approved"},
	{ID: "missing_details", Params: "health=missing_details&attribution=approved"},
	{ID: "missing_link", Params: "health=missing_link&attribution=approved"},
	{ID: "owner_not_confirmed", Params: "owner_confirmation=open&attribution=approved"},
}

// NotSeenLatelyParams selects the assets the lifecycle worker marked stale:
// the inventory health figure "Not seen lately" and the inventory filter it
// opens (not a queue reason: nothing to decide, the asset may come back).
const NotSeenLatelyParams = "status=stale&attribution=approved"
