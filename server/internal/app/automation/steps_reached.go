package automation

import (
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
)

// stepsDone answers what became of the steps already handled: whether a
// step was reached (it ran, it was not skipped), and what a condition said
// (ok is false when it has no result).
type stepsDone interface {
	reached(key string) bool
	conditionResult(key string) (result, ok bool)
}

// stepReached reports whether the way to the step key was taken: the one
// rule for a live run, a simulate run and the preview. Every step before it
// must have been handled.
//
//   - Nothing comes from a step that was skipped, however far back the
//     condition was that said otherwise.
//   - A condition that was reached and gave the other answer keeps the step
//     from running, also when another line leads to it.
//   - Of the lines that are left, one is enough.
func stepReached(w *automationdom.Workflow, key string, done stepsDone) bool {
	taken := false
	for _, e := range w.Edges {
		if e.TargetNodeKey != key || !done.reached(e.SourceNodeKey) {
			continue
		}
		if src := w.GetNodeByKey(e.SourceNodeKey); src != nil && src.NodeType == automationdom.NodeTypeCondition {
			result, ok := done.conditionResult(e.SourceNodeKey)
			if !ok || (e.SourceHandle == automationdom.HandleYes && !result) || (e.SourceHandle == automationdom.HandleNo && result) {
				return false
			}
		}
		taken = true
	}
	return taken
}

// reached implements stepsDone from the steps' status, which a resumed run
// reads back as it was stored.
func (ec *ExecutionContext) reached(key string) bool {
	nr := ec.NodeRunsByKey[key]
	return nr != nil && nr.Status == automationdom.NodeRunStatusCompleted
}

// conditionResult implements stepsDone.
func (ec *ExecutionContext) conditionResult(key string) (result, ok bool) {
	nr := ec.NodeRunsByKey[key]
	if nr == nil || nr.ConditionResult == nil {
		return false, false
	}
	return *nr.ConditionResult, true
}

// previewSteps is the stepsDone of one subject in the preview.
type previewSteps struct {
	ran        map[string]bool
	conditions map[string]bool
}

func (p previewSteps) reached(key string) bool { return p.ran[key] }

func (p previewSteps) conditionResult(key string) (result, ok bool) {
	result, ok = p.conditions[key]
	return result, ok
}
