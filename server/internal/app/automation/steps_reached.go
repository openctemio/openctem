package automation

import (
	"slices"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
)

// stepsDone answers what became of the steps already handled: whether a
// step was reached (it ran, it was not skipped), and by which of its exits a
// step with exits was left (ok is false when it gave no answer).
type stepsDone interface {
	reached(key string) bool
	exitTaken(key string) (exit string, ok bool)
}

// hasExits reports whether a step of this kind gives one answer and goes on
// only by the lines of that answer: a condition by Yes or No.
func hasExits(t automationdom.NodeType) bool { return t == automationdom.NodeTypeCondition }

// stepReached reports whether the way to the step key was taken, and when it
// was not, the reason the step is skipped with. It is the one rule for a
// live run, a simulate run and the preview (docs/architecture/automations.md,
// "Which steps run"). Every step before it must have been handled.
func stepReached(w *automationdom.Workflow, key string, done stepsDone) (ok bool, reason string) {
	// The exits by which each reached step leads here.
	exits := map[string][]string{}
	for _, e := range w.Edges {
		if e.TargetNodeKey == key && done.reached(e.SourceNodeKey) {
			exits[e.SourceNodeKey] = append(exits[e.SourceNodeKey], e.SourceHandle)
		}
	}
	stopped := false
	for from, lines := range exits {
		src := w.GetNodeByKey(from)
		if src == nil || !hasExits(src.NodeType) {
			continue
		}
		// Two exits of one step may lead here; only Yes and No of one
		// condition never did, and still do not.
		if slices.Contains(lines, automationdom.HandleYes) && slices.Contains(lines, automationdom.HandleNo) {
			return false, automationdom.SkipBothAnswers
		}
		// A line without an exit (only in old data) is taken by any answer,
		// unless another line from the same step names one.
		named := slices.DeleteFunc(lines, func(exit string) bool { return exit == "" })
		exit, answered := done.exitTaken(from)
		if !answered || (len(named) > 0 && !slices.Contains(named, exit)) {
			stopped = true
		}
	}
	if stopped || len(exits) == 0 {
		return false, automationdom.SkipBranchNotTaken
	}
	return true, ""
}

// conditionExit is the exit of a condition with this result.
func conditionExit(result bool) string {
	if result {
		return automationdom.HandleYes
	}
	return automationdom.HandleNo
}

// reached implements stepsDone from the steps' status, which a resumed run
// reads back as it was stored.
func (ec *ExecutionContext) reached(key string) bool {
	nr := ec.NodeRunsByKey[key]
	return nr != nil && nr.Status == automationdom.NodeRunStatusCompleted
}

// exitTaken implements stepsDone from what the step stored. Every kind of
// step with exits (hasExits) reads its answer here.
func (ec *ExecutionContext) exitTaken(key string) (exit string, ok bool) {
	nr := ec.NodeRunsByKey[key]
	if nr == nil {
		return "", false
	}
	switch nr.NodeType {
	case automationdom.NodeTypeCondition:
		if nr.ConditionResult == nil {
			return "", false
		}
		return conditionExit(*nr.ConditionResult), true
	default:
		return "", false
	}
}

// previewSteps is the stepsDone of one subject in the preview.
type previewSteps struct {
	ran   map[string]bool
	exits map[string]string
}

func (p previewSteps) reached(key string) bool { return p.ran[key] }

func (p previewSteps) exitTaken(key string) (exit string, ok bool) {
	exit, ok = p.exits[key]
	return exit, ok
}
