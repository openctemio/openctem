package automation

import "github.com/openctemio/openctem/server/pkg/domain/shared"

// ErrCodeAIAsksItself is the error code of an automation that starts when an AI
// run ends and asks the AI again.
const ErrCodeAIAsksItself = "AI_ASKS_ITSELF"

// ValidateNoAICircle refuses an automation that would start itself: the end of an
// AI run starts it and one of its steps asks the AI. Every step can run whichever
// trigger fired, so the way between the two does not matter.
func ValidateNoAICircle(configs ...NodeConfig) error {
	var ends, asks bool
	for _, c := range configs {
		ends = ends || c.TriggerType == TriggerTypeAITriageCompleted || c.TriggerType == TriggerTypeAITriageFailed
		asks = asks || c.ActionType == ActionTypeTriggerAITriage
	}
	if !ends || !asks {
		return nil
	}
	return shared.NewDomainError(ErrCodeAIAsksItself,
		"this automation starts when an AI run ends and asks the AI again, so it would start itself; remove one of the two", shared.ErrValidation)
}

// AsksAI reports whether a step of the workflow asks the AI.
func (w *Workflow) AsksAI() bool {
	for _, n := range w.Nodes {
		if n != nil && n.Config.ActionType == ActionTypeTriggerAITriage {
			return true
		}
	}
	return false
}

// ValidateNoAICircle is the check of the same name on the loaded nodes. replaced
// (optional) stands for the stored node with its ID.
func (w *Workflow) ValidateNoAICircle(replaced ...*Node) error {
	configs := make([]NodeConfig, 0, len(w.Nodes)+len(replaced))
	for _, n := range w.Nodes {
		if n == nil || (len(replaced) > 0 && n.ID == replaced[0].ID) {
			continue
		}
		configs = append(configs, n.Config)
	}
	for _, n := range replaced {
		configs = append(configs, n.Config)
	}
	return ValidateNoAICircle(configs...)
}
