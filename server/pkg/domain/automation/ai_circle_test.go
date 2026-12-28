package automation

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestValidateNoAICircle(t *testing.T) {
	on := func(tt TriggerType) *Node { return &Node{ID: shared.NewID(), Config: NodeConfig{TriggerType: tt}} }
	do := func(a ActionType) *Node { return &Node{ID: shared.NewID(), Config: NodeConfig{ActionType: a}} }
	for name, tc := range map[string]struct {
		nodes   []*Node
		refused bool
	}{
		"an AI run that finished asks again":        {[]*Node{on(TriggerTypeAITriageCompleted), do(ActionTypeTriggerAITriage)}, true},
		"an AI run that failed asks again":          {[]*Node{on(TriggerTypeAITriageFailed), do(ActionTypeTriggerAITriage)}, true},
		"one of two triggers, one of two steps":     {[]*Node{on(TriggerTypeFindingCreated), on(TriggerTypeAITriageFailed), do(ActionTypeAddTags), do(ActionTypeTriggerAITriage)}, true},
		"a new finding is asked about":              {[]*Node{on(TriggerTypeFindingCreated), do(ActionTypeTriggerAITriage)}, false},
		"something else happens after an AI answer": {[]*Node{on(TriggerTypeAITriageCompleted), do(ActionTypeCreateTicket)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Workflow{Nodes: tc.nodes}).ValidateNoAICircle()
			var de *shared.DomainError
			if tc.refused != (errors.As(err, &de) && de.Code == ErrCodeAIAsksItself && errors.Is(err, shared.ErrValidation)) {
				t.Fatalf("err = %v, refused = %v", err, tc.refused)
			}
		})
	}
	// A changed node counts as it will be: this change breaks the circle.
	end, ask := on(TriggerTypeAITriageCompleted), do(ActionTypeTriggerAITriage)
	w := &Workflow{Nodes: []*Node{end, ask}}
	fixed := *ask
	fixed.Config = NodeConfig{ActionType: ActionTypeAddTags}
	if err := w.ValidateNoAICircle(&fixed); err != nil {
		t.Fatal(err)
	}
	if err := (&Workflow{Nodes: []*Node{end}}).ValidateNoAICircle(ask); err == nil {
		t.Fatal("a new node that closes the circle was accepted")
	}
}
