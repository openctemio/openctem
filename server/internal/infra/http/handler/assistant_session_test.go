package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A person who lost access to many records still opens the conversation: what
// the lists do not return is asked for one by one only so many times, and the
// rest counts as not theirs to read.
func TestPersonSession_ManyClosedRecordsAreABoundedNumberOfReads(t *testing.T) {
	lists, singles := 0, 0
	s := &personSession{read: func(_ context.Context, target string) (json.RawMessage, error) {
		if strings.Contains(target, "?") {
			lists++
			return json.RawMessage(`{"data":[]}`), nil
		}
		singles++
		return nil, shared.ErrNotFound
	}}
	refs := make([]assistantapp.Ref, 1000)
	for i := range refs {
		refs[i] = assistantapp.Ref{Type: assistantapp.RefFinding, ID: fmt.Sprintf("cccccccc-0000-4000-8000-%012d", i)}
	}
	got, err := s.Records(context.Background(), refs)
	if err != nil || len(got) != 0 {
		t.Fatalf("records %d, %v", len(got), err)
	}
	if lists != 20 || singles != maxSingleReads {
		t.Errorf("%d list reads and %d single reads, want 20 and %d", lists, singles, maxSingleReads)
	}
}
