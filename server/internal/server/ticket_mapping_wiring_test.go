package server

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// shortFindings answers a read of findings without the one named missing.
type shortFindings struct{ missing shared.ID }

func (r shortFindings) GetByIDs(_ context.Context, _ shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	out := make([]*vulnerability.Finding, 0, len(ids))
	for _, id := range ids {
		if id != r.missing {
			out = append(out, &vulnerability.Finding{})
		}
	}
	return out, nil
}

// A finding that cannot be loaded may be the one that restricts the text, so
// a shorter answer is an error and no ticket text is made from it.
func TestTaskTextFindings_AMissingFindingIsAnError(t *testing.T) {
	ids := make([]shared.ID, 501) // two reads
	for i := range ids {
		ids[i] = shared.NewID()
	}
	for name, tc := range map[string]struct {
		ids     []shared.ID
		missing shared.ID
		wantErr bool
	}{
		"all found":                {ids: ids},
		"one missing, first read":  {ids: ids, missing: ids[0], wantErr: true},
		"one missing, second read": {ids: ids, missing: ids[500], wantErr: true},
		"the only one is missing":  {ids: ids[:1], missing: ids[0], wantErr: true},
		"a task without findings":  {},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := taskTextFindings(context.Background(), shortFindings{missing: tc.missing}, shared.NewID(), tc.ids)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%d findings for %d ids and no error", len(got), len(tc.ids))
				}
				return
			}
			if err != nil || len(got) != len(tc.ids) {
				t.Fatalf("%d findings for %d ids: %v", len(got), len(tc.ids), err)
			}
		})
	}
}
