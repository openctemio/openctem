package ticketing

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// shortFindings answers a read of findings without the one named missing.
type shortFindings struct{ missing shared.ID }

func (r shortFindings) GetByIDs(_ context.Context, _ shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	out := make([]*vulnerability.Finding, 0, len(ids))
	seen := map[shared.ID]bool{} // like the database: each finding once
	for _, id := range ids {
		if id != r.missing && !seen[id] {
			seen[id] = true
			out = append(out, &vulnerability.Finding{})
		}
	}
	return out, nil
}

// A finding that cannot be loaded may be the one that restricts the content,
// so a shorter answer is an error.
func TestLoadFindings_AMissingFindingIsAnError(t *testing.T) {
	ids := make([]shared.ID, 501) // two reads
	for i := range ids {
		ids[i] = shared.NewID()
	}
	for name, tc := range map[string]struct {
		ids     []shared.ID
		missing shared.ID
		want    int
		wantErr bool
	}{
		"all found":                {ids: ids, want: 501},
		"one missing, first read":  {ids: ids, missing: ids[0], wantErr: true},
		"one missing, second read": {ids: ids, missing: ids[500], wantErr: true},
		"the only one is missing":  {ids: ids[:1], missing: ids[0], wantErr: true},
		"a task without findings":  {},
		"one listed twice":         {ids: []shared.ID{ids[0], ids[1], ids[0]}, want: 2},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := LoadFindings(context.Background(), shortFindings{missing: tc.missing}, shared.NewID(), tc.ids)
			if tc.wantErr {
				if !errors.Is(err, ErrFindingsNotChecked) {
					t.Fatalf("%d findings for %d ids and error %v", len(got), len(tc.ids), err)
				}
				return
			}
			if err != nil || len(got) != tc.want {
				t.Fatalf("%d findings, want %d: %v", len(got), tc.want, err)
			}
		})
	}
}
