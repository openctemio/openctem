package postgres

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
)

// A read narrowed to some kinds runs only the arms that list them, so a kind
// an arm's SQL produces and does not list is silently missing from it.
func TestEASMChangeArmsListTheirKinds(t *testing.T) {
	arms := changeArms(context.Background())
	for _, k := range easmchange.AllKinds() {
		listed := false
		for i, arm := range arms {
			listed = listed || slices.Contains(arm.kinds, k)
			if strings.Contains(arm.sql, "'"+string(k)+"'") && !slices.Contains(arm.kinds, k) {
				t.Errorf("arm %d produces %s and does not list it", i, k)
			}
		}
		if !listed {
			t.Errorf("no arm produces %s", k)
		}
	}
}
