package tenant

import "testing"

func TestBranchStateSettings(t *testing.T) {
	if got := (BranchStateSettings{}).EffectiveStaleAfterDays(); got != DefaultBranchStaleAfterDays {
		t.Fatalf("unset = %d, want the default", got)
	}
	for _, d := range []int{0, -1, MaxBranchStaleAfterDays + 1} {
		if (BranchStateSettings{StaleAfterDays: d}).Validate() == nil {
			t.Errorf("%d days accepted", d)
		}
	}
	for _, d := range []int{1, 30, MaxBranchStaleAfterDays} {
		if err := (BranchStateSettings{StaleAfterDays: d}).Validate(); err != nil {
			t.Errorf("%d days refused: %v", d, err)
		}
	}
}
