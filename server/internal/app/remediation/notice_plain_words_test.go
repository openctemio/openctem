package remediation

import "testing"

func TestTaskMoveBodies(t *testing.T) {
	if got := leftTaskBody(1, "A", "", false); got != "1 finding taken out of task \"A\"." {
		t.Errorf("%q", got)
	}
	if got := leftTaskBody(1500, "A", "B", true); got != "1,500 findings moved from task \"A\" to \"B\"." {
		t.Errorf("%q", got)
	}
	if got := joinedTaskBody(2, "B", "A"); got != "2 findings joined task \"B\" from \"A\"." {
		t.Errorf("%q", got)
	}
}
