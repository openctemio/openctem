package contentcatalog

import (
	"testing"
	"time"
)

func TestApprovalOffBody(t *testing.T) {
	got := approvalOffBody(time.Date(2027, 1, 6, 14, 0, 0, 0, time.UTC))
	if got != "Installs, updates, rollbacks and uninstalls of content will no longer need a second person from 6 Jan 2027 14:00 UTC. Turn approval back on before then to cancel." {
		t.Errorf("%q", got)
	}
}
