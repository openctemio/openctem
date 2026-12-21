package remediation

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCampaignType(t *testing.T) {
	c, err := NewCampaign(shared.NewID(), "Patch the edge", CampaignPriorityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if c.Type() != "fix" {
		t.Fatalf("new campaign type = %q, want fix", c.Type())
	}
	if err := c.SetType("emergency"); err != nil || c.Type() != "emergency" {
		t.Fatalf("SetType(emergency) = %v, type %q", err, c.Type())
	}
	for _, bad := range []string{"pentest", "red_team", "unknown"} {
		if err := c.SetType(bad); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("SetType(%q) = %v, want a validation error", bad, err)
		}
	}
}
