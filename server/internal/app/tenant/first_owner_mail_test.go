package tenant

import (
	"context"
	"testing"
	"time"
)

type plainSetupMailer struct{ generic int }

func (m *plainSetupMailer) CanDeliverTo(context.Context, string) bool { return true }
func (m *plainSetupMailer) SendAccountSetupEmail(context.Context, string, string, string, string, string, time.Duration) error {
	m.generic++
	return nil
}

type ownerAwareMailer struct {
	plainSetupMailer
	firstOwner int
}

func (m *ownerAwareMailer) SendFirstOwnerSetupEmail(context.Context, string, string, string, string, string, time.Duration) error {
	m.firstOwner++
	return nil
}

// UX-358: the first owner's set-password mail is worded for a new
// organization when the mailer can; any other mailer still sends the link.
func TestSendFirstOwnerSetup_UsesFirstOwnerWordingWhenOffered(t *testing.T) {
	aware := &ownerAwareMailer{}
	if err := sendFirstOwnerSetup(context.Background(), aware, "t", "a@example.com", "A", "Example Org", "tok"); err != nil {
		t.Fatal(err)
	}
	if aware.firstOwner != 1 || aware.generic != 0 {
		t.Fatalf("first owner %d, generic %d; want 1, 0", aware.firstOwner, aware.generic)
	}
	plain := &plainSetupMailer{}
	if err := sendFirstOwnerSetup(context.Background(), plain, "t", "a@example.com", "A", "Example Org", "tok"); err != nil {
		t.Fatal(err)
	}
	if plain.generic != 1 {
		t.Fatalf("generic %d, want 1", plain.generic)
	}
}
