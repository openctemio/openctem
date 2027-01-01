package handler

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/user"
)

type countedPeople struct {
	calls int
	users []*user.User
}

func (c *countedPeople) GetByIDs(context.Context, []shared.ID) ([]*user.User, error) {
	c.calls++
	return c.users, nil
}

// Every retest of the list names its people from one lookup, never by an
// address; an account that is gone stays unnamed.
func TestNameRetestPeople(t *testing.T) {
	u, err := user.New("lan.nguyen@example.com", "lan.nguyen@example.com")
	if err != nil {
		t.Fatal(err)
	}
	people := &countedPeople{users: []*user.User{u}}
	data := []FindingRetestResponse{
		{RequestedBy: u.ID().String()},
		{RequestedBy: u.ID().String(), TestedBy: shared.NewID().String()},
		{},
	}
	if err := nameRetestPeople(context.Background(), people, data); err != nil {
		t.Fatal(err)
	}
	if people.calls != 1 {
		t.Errorf("lookups = %d, want 1", people.calls)
	}
	if data[0].RequestedByName != "lan.nguyen" || data[1].RequestedByName != "lan.nguyen" {
		t.Errorf("names = %q, %q", data[0].RequestedByName, data[1].RequestedByName)
	}
	if data[1].TestedByName != "" {
		t.Errorf("a gone account is named %q", data[1].TestedByName)
	}
}
