package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type askPeople struct {
	yes shared.ID
	err error
}

func (a askPeople) IsActiveTenantMember(_ context.Context, _, u shared.ID) (bool, error) {
	return u != a.yes, nil
}

func (a askPeople) IsGroupInTenant(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (a askPeople) IsAIAgent(_ context.Context, _, u shared.ID) (bool, error) {
	return u == a.yes, a.err
}

// An AI helps the person who holds a task or a campaign; it never holds one.
func TestAssignablePeople(t *testing.T) {
	person, stranger, helper := shared.NewID(), shared.NewID(), shared.NewID()
	of := func(aiErr error, u shared.ID) (bool, error) {
		return assignablePeople{members: askPeople{yes: stranger}, ai: askPeople{yes: helper, err: aiErr}}.IsActiveTenantMember(t.Context(), shared.NewID(), u)
	}
	for u, want := range map[shared.ID]bool{person: true, stranger: false, helper: false} {
		ok, err := of(nil, u)
		require.NoError(t, err)
		require.Equal(t, want, ok)
	}
	ok, err := of(errors.New("away"), person)
	require.Error(t, err)
	require.False(t, ok, "not known is not a yes")
}
