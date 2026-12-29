package mcpoauth

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// "Read for you" (mcp:read) is a choice when the application also asks for
// narrower reading: the person may take it away and keep the rest.

// offersWideRead reports whether the consent has that choice. can are the
// scopes this person can grant here.
func offersWideRead(can []mcpoauth.Scope) bool {
	return slices.Contains(can, mcpoauth.ScopeRead) && slices.ContainsFunc(can, func(sc mcpoauth.Scope) bool {
		return sc != mcpoauth.ScopeRead && !mcpoauth.IsWrite(sc)
	})
}

// chosenWideRead takes the scope out of what is granted unless the person
// chose it, and returns the answer to keep. SECURITY: an approval that does
// not name the choice (an older page) never gives the wider reading. The
// scopes are those of the claimed request, so the choice only ever narrows.
func chosenWideRead(can []mcpoauth.Scope, choice *bool) ([]mcpoauth.Scope, *bool) {
	switch {
	case !offersWideRead(can) && (choice == nil || *choice):
		// Nothing to choose: Allow covers what the page listed.
		return can, nil
	case choice != nil && *choice:
		return can, choice
	}
	return slices.DeleteFunc(slices.Clone(can), func(sc mcpoauth.Scope) bool { return sc == mcpoauth.ScopeRead }), choice
}

// consentWideRead tells the page whether to offer the choice and how it
// starts: as this person answered for this application last time, else with it.
func (s *Service) consentWideRead(ctx context.Context, view *ConsentView, tenantID, userID shared.ID) error {
	var can []mcpoauth.Scope
	for _, sc := range view.Scopes {
		if sc.Granted {
			can = append(can, sc.Scope)
		}
	}
	if !offersWideRead(can) {
		return nil
	}
	last, err := s.repo.LastWideRead(ctx, tenantID, userID, view.ClientID)
	if err != nil {
		return fmt.Errorf("read the last choice: %w", err)
	}
	view.WideReadAvailable, view.WideRead = true, last == nil || *last
	return nil
}
