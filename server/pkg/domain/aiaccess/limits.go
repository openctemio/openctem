package aiaccess

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Reason is why somebody who is no owner or administrator may not change an entry.
type Reason string

const (
	// Yourself: the entry is their own.
	Yourself Reason = "yourself"
	// Administrator: the entry of an owner or administrator.
	Administrator Reason = "administrator"
	// DirectoryGroup: the company directory decides who comes into the group later.
	DirectoryGroup Reason = "directory_group"
	// OwnGroup: a group they are in themselves.
	OwnGroup Reason = "own_group"
	// AdministratorGroup: a group that holds an owner or administrator.
	AdministratorGroup Reason = "administrator_group"
)

// NotAllowedError refuses a change of the list by somebody who holds the
// permission for it but is no owner or administrator (docs/specs/ai-rights.md).
// Nothing was changed.
type NotAllowedError struct {
	// TooHigh: they give a level above their own. Own is what they have.
	TooHigh bool
	Own     Level
	// Refused of All entries are not theirs to change, each counted under one reason.
	Refused, All int
	Reasons      map[Reason]int
}

func (e *NotAllowedError) Error() string {
	if e.TooHigh {
		return "you cannot give more AI than you have"
	}
	return fmt.Sprintf("%d of %d entries are not yours to change", e.Refused, e.All)
}

// Unwrap makes it a refusal.
func (e *NotAllowedError) Unwrap() error { return shared.ErrForbidden }
