package scope

// An entry or exclusion is read, changed and written back in full. ReadAt is
// the updated_at the row had when it was read: the store saves only over that
// row and answers ErrEntryChanged otherwise, so a change never writes an older
// state over what somebody else saved in between.

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrEntryChanged: somebody else changed the entry or exclusion since it was
// read. Nothing was saved.
var ErrEntryChanged = shared.NewDomainError("SCOPE_ENTRY_CHANGED",
	"somebody else changed this in the meantime; load it again and repeat your change", shared.ErrConflict)

// ReadAt is the updated_at of the stored row this entry was read from.
func (t *Target) ReadAt() time.Time { return t.readAt }

// MarkStored records that the row now holds this entry. at is the row's
// updated_at after the save, which the database sets itself.
func (t *Target) MarkStored(at time.Time) { t.readAt = at }

// ReadAt is the updated_at of the stored row this exclusion was read from.
func (e *Exclusion) ReadAt() time.Time { return e.readAt }

// MarkStored records that the row now holds this exclusion, as for an entry.
func (e *Exclusion) MarkStored(at time.Time) { e.readAt = at }
