package scope

// An entry or exclusion is read, changed and written back in full. RowVersion
// is the version the row had when it was read: the store saves only over that
// row and answers ErrEntryChanged otherwise, so a change never writes an older
// state over what somebody else saved in between. What the platform notes for
// itself on the row (a reminder, a confirmation asked) does not raise it.

import "github.com/openctemio/openctem/server/pkg/domain/shared"

// ErrEntryChanged: the entry or exclusion changed since it was read. Nothing
// was saved.
var ErrEntryChanged = shared.NewDomainError("SCOPE_ENTRY_CHANGED",
	"somebody else changed this in the meantime; load it again and repeat your change", shared.ErrConflict)

// NewRowVersion is the version of a row that was just created.
const NewRowVersion int64 = 1

// RowVersion is the version of the stored row this entry was read from.
func (t *Target) RowVersion() int64 { return t.rowVersion }

// MarkStored records that the row holds this entry, at this version.
func (t *Target) MarkStored(version int64) { t.rowVersion = version }

// RowVersion is the version of the stored row this exclusion was read from.
func (e *Exclusion) RowVersion() int64 { return e.rowVersion }

// MarkStored records that the row holds this exclusion, at this version.
func (e *Exclusion) MarkStored(version int64) { e.rowVersion = version }
