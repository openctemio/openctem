package asset

import "fmt"

// OverLimitError says that an UpsertBatch stored part of its assets: the ones
// named in Names are new and over the organization's asset limit, and were
// not stored. Everything else of the batch was, and the other return values
// describe it. It unwraps to the limit error.
type OverLimitError struct {
	// Names are the stored names of the refused assets.
	Names map[string]bool
	Limit error
}

func (e *OverLimitError) Error() string {
	return fmt.Sprintf("%d new assets not stored: over the organization's asset limit", len(e.Names))
}

func (e *OverLimitError) Unwrap() error { return e.Limit }
