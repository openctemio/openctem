package ticketing

import "errors"

// ErrFindingsNotChecked: a finding behind the content could not be loaded, so
// the gate cannot tell whether the content may leave. Nothing is sent; the
// next attempt lists the findings again.
var ErrFindingsNotChecked = errors.New("the findings could not all be checked; nothing is sent")
