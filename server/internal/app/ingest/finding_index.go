package ingest

// Findings leave a report before the finding step: held for review, stored
// as exposures or asset facts. What is said about a finding afterwards (an
// item error, a receipt error) names its place in the report as it was sent.

// findingsLeft records that the findings at the indices of gone leave a
// report that holds n.
func (o *Output) findingsLeft(n int, gone map[int]bool) {
	if len(gone) == 0 {
		return
	}
	at := make([]int, 0, max(n-len(gone), 0))
	for i := range n {
		if !gone[i] {
			at = append(at, o.sentIndex(i))
		}
	}
	o.findingAt = at
}

// sentIndex is the index, in the report as it was sent, of the finding at i.
func (o *Output) sentIndex(i int) int {
	if i < 0 || i >= len(o.findingAt) {
		return i
	}
	return o.findingAt[i]
}
