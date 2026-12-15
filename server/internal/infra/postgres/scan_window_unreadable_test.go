package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// swFakeRow hands scanWindowPolicy one stored row; the JSON columns are the
// raw bytes database/sql would return.
type swFakeRow struct{ sel, slots, oneOffs []byte }

func (r swFakeRow) Scan(dest ...any) error {
	if len(dest) != 17 {
		return errors.New("unexpected column count")
	}
	now := time.Now().UTC()
	*dest[0].(*string) = shared.NewID().String()
	*dest[1].(*string) = shared.NewID().String()
	*dest[2].(*string) = "freeze"
	*dest[3].(*string) = ""
	*dest[4].(*bool) = true
	*dest[5].(*string) = "blackout"
	*dest[6].(*int) = 1
	*dest[7].(*[]byte) = r.sel
	*dest[8].(*string) = "UTC"
	*dest[9].(*[]byte) = r.slots
	*dest[10].(*[]byte) = r.oneOffs
	*dest[15].(*time.Time) = now
	*dest[16].(*time.Time) = now
	return nil
}

// A policy whose stored windows have a shape this release cannot read is
// read as Unreadable (it then fails closed) instead of failing the
// organization's whole list; a readable one is not marked.
func TestScanWindowPolicy_UnreadableIsMarked(t *testing.T) {
	ok := swFakeRow{sel: []byte(`{}`), slots: []byte(`[{"days":[1],"start":"00:00","end":"01:00"}]`), oneOffs: []byte(`[]`)}
	p, err := scanWindowPolicy(ok)
	if err != nil || p.Unreadable || len(p.Slots) != 1 {
		t.Fatalf("readable policy: %+v %v", p, err)
	}
	for name, row := range map[string]swFakeRow{
		"slots":    {sel: []byte(`{}`), slots: []byte(`["mon 00:00-01:00"]`), oneOffs: []byte(`[]`)},
		"selector": {sel: []byte(`["tag"]`), slots: []byte(`[]`), oneOffs: []byte(`[]`)},
		"one-offs": {sel: []byte(`{}`), slots: []byte(`[]`), oneOffs: []byte(`{"x":1}`)},
	} {
		p, err := scanWindowPolicy(row)
		if err != nil {
			t.Fatalf("%s: one unreadable policy failed the read: %v", name, err)
		}
		if !p.Unreadable || !p.Selector.Empty() {
			t.Fatalf("%s: not marked unreadable, or the selector does not govern every target: %+v", name, p)
		}
	}
}
