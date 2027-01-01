package postgres

import (
	"encoding/json"
	"testing"
)

type charterRow struct{ charter []byte }

func (r charterRow) Scan(dest ...any) error {
	*(dest[5].(*[]byte)) = r.charter
	return nil
}

// A row stored before the shape was checked still reads in the shape the
// console renders, and its text is kept.
func TestScanCTEMCycleReadsAnOldCharterOfTheWrongShape(t *testing.T) {
	rec, err := scanCTEMCycle(charterRow{charter: []byte(`{
		"objectives":"find everything",
		"business_priorities":[null,"payments",7],
		"risk_appetite":["low"],
		"exclusions":["db-1",null],
		"success_criteria":{"name":"no criticals","target":0},
		"roles":"alice",
		"kept":{"x":1}}`)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(rec.Charter)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"business_priorities":["payments","7"],` +
		`"exclusions":[{"item":"db-1","reason":""}],` +
		`"kept":{"x":1},` +
		`"objectives":["find everything"],` +
		`"risk_appetite":"[\"low\"]",` +
		`"success_criteria":[{"name":"no criticals","target":"0"}]}`
	if string(got) != want {
		t.Fatalf("charter:\n got %s\nwant %s", got, want)
	}
}
