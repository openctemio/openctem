package postgres

import "testing"

// One scope item of a shape this release cannot read is left out; the
// readable items survive and the program still reads.
func TestDecodeProgramItems(t *testing.T) {
	got := decodeProgramItems([]byte(`[{"raw":"*.example.com","in_scope":true}, "free text", 7]`), "p")
	if len(got) != 1 {
		t.Fatalf("items = %+v", got)
	}
	if decodeProgramItems([]byte(`{"not":"a list"}`), "p") != nil {
		t.Fatal("a non-list must read as no items")
	}
}
