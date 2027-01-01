package asset

import (
	"encoding/json"
	"os"
	"testing"
)

// The import dialog refuses a file before sending it, so its rule and
// ParseSBOM's must be the same one. web/src/features/components/components/
// __tests__/sbom-import-dialog.test.tsx reads the same examples.
func TestParseSBOM_FormatsSharedWithTheWeb(t *testing.T) {
	data, err := os.ReadFile("testdata/sbom_formats.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Body, Refused string }
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no examples")
	}
	for _, c := range cases {
		if _, err := ParseSBOM([]byte(c.Body)); (err != nil) != (c.Refused != "") {
			t.Errorf("%s: err = %v, the web says refused = %q", c.Name, err, c.Refused)
		}
	}
}
