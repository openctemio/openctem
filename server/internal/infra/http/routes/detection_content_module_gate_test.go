package routes

import (
	"os"
	"regexp"
	"testing"
)

// The content catalog, wordlists and content rules belong to the
// scanner_templates module like the content packs beside them: every one of
// these registrations is handed the module gate.
func TestDetectionContentRoutes_AreHandedTheModuleGate(t *testing.T) {
	src, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"registerContentPackRoutes", "registerContentCatalogRoutes", "registerWordlistRoutes", "registerContentRuleRoutes"} {
		call := regexp.MustCompile(fn + `\(router,[^\n]*RequireModule\(moduledom\.ModuleScannerTemplates\)`)
		if !call.Match(src) {
			t.Errorf("%s is registered without the scanner_templates module gate", fn)
		}
	}
}
