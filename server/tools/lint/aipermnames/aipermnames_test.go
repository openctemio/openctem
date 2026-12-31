package aipermnames

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOldAIPermissionNamesStayInTheirPackage(t *testing.T) {
	found, err := Scan("../../..", "internal", "pkg", "cmd", "configs", "migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		t.Errorf("%s:%d names %s: use the current name (pkg/domain/aiperm)", f.File, f.Line, f.Name)
	}
}

func TestFindsAPlantedName(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"a/x.go":                          `const p = "ai_triage:trigger"`,
		"a/comment.go":                    "// needs ai_access:manage",
		"a/sql.go":                        "const q = `WHERE permission_id = 'ai_work:take'`",
		"a/x_test.go":                     `const p = "ai_triage:trigger"`,
		"a/fine.go":                       `const k = "ai_triage:tenant:"; const e = "trigger_ai_triage"; const n = "ai:runs:read"`,
		"a/20261231110000_old.up.sql":     "SELECT 'ai_triage:read';",
		"a/20270101000000_new.up.sql":     "SELECT 'ai_triage:read';",
		"a/modules.yaml":                  `permission: "ai_knowledge:read"`,
		"pkg/domain/aiperm/aiperm.go":     `var p = "ai_settings:limit"`,
		"pkg/domain/other/permissions.go": `var p = "ai_settings:limit"`,
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found, err := Scan(root, "a", "pkg")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range found {
		got[f.File] = true
	}
	want := []string{"a/x.go", "a/comment.go", "a/sql.go", "a/20270101000000_new.up.sql", "a/modules.yaml", "pkg/domain/other/permissions.go"}
	for _, f := range want {
		if !got[f] {
			t.Errorf("%s not found", f)
		}
	}
	if len(got) != len(want) {
		t.Errorf("found %v, want %v", got, want)
	}
}
