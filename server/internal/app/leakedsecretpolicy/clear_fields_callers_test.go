package leakedsecretpolicy

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Encrypting old fields cannot be undone, so only an administrator's request
// starts it: nothing at start, in a job or on a schedule calls it.
func TestOnlyTheConsoleRequestEncryptsClearFields(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var callers []string
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(b), ".EncryptClearFields(") || strings.Contains(string(b), ".fields.Encrypt(") {
				rel, _ := filepath.Rel(root, path)
				callers = append(callers, filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"internal/app/leakedsecretpolicy/clear_fields.go", "internal/infra/http/handler/admin_platform_settings_handler.go"}
	if !slices.Equal(callers, want) {
		t.Fatalf("called from %v, want only %v", callers, want)
	}
}
