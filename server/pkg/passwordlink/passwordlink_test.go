package passwordlink

import (
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestURL(t *testing.T) {
	const base = "https://app.example.com"
	for name, c := range map[string]struct{ got, want string }{
		"reset":              {Reset(base+"/", "tok", "a@example.com"), base + "/reset-password#token=tok&email=a%40example.com"},
		"setup":              {Setup(base, "tok", "a@example.com"), base + "/set-password#token=tok&email=a%40example.com"},
		"plus and letters":   {Setup(base, "t k", "né+x@example.com"), base + "/set-password#token=t+k&email=n%C3%A9%2Bx%40example.com"},
		"without an address": {Reset(base, "tok", ""), base + "/reset-password#token=tok"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %s, want %s", name, c.got, c.want)
		}
	}
	// What the page reads back.
	_, fragment, _ := strings.Cut(Reset(base, "a+b/c", "né+x&token=other@example.com"), "#")
	v, err := url.ParseQuery(fragment)
	if err != nil || v.Get("token") != "a+b/c" || len(v["token"]) != 1 || v.Get("email") != "né+x&token=other@example.com" {
		t.Errorf("read back: %v %v", v, err)
	}
}

// A password link built anywhere else would miss the address.
func TestLinksAreBuiltHere(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
				strings.Contains(filepath.ToSlash(p), "pkg/passwordlink/") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, page := range []string{resetPage, setupPage} {
				if strings.Contains(string(b), page+"#token=\"") || strings.Contains(string(b), page+"#token=%") {
					t.Errorf("%s builds a %s link itself; use passwordlink", p, page)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
