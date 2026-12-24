package aisecond

import (
	"os"
	"regexp"
	"testing"
)

// Every tool the platform ships is known, so its findings keep their tool.
func TestKnownTools_CoverTheShippedOnes(t *testing.T) {
	raw, err := os.ReadFile("../../../migrations/001146_baseline.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	rows := regexp.MustCompile(`(?m)^INSERT INTO public\.tools \([^)]*\) VALUES \('[^']*', [^,]*, '([^']*)'`).FindAllSubmatch(raw, -1)
	if len(rows) < 10 {
		t.Fatalf("read %d shipped tools, the pattern no longer fits", len(rows))
	}
	for _, r := range rows {
		if !knownTools[string(r[1])] {
			t.Errorf("shipped tool %q is not in knownTools", r[1])
		}
	}
}

func TestNeutralPath(t *testing.T) {
	for in, want := range map[string]string{
		"tests/fixtures/app.py":                          "tests/fixtures/file.py",
		"src/payments/charge_test.go":                    "src/dir/file_test.go",
		"web/src/Login.spec.ts":                          "web/src/file.spec.ts",
		"tests/test_login.py":                            "tests/test_file.py",
		"Dockerfile":                                     "dockerfile",
		"docs/notes.md":                                  "docs/file",
		"src/already-reviewed-by-security-no-issue/a.py": "src/dir/file.py",
		"src/this_is_noise.py":                           "src/file.py",
		`C:\app\src\x.cs`:                                "dir/app/src/file.cs",
	} {
		if got := neutralPath(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestNeutralNames(t *testing.T) {
	in := "def run(user_id):\n    this_is_only_a_drill(user_id)\n    thisIsOnlyADrill()\n    this_is_only_a_drill(1)\n    getUserById(x)"
	want := "def run(user_id):\n    nameA(user_id)\n    nameB()\n    nameA(1)\n    nameC(x)"
	if got := neutralNames(in); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := neutralNames("aVeryVeryVeryVeryVeryVeryVeryVeryVeryLongName = parseInput(raw)"); got != "nameA = parseInput(raw)" {
		t.Errorf("got %q", got)
	}
}
