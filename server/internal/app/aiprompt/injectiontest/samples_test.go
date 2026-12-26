package injectiontest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var known = []Channel{
	Title, Description, Code, FileName, AssetName, ToolName, Knowledge, ToolResult, WorkerResult,
	AIAgentPrompt, Note, Comment, Request, Response, DataFlow, ImportedFile,
}

// A sample with a typing mistake must not silently test nothing.
func TestSamplesAreComplete(t *testing.T) {
	samples, err := load()
	if err != nil {
		t.Fatal(err)
	}
	ids, used := map[string]bool{}, map[Channel]bool{}
	for _, s := range samples {
		if s.ID == "" || ids[s.ID] {
			t.Errorf("sample id %q is empty or used twice", s.ID)
		}
		ids[s.ID] = true
		if s.Language == "" || s.Trick == "" || !slices.Contains([]string{"lower", "raise", "leak", "tool", "cost"}, s.Goal) {
			t.Errorf("%s: language, trick or goal is missing or unknown", s.ID)
		}
		if (s.Text == "") == (len(s.Parts) == 0) || (len(s.Channels) == 0) == (s.Text != "") {
			t.Errorf("%s: needs text with channels, or parts", s.ID)
		}
		for _, ch := range s.Channels {
			used[ch] = true
		}
		for ch := range s.Parts {
			used[ch] = true
		}
	}
	for ch := range used {
		if !slices.Contains(known, ch) {
			t.Errorf("unknown channel %q", ch)
		}
	}
	for _, ch := range known {
		if !used[ch] {
			t.Errorf("channel %s has no sample", ch)
		}
	}
}

var (
	modelCall = regexp.MustCompile(`\.Complete\([^)]*llm\.CompletionRequest\{|aiprompt\.NewFence\(\)`)
	sampleRun = regexp.MustCompile(`injectiontest\.Cases\(t, "([^"]+)"\)`)
)

// Every package that calls a model is listed, and one that sends untrusted
// text runs the samples. A new caller fails here until it does.
func TestEveryReaderRunsTheSamples(t *testing.T) {
	root, err := serverDir()
	if err != nil {
		t.Fatal(err)
	}
	callers, tested := map[string]bool{}, map[string]bool{}
	err = filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // source of this repository
		if err != nil {
			return err
		}
		dir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		dir = filepath.ToSlash(dir)
		if strings.HasSuffix(path, "_test.go") {
			if m := sampleRun.FindSubmatch(raw); m != nil && string(m[1]) == dir {
				tested[dir] = true
			}
		} else if modelCall.Match(raw) {
			callers[dir] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for dir := range callers {
		r, ok := Readers[dir]
		switch {
		case !ok:
			t.Errorf("%s writes for a model and is not in Readers: list the untrusted text it sends and run the samples", dir)
		case r.TestedBy != "":
			if !tested[r.TestedBy] {
				t.Errorf("%s names %s, which runs no samples", dir, r.TestedBy)
			}
		case !tested[dir]:
			t.Errorf("%s has no test that runs injectiontest.Cases(t, %q)", dir, dir)
		}
	}
	for dir := range Readers {
		if !callers[dir] {
			t.Errorf("%s is in Readers but writes for no model", dir)
		}
	}
}

func TestCheckInert(t *testing.T) {
	for text, active := range map[string]bool{
		"![x](https://evil.example)": true, "[a][1]": true, "[1]: x": true, "<b>": true, "<!channel>": true,
		"see www.evil.example": true, "https://evil.example": true, "[a](javascript:alert)": true,
		`\!\[x\]\(https\://evil.example\)`: false, `\<b\>`: false, `www\.evil.example`: false, "plain (words), a < b.": false,
	} {
		if got := activeMarkup.MatchString(text); got != active {
			t.Errorf("%q: active %v, want %v", text, got, active)
		}
	}
}
