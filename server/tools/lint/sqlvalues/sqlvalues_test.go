package sqlvalues

import (
	"bufio"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestCheck_ReportsValuesInStatementText(t *testing.T) {
	found, err := Check("../../..", "./tools/lint/sqlvalues/testdata/bad")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range found {
		got = append(got, f.Func+" "+f.Kind)
	}
	want := []string{
		"Queries " + QuotedLiteral,
		"Queries " + QuotedVerb,
		"Queries " + QuotedVerb,
		"Queries " + QuotedVerb,
		"Queries " + QuotedVerb,
		"Queries " + QuotedLiteral,
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

// TestNoValuesInSQLText fails when a value is written into statement text
// and the place is not in allow.txt. The list only shrinks: an entry that
// no longer matches fails too.
func TestNoValuesInSQLText(t *testing.T) {
	found, err := Check("../../..", "./internal/...", "./pkg/...", "./cmd/...")
	if err != nil {
		t.Fatal(err)
	}
	allowed := readAllowed(t)
	seen := map[string][]int{}
	for _, f := range found {
		seen[f.Key()] = append(seen[f.Key()], f.Line)
	}
	for k, lines := range seen {
		if len(lines) > allowed[k] {
			t.Errorf("%s: a value in SQL text (lines %v, allow.txt has %d). Bind it ($n); "+
				"if the text must carry it, add a line with the reason to allow.txt: %s %d # reason",
				k, lines, allowed[k], k, len(lines))
		}
	}
	for k, n := range allowed {
		if len(seen[k]) < n {
			t.Errorf("allow.txt: %q lists %d, the code has %d: lower or remove the entry", k, n, len(seen[k]))
		}
	}
}

// readAllowed reads "file func kind count # reason" lines.
func readAllowed(t *testing.T) map[string]int {
	t.Helper()
	f, err := os.Open("allow.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]int{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry, reason, _ := strings.Cut(line, " # ")
		fields := strings.Fields(entry)
		if len(fields) != 4 || strings.TrimSpace(reason) == "" {
			t.Fatalf("allow.txt: want \"file func kind count # reason\", got %q", line)
		}
		n, err := strconv.Atoi(fields[3])
		if err != nil || n < 1 {
			t.Fatalf("allow.txt: bad count in %q", line)
		}
		out[strings.Join(fields[:3], " ")] += n
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
