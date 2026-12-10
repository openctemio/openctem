// Command migcheck checks new migration files for statements that hold a
// long lock on a populated table: an index built without CONCURRENTLY, a
// constraint added without NOT VALID or validated in the file that adds it,
// SET NOT NULL without a validated check, a column type change, and an
// unbatched UPDATE or DELETE. scripts/check-migrations.sh runs it on the
// migrations a pull request adds; merged migrations are never checked.
//
//	go run ./tools/migcheck -dir migrations FILE.up.sql...
//
// A reviewed statement opts out with a marker line in its file that names
// the rule and the reason:
//
//	-- lock-ok(index): the table holds one row per tenant
//
// Rules, reasons and the safe shapes: docs/development/migrations.md,
// "Lock safety".
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("migcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "migrations", "the migrations directory (for checks validated in earlier files)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: migcheck [-dir DIR] FILE.up.sql...")
		return 2
	}

	all, err := upFiles(*dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "migcheck: %v\n", err)
		return 2
	}
	load := func(paths []string) ([]parsed, error) {
		out := make([]parsed, 0, len(paths))
		for _, p := range paths {
			p = filepath.Clean(p)
			f, err := parseFile(p)
			if err != nil {
				return nil, err
			}
			out = append(out, f)
		}
		return out, nil
	}
	files, err := load(fs.Args())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "migcheck: %v\n", err)
		return 2
	}
	dirFiles, err := load(all)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "migcheck: %v\n", err)
		return 2
	}

	findings := Check(files, dirFiles)
	byFile := map[string][]Finding{}
	for _, f := range findings {
		byFile[f.File] = append(byFile[f.File], f)
	}
	for _, f := range files {
		got := byFile[f.path]
		if len(got) == 0 {
			_, _ = fmt.Fprintf(stdout, "✓ %s: lock-safe\n", f.path)
			continue
		}
		_, _ = fmt.Fprintf(stderr, "✗ %s:\n", f.path)
		for _, x := range got {
			if x.Rule == "" {
				_, _ = fmt.Fprintf(stderr, "    - %s\n", x.Msg)
				continue
			}
			r := ruleByName(x.Rule)
			_, _ = fmt.Fprintf(stderr, "    - [%s] %s\n      safe shape: %s\n      reviewed and safe: add  -- lock-ok(%s): <reason>\n",
				x.Rule, x.Msg, r.fix, x.Rule)
		}
	}
	if len(findings) > 0 {
		_, _ = fmt.Fprintln(stderr, "\nLock-unsafe migration: see docs/development/migrations.md, \"Lock safety\".")
		return 1
	}
	return 0
}
