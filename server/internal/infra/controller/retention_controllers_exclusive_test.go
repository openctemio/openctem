package controller

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every retention sweep deletes rows across tenants on a timer. With several
// API replicas two runs at once contend on the same rows and double the load,
// so each one must hold the controller lease (Exclusive). This reads the
// package source: a new "*-retention" controller without Exclusive fails here.
func TestRetentionControllers_AreExclusive(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	nameRe := regexp.MustCompile(`func \(\w+ \*(\w+)\) Name\(\) string \{\s*return "([a-z0-9-]+-retention)"`)
	exclRe := regexp.MustCompile(`func \(\w+ \*(\w+)\) Exclusive\(\) bool`)
	retention := map[string]string{}
	exclusive := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range nameRe.FindAllStringSubmatch(string(src), -1) {
			retention[m[1]] = m[2]
		}
		for _, m := range exclRe.FindAllStringSubmatch(string(src), -1) {
			exclusive[m[1]] = true
		}
	}
	if len(retention) < 10 {
		t.Fatalf("found only %d retention controllers: the source pattern no longer matches", len(retention))
	}
	for typ, name := range retention {
		if !exclusive[typ] {
			t.Errorf("%s (%s) must be Exclusive", name, typ)
		}
	}
}
