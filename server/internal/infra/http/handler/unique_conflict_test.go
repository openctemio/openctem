package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeSQLState string

func (e fakeSQLState) Error() string {
	return "pq: duplicate key value violates unique constraint \"x_key\""
}
func (e fakeSQLState) SQLState() string { return string(e) }

// A duplicate (a unique violation from the database, or a domain conflict)
// is answered 409 with a generic message; anything else is left alone.
func TestWriteUniqueConflict(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"unique violation, wrapped":   {fmt.Errorf("failed to update business unit: %w", fakeSQLState("23505")), true},
		"domain conflict":             {fmt.Errorf("%w: name taken", shared.ErrConflict), true},
		"another constraint":          {fakeSQLState("23503"), false},
		"not found is not a conflict": {shared.ErrNotFound, false},
	} {
		rec := httptest.NewRecorder()
		got := writeUniqueConflict(rec, tc.err)
		if got != tc.want {
			t.Errorf("%s: wrote %v, want %v", name, got, tc.want)
			continue
		}
		if got && (rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "x_key")) {
			t.Errorf("%s: status %d body %s (the constraint must not be named)", name, rec.Code, rec.Body.String())
		}
	}
}

// conflictExempt are error mappers of unauthenticated or external flows,
// where "this already exists" would tell an outsider that an account or
// record exists: they keep a generic answer.
var conflictExempt = map[string]string{
	"oauth_handler.go:handleOAuthError":   "sign-in flow: a 409 would reveal an existing account",
	"sso_handler.go:handlePublicError":    "public sign-in flow: a 409 would reveal an existing account",
	"jira_webhook_handler.go:handleError": "external webhook caller: answers do not describe our data",
}

// Every handler error mapper that can answer 500 answers 409 for a
// duplicate first (writeUniqueConflict) or handles conflicts itself. A
// unique violation is the caller's mistake, never a server fault: a second
// business unit of the same name answered 500 before this guard.
func TestHandlerErrorMappersAnswerConflict(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	mapper := regexp.MustCompile(`(?s)\nfunc \([^)]*\) (handle\w*Error)\(([^)]*)\)[^\n{]*\{\n(.*?)\n\}\n`)
	seen := map[string]bool{}
	var missing []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f) // #nosec G304 -- a file of this package
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range mapper.FindAllStringSubmatch(string(src), -1) {
			params, body := m[2], m[3]
			if !strings.Contains(params, "w http.ResponseWriter") || !regexp.MustCompile(`\berr error\b`).MatchString(params) {
				continue
			}
			if !regexp.MustCompile(`InternalServerError\(|InternalError\(`).MatchString(body) {
				continue
			}
			key := f + ":" + m[1]
			if _, ok := conflictExempt[key]; ok {
				seen[key] = true
				continue
			}
			if !strings.Contains(body, "Conflict") {
				missing = append(missing, key)
			}
		}
	}
	if len(missing) > 0 {
		t.Errorf("these error mappers answer 500 for a duplicate; call writeUniqueConflict(w, err) first:\n  %s",
			strings.Join(missing, "\n  "))
	}
	for k := range conflictExempt {
		if !seen[k] {
			t.Errorf("conflictExempt lists %s, which no longer exists or no longer answers 500; remove it", k)
		}
	}
}
