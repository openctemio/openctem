package scm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A repository name is data: it names one repository and never another
// address of the provider.
func TestRepositoryName_StaysOneRepository(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		if strings.HasSuffix(r.URL.Path, "/branches") {
			_, _ = io.WriteString(w, `[]`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	bb := &BitbucketClient{config: Config{Provider: ProviderBitbucket, AccessToken: "t"},
		httpClient: srv.Client(), baseURL: srv.URL, isCloud: true}
	gh := newGitHubClientForTest(srv.URL, "t")
	ctx := context.Background()
	calls := map[string]func(string) error{
		"github repository":    func(n string) error { _, err := gh.GetRepository(ctx, n); return err },
		"github branches":      func(n string) error { _, err := gh.ListBranches(ctx, n, ListOptions{}); return err },
		"bitbucket repository": func(n string) error { _, err := bb.GetRepository(ctx, n); return err },
		"bitbucket branches":   func(n string) error { _, err := bb.ListBranches(ctx, n, ListOptions{}); return err },
	}
	for name, call := range calls {
		for _, bad := range []string{"", "one", "/r", "o/", "o/r/x", "../user", "o/..", "./r"} {
			paths = nil
			if err := call(bad); !errors.Is(err, ErrNotFound) || len(paths) > 0 {
				t.Errorf("%s %q: err %v, asked %v; want not found and no request", name, bad, err, paths)
			}
		}
		paths = nil
		_ = call("o/r?x=1#y")
		if len(paths) == 0 || !strings.Contains(paths[0], "/o/r%3Fx=1%23y") {
			t.Errorf("%s: asked %v, want the name escaped", name, paths)
		}
		paths = nil
		_ = call("acme/web.app_1-x")
		if len(paths) == 0 || !strings.Contains(paths[0], "/acme/web.app_1-x") {
			t.Errorf("%s: asked %v for an ordinary name", name, paths)
		}
	}
}
