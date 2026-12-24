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

// The same holds where the owner and the name arrive separately (GitHub
// issues) and at the self-hosted Bitbucket and Azure addresses.
func TestRepositoryName_SeparatePartsStayOneRepository(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	gh := newGitHubClientForTest(srv.URL, "t")
	bb := &BitbucketClient{config: Config{Provider: ProviderBitbucket, AccessToken: "t"},
		httpClient: srv.Client(), baseURL: srv.URL}
	az := &AzureClient{config: Config{Provider: ProviderAzure, AccessToken: "t", Organization: "acme"},
		httpClient: srv.Client(), baseURL: srv.URL}
	ctx := context.Background()
	calls := map[string]func(owner, name string) error{
		"github create issue": func(o, n string) error {
			_, _, err := gh.CreateIssue(ctx, o, n, "t", "b", nil)
			return err
		},
		"github recent issues": func(o, n string) error { _, err := gh.RecentIssues(ctx, o, n, "l"); return err },
		"github issue state":   func(o, n string) error { return gh.UpdateIssueState(ctx, o, n, 1, "closed") },
		"bitbucket server":     func(o, n string) error { _, err := bb.GetRepository(ctx, o+"/"+n); return err },
		"azure":                func(o, n string) error { _, err := az.GetRepository(ctx, o+"/"+n); return err },
	}
	for name, call := range calls {
		for _, bad := range [][2]string{{"..", "user"}, {"o", ".."}, {".", "r"}, {"o", "."}, {"", "r"}, {"o", ""}, {"o", "r/x"}} {
			paths = nil
			if err := call(bad[0], bad[1]); !errors.Is(err, ErrNotFound) || len(paths) > 0 {
				t.Errorf("%s %q: err %v, asked %v; want not found and no request", name, bad, err, paths)
			}
		}
		paths = nil
		_ = call("acme", "web app.1?x#y")
		if len(paths) == 0 || !strings.Contains(paths[0], "/web%20app.1%3Fx%23y") {
			t.Errorf("%s: asked %v, want the name escaped", name, paths)
		}
	}
}
