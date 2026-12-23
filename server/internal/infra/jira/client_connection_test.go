package jira

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// jiraSite is a fake Jira site. Like Jira Cloud, serverInfo answers 200 to
// anyone, with no login at all; /myself only answers 200 to the right
// account.
func jiraSite(t *testing.T, myself func(w http.ResponseWriter, r *http.Request), others func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/api/2/serverInfo":
			_, _ = io.WriteString(w, `{"baseUrl":"https://site.example","version":"1"}`)
		case "/rest/api/2/myself":
			myself(w, r)
		default:
			if others == nil {
				t.Errorf("unexpected request %s", r.URL.String())
				return
			}
			others(w, r)
		}
	}))
}

func TestTestConnection_ProvesTheLogin(t *testing.T) {
	const secretToken = "tok-secret-value"
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := jiraSite(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"message":"bad credentials for e@x.test with `+secretToken+`"}`)
		}, nil)
		c := newTestClient(srv.URL, srv.Client())
		c.apiToken = secretToken
		err := c.TestConnection(context.Background())
		srv.Close()
		if !errors.Is(err, integration.ErrCredentialsInvalid) {
			t.Fatalf("status %d: want the credentials-not-accepted error, got %v", status, err)
		}
		for _, leak := range []string{secretToken, "e@x.test", "bad credentials"} {
			if strings.Contains(err.Error(), leak) {
				t.Fatalf("status %d: error %q leaks %q", status, err, leak)
			}
		}
	}
}

func TestTestConnection_AcceptsAccounts(t *testing.T) {
	cases := map[string]string{
		"cloud":       `{"accountId":"5b10","emailAddress":"e@x.test","displayName":"Bot"}`,
		"data center": `{"name":"bot","key":"JIRAUSER10000","displayName":"Bot"}`,
	}
	for name, body := range cases {
		var user string
		srv := jiraSite(t, func(w http.ResponseWriter, r *http.Request) {
			user, _, _ = r.BasicAuth()
			_, _ = io.WriteString(w, body)
		}, nil)
		c := newTestClient(srv.URL, srv.Client())
		err := c.TestConnection(context.Background())
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if user != "e@x.test" {
			t.Fatalf("%s: basic auth user %q", name, user)
		}
	}
}

func TestTestConnection_AnswerThatIsNotAnAccountIsNotALogin(t *testing.T) {
	// A site that answers 200 with a sign-in page proves nothing.
	for _, body := range []string{`<html>Log in</html>`, `{}`, `{"errorMessages":["x"]}`} {
		srv := jiraSite(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }, nil)
		err := newTestClient(srv.URL, srv.Client()).TestConnection(context.Background())
		srv.Close()
		if !errors.Is(err, integration.ErrCredentialsInvalid) {
			t.Fatalf("body %q: want credentials not accepted, got %v", body, err)
		}
	}
}

func TestTestConnection_OtherFailuresKeepTheirOwnKind(t *testing.T) {
	srv := jiraSite(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }, nil)
	err := newTestClient(srv.URL, srv.Client()).TestConnection(context.Background())
	srv.Close()
	var us *httpsec.UpstreamStatusError
	if !errors.As(err, &us) || us.Status != http.StatusBadGateway || errors.Is(err, integration.ErrCredentialsInvalid) {
		t.Fatalf("5xx must stay an upstream error, got %v", err)
	}

	// Not reachable: the dial error is not turned into "wrong token".
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	err = newTestClient(url, http.DefaultClient).TestConnection(context.Background())
	if err == nil || errors.Is(err, integration.ErrCredentialsInvalid) {
		t.Fatalf("unreachable site: got %v", err)
	}
}

func TestCheckProjectRights(t *testing.T) {
	serve := func(have map[string]bool, status int) *httptest.Server {
		return jiraSite(t, nil, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rest/api/2/mypermissions" {
				t.Errorf("unexpected path %s", r.URL.Path)
			}
			if r.URL.Query().Get("projectKey") != "SEC" {
				t.Errorf("projectKey = %q", r.URL.Query().Get("projectKey"))
			}
			asked := r.URL.Query().Get("permissions")
			for _, p := range []string{"BROWSE_PROJECTS", "CREATE_ISSUES", "ADD_COMMENTS", "TRANSITION_ISSUES"} {
				if !strings.Contains(asked, p) {
					t.Errorf("permissions %q lacks %s", asked, p)
				}
			}
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			var parts []string
			for k, v := range have {
				val := "false"
				if v {
					val = "true"
				}
				parts = append(parts, `"`+k+`":{"key":"`+k+`","havePermission":`+val+`}`)
			}
			_, _ = io.WriteString(w, `{"permissions":{`+strings.Join(parts, ",")+`}}`)
		})
	}
	all := map[string]bool{"BROWSE_PROJECTS": true, "CREATE_ISSUES": true, "ADD_COMMENTS": true, "TRANSITION_ISSUES": true}

	srv := serve(all, http.StatusOK)
	missing, err := newTestClient(srv.URL, srv.Client()).CheckProjectRights(context.Background(), "SEC")
	srv.Close()
	if err != nil || len(missing) != 0 {
		t.Fatalf("all rights: missing=%v err=%v", missing, err)
	}

	some := map[string]bool{"BROWSE_PROJECTS": true, "CREATE_ISSUES": false, "ADD_COMMENTS": true, "TRANSITION_ISSUES": false}
	srv = serve(some, http.StatusOK)
	missing, err = newTestClient(srv.URL, srv.Client()).CheckProjectRights(context.Background(), "SEC")
	srv.Close()
	if err != nil || strings.Join(missing, ",") != appjira.RightCreateIssues+","+appjira.RightMoveIssues {
		t.Fatalf("missing=%v err=%v", missing, err)
	}

	// A permission Jira leaves out of its answer is not held.
	srv = serve(map[string]bool{"BROWSE_PROJECTS": true}, http.StatusOK)
	missing, _ = newTestClient(srv.URL, srv.Client()).CheckProjectRights(context.Background(), "SEC")
	srv.Close()
	if len(missing) != 3 {
		t.Fatalf("absent permissions must count as missing, got %v", missing)
	}

	// A project the account cannot see (or that does not exist).
	srv = serve(nil, http.StatusNotFound)
	missing, err = newTestClient(srv.URL, srv.Client()).CheckProjectRights(context.Background(), "SEC")
	srv.Close()
	if err != nil || len(missing) != 1 || missing[0] != appjira.RightSeeProject {
		t.Fatalf("unknown project: missing=%v err=%v", missing, err)
	}

	// Anything else is an error, not a verdict.
	srv = serve(nil, http.StatusInternalServerError)
	_, err = newTestClient(srv.URL, srv.Client()).CheckProjectRights(context.Background(), "SEC")
	srv.Close()
	if err == nil {
		t.Fatal("a 500 must be an error")
	}
}

func TestCheckProjectRights_KeyIsEscaped(t *testing.T) {
	srv := jiraSite(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("projectKey"); got != "A&permissions=X" {
			t.Errorf("projectKey = %q, the key must travel as one escaped value", got)
		}
		_, _ = io.WriteString(w, `{"permissions":{}}`)
	})
	defer srv.Close()
	_, _ = newTestClient(srv.URL, srv.Client()).CheckProjectRights(context.Background(), "A&permissions=X")
}
