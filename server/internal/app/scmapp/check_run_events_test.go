package scmapp

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// appGitHub is the fake GitHub App with an app id.
type appGitHub struct {
	*fakeGitHub
	id int64
}

func (a appGitHub) AppID() int64 { return a.id }

type fakeRerequester struct{ calls []string }

func (f *fakeRerequester) CheckRerequested(_ context.Context, tenantID shared.ID, repository string, prs []int) error {
	f.calls = append(f.calls, fmt.Sprintf("%s|%s|%v", tenantID, repository, prs))
	return nil
}

const checkRunBody = `{"action":%q,"check_run":{"name":%q,"app":{"id":%d},"pull_requests":[{"number":5}]},` +
	`"repository":{"full_name":%q},"installation":{"id":%d}}`

// A re-run of the OpenCTEM gate check re-judges the pull request in the
// tenant the installation is bound to. Anything else is acknowledged and
// ignored: another app's check, another check name, another action, an
// unknown or inactive installation, a repository of another account, a bad
// signature.
func TestCheckRunRerequestedRejudgesInTheInstallationsTenant(t *testing.T) {
	tenant, other := shared.NewID(), shared.NewID()
	repo := &memRepo{rows: []scmapp.Installation{
		{ID: shared.NewID(), TenantID: tenant, Provider: "github", InstallationID: 11, AccountLogin: "acme", Status: "active"},
		{ID: shared.NewID(), TenantID: other, Provider: "github", InstallationID: 22, AccountLogin: "evil", Status: "active"},
		{ID: shared.NewID(), TenantID: tenant, Provider: "github", InstallationID: 33, AccountLogin: "gone", Status: "deleted"},
	}}
	svc := NewService(repo, appGitHub{fakeGitHub: &fakeGitHub{sigOK: true}, id: 900}, "s", &memAudit{}, nil)
	rr := &fakeRerequester{}
	svc.SetCheckRerequester(rr)

	ignored := map[string]string{
		"another app":     fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 901, "acme/api", 11),
		"another check":   fmt.Sprintf(checkRunBody, "rerequested", "lint", 900, "acme/api", 11),
		"another action":  fmt.Sprintf(checkRunBody, "completed", gateCheckName, 900, "acme/api", 11),
		"unknown install": fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "acme/api", 44),
		"inactive":        fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "gone/api", 33),
		"other account":   fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "acme/api", 22),
		"no repository":   fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "acme", 11),
	}
	for name, body := range ignored {
		if err := send(t, svc, "check_run", "good", body); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := send(t, svc, "check_run", "bad", fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "acme/api", 11)); err == nil {
		t.Fatal("a delivery with a bad signature was accepted")
	}
	if len(rr.calls) != 0 {
		t.Fatalf("ignored deliveries asked for a re-judge: %v", rr.calls)
	}

	if err := send(t, svc, "check_run", "good", fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "Acme/API", 11)); err != nil {
		t.Fatal(err)
	}
	want := tenant.String() + "|github.com/acme/api|[5]"
	if len(rr.calls) != 1 || rr.calls[0] != want {
		t.Fatalf("re-judge requests = %v, want [%s]", rr.calls, want)
	}

	// An app that cannot name itself takes no check re-runs (fail closed).
	plain := NewService(repo, &fakeGitHub{sigOK: true}, "s", &memAudit{}, nil)
	plain.SetCheckRerequester(rr)
	if err := send(t, plain, "check_run", "good", fmt.Sprintf(checkRunBody, "rerequested", gateCheckName, 900, "acme/api", 11)); err != nil || len(rr.calls) != 1 {
		t.Fatalf("an app without an id took a re-run: %v %v", rr.calls, err)
	}
}
