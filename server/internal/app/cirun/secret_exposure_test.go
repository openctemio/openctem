package cirun

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fakePromoter promotes each finding once, as the repository does.
type fakePromoter struct{ promoted map[shared.ID]bool }

func newFakePromoter() *fakePromoter { return &fakePromoter{promoted: map[shared.ID]bool{}} }

func (p *fakePromoter) PromoteSecretFindings(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	var out []shared.ID
	for _, id := range ids {
		if !p.promoted[id] {
			p.promoted[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

type fakeRotationTasks struct {
	byKey  map[string]*remediation.Task
	joined map[shared.ID][]shared.ID
}

func newFakeRotationTasks() *fakeRotationTasks {
	return &fakeRotationTasks{byKey: map[string]*remediation.Task{}, joined: map[shared.ID][]shared.ID{}}
}

func (t *fakeRotationTasks) ActiveTaskByActionKey(_ context.Context, _ shared.ID, key string) (*remediation.Task, error) {
	return t.byKey[key], nil
}

func (t *fakeRotationTasks) AddMembers(_ context.Context, req remediation.AddMembersRequest) (*remediation.Task, *remediation.ClaimReport, error) {
	t.joined[req.TaskID] = append(t.joined[req.TaskID], req.FindingIDs...)
	return nil, nil, nil
}

func secretFinding(rule, fp string, valid *bool) cirun.RunFinding {
	return cirun.RunFinding{ID: shared.NewID(), Fingerprint: "f-" + fp, FindingType: "secret", Status: "new",
		RuleID: rule, SecretType: "aws_access_key", SecretFingerprint: fp, SecretValid: valid}
}

const hexFP = "0123456789abcdef0123456789abcdef"

func secretRun() *cirun.Run {
	return &cirun.Run{ID: shared.NewID(), TenantID: shared.NewID(), RepositoryAssetID: shared.NewID(), Repository: "github.com/acme/api"}
}

// A scan counts the secrets new to the organization, one per secret identity,
// and a scan repeated counts none.
func TestSecretExposure_CountsNewSecretsOncePerIdentity(t *testing.T) {
	x := NewSecretExposure(newFakePromoter(), newFakeRotationTasks(), logger.NewNop())
	run := secretRun()
	findings := []cirun.RunFinding{
		secretFinding("aws-access-token", hexFP, nil),
		secretFinding("aws-access-token", hexFP, nil), // the same secret twice
		secretFinding("aws-access-token", "ffffffffffffffffffffffffffffffff", nil),
	}
	if n := x.Raise(context.Background(), run, findings, time.Time{}, nil); n != 2 {
		t.Fatalf("first scan = %d new secrets, want 2", n)
	}
	if n := x.Raise(context.Background(), run, findings, time.Time{}, nil); n != 0 {
		t.Fatalf("repeated scan = %d new secrets, want 0", n)
	}
}

// A finding the upload itself created (already an organization finding, so not
// promoted) and a reopened one are new.
func TestSecretExposure_CountsCreatedAndReopened(t *testing.T) {
	p := newFakePromoter()
	x := NewSecretExposure(p, newFakeRotationTasks(), logger.NewNop())
	run := secretRun()
	since := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	created := secretFinding("aws-access-token", hexFP, nil)
	created.CreatedAt = since.Add(time.Second)
	old := secretFinding("aws-access-token", "ffffffffffffffffffffffffffffffff", nil)
	old.CreatedAt = since.Add(-time.Hour)
	back := secretFinding("aws-access-token", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", nil)
	back.CreatedAt = since.Add(-time.Hour)
	p.promoted[created.ID], p.promoted[old.ID], p.promoted[back.ID] = true, true, true

	n := x.Raise(context.Background(), run, []cirun.RunFinding{created, old, back}, since, []shared.ID{back.ID})
	if n != 2 {
		t.Fatalf("new secrets = %d, want the created and the reopened one", n)
	}
}

// A secret with an unfinished rotation task joins it and is not told again.
func TestSecretExposure_JoinsAnExistingRotationTask(t *testing.T) {
	tasks := newFakeRotationTasks()
	task := &remediation.Task{ID: shared.NewID(), Version: 3}
	tasks.byKey["rotate:secret:"+hexFP] = task
	x := NewSecretExposure(newFakePromoter(), tasks, logger.NewNop())
	f := secretFinding("aws-access-token", hexFP, nil)
	if n := x.Raise(context.Background(), secretRun(), []cirun.RunFinding{f}, time.Time{}, nil); n != 0 {
		t.Fatalf("new secrets = %d, want 0", n)
	}
	if len(tasks.joined[task.ID]) != 1 || tasks.joined[task.ID][0] != f.ID {
		t.Fatalf("joined = %v", tasks.joined)
	}
}

func TestSecretExposure_DoesNotPageForGenericForkSuppressedOrClosed(t *testing.T) {
	run := secretRun()
	suppressed := secretFinding("aws-access-token", hexFP, nil)
	suppressed.Suppressed = true
	closed := secretFinding("aws-access-token", hexFP, nil)
	closed.Status = "resolved"
	notSecret := secretFinding("aws-access-token", hexFP, nil)
	notSecret.FindingType = "vulnerability"
	for name, f := range map[string]cirun.RunFinding{
		"generic rule":  secretFinding("generic-api-key", hexFP, nil),
		"password rule": secretFinding("hardcoded-password", hexFP, nil),
		"suppressed":    suppressed, "closed": closed, "not a secret": notSecret,
	} {
		p := newFakePromoter()
		n := NewSecretExposure(p, newFakeRotationTasks(), logger.NewNop()).Raise(context.Background(), run, []cirun.RunFinding{f}, time.Time{}, nil)
		if n != 0 || len(p.promoted) != 0 {
			t.Errorf("%s paged: n=%d promoted=%v", name, n, p.promoted)
		}
	}
	// A fork records nothing as exposure.
	fork := *run
	fork.Fork = true
	p := newFakePromoter()
	if n := NewSecretExposure(p, newFakeRotationTasks(), logger.NewNop()).Raise(context.Background(), &fork,
		[]cirun.RunFinding{secretFinding("aws-access-token", hexFP, nil)}, time.Time{}, nil); n != 0 || len(p.promoted) != 0 {
		t.Fatal("a fork run raised a secret")
	}
}

// A key its issuer refused is still told: validity does not lower a secret.
func TestSecretExposure_RefusedSecretStillPages(t *testing.T) {
	no := false
	p := newFakePromoter()
	f := secretFinding("aws-access-token", hexFP, &no)
	n := NewSecretExposure(p, newFakeRotationTasks(), logger.NewNop()).Raise(context.Background(), secretRun(), []cirun.RunFinding{f}, time.Time{}, nil)
	if n != 1 || !p.promoted[f.ID] {
		t.Fatalf("new secrets = %d promoted = %v, want the refused key told", n, p.promoted)
	}
}

// The notice is about the repository asset and carries the repository's name
// and the count, nothing else.
func TestSecretFoundAlert_CarriesOnlyRepositoryAndCount(t *testing.T) {
	run := secretRun()
	a := secretFoundAlert(run, 14)
	if a.Aggregate != "asset" || a.AggregateID == nil || *a.AggregateID != run.RepositoryAssetID {
		t.Fatalf("resource = %s %v, want the repository asset", a.Aggregate, a.AggregateID)
	}
	if a.Title != "14 new secrets in github.com/acme/api" {
		t.Fatalf("title = %q", a.Title)
	}
	if len(a.Metadata) != 2 || a.Metadata["repository"] != run.Repository || a.Metadata["count"] != 14 {
		t.Fatalf("metadata = %v", a.Metadata)
	}
	if want := "/findings?asset_id=" + run.RepositoryAssetID.String() + "&finding_type=secret"; a.URL != want {
		t.Fatalf("url = %q, want %q", a.URL, want)
	}
	merged, title, _, err := mergeSecretNotices(a.Message, notificationdom.Msg(secretFoundCode, "repository", run.Repository, "count", float64(1)))
	if err != nil || messageCount(merged) != 15 || title != "15 new secrets in github.com/acme/api" {
		t.Fatalf("merged = %+v %q %v", merged, title, err)
	}
}
