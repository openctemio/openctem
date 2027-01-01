package cirun

// A secret a CI run finds on any non-fork branch is exposure the moment it
// is pushed (research 150 section 3A.3 item 6): it becomes an organization
// finding at once instead of staying hidden as seen only on a branch.
// Removing it from the branch does not close it, because history keeps it.
//
// Which secrets (cirun.RunFinding.SecretPages): not matched by a generic or
// heuristic rule, whatever was said about the key's validity. A hard-coded
// password hit does not page. A fork never gets here (its run records nothing as exposure), nor
// does a request whose changes are not known to be the repository's own
// (request_origin.go).
//
// A scan opens no task. The new secrets of a scan are told to people in one
// notice (secret_notice.go), and a person who wants them tracked makes one
// task from the findings. Where a rotation task of a secret already exists
// (action key "rotate:secret:<fingerprint>", the remediation group key of the
// secret), a new sighting of that secret joins it. The fingerprint is per
// repository, so the same credential in two repositories has two keys.

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// promoteBatch is how many findings one promotion statement takes.
const promoteBatch = 1000

// SecretPromoter makes secret findings organization findings.
type SecretPromoter interface {
	PromoteSecretFindings(ctx context.Context, tenantID, assetID shared.ID, ids []shared.ID) ([]shared.ID, error)
}

// RotationTaskStore is the slice of the remediation task repository the
// existing rotation tasks need.
type RotationTaskStore interface {
	ActiveTaskByActionKey(ctx context.Context, tenantID shared.ID, actionKey string) (*remediation.Task, error)
	AddMembers(ctx context.Context, req remediation.AddMembersRequest) (*remediation.Task, *remediation.ClaimReport, error)
}

// SecretExposure raises paging secrets as organization findings.
type SecretExposure struct {
	promoter SecretPromoter
	tasks    RotationTaskStore
	log      *logger.Logger
}

// NewSecretExposure creates it.
func NewSecretExposure(p SecretPromoter, t RotationTaskStore, log *logger.Logger) *SecretExposure {
	if log == nil {
		log = logger.NewNop()
	}
	return &SecretExposure{promoter: p, tasks: t, log: log}
}

// Raise promotes the paging secret findings of the run's repository, adds the
// ones with an unfinished rotation task to it, and returns how many distinct
// secrets are new: made an organization finding now, created since since
// (never when since is zero) or reopened, and in no task. A failure is logged
// and does not stop the rest (the upload already succeeded).
func (e *SecretExposure) Raise(ctx context.Context, run *cirun.Run, findings []cirun.RunFinding, since time.Time, reopened []shared.ID) int {
	if run == nil || run.Fork {
		return 0
	}
	paging := make([]cirun.RunFinding, 0, len(findings))
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		if !f.SecretPages() || f.Suppressed || !vulnerability.IsOpenStatus(vulnerability.FindingStatus(f.Status)) {
			continue
		}
		paging = append(paging, f)
		ids = append(ids, f.ID)
	}
	if len(paging) == 0 {
		return 0
	}
	newNow := make(map[shared.ID]bool)
	for batch := range slices.Chunk(ids, promoteBatch) {
		promoted, err := e.promoter.PromoteSecretFindings(ctx, run.TenantID, run.RepositoryAssetID, batch)
		if err != nil {
			e.log.Warn("ci secret not promoted to an organization finding", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
			continue
		}
		for _, id := range promoted {
			newNow[id] = true
		}
	}
	for _, id := range reopened {
		newNow[id] = true
	}
	tasked := e.joinRotationTasks(ctx, run, paging)
	found := make(map[string]bool)
	for _, f := range paging {
		if tasked[f.ID] || (!newNow[f.ID] && (since.IsZero() || f.CreatedAt.Before(since))) {
			continue
		}
		identity := f.SecretIdentity()
		if identity == "" {
			identity = f.ID.String()
		}
		found[identity] = true
	}
	return len(found)
}

// joinRotationTasks adds each finding whose secret has an unfinished rotation
// task to that task, and returns the findings that have one.
func (e *SecretExposure) joinRotationTasks(ctx context.Context, run *cirun.Run, findings []cirun.RunFinding) map[shared.ID]bool {
	byKey := make(map[string][]shared.ID)
	var keys []string
	for _, f := range findings {
		key, _, ok := remediation.DeriveKey(remediation.KeyInput{
			Source: "secret", FindingType: "secret", SecretFingerprint: f.SecretIdentity(), SecretType: f.SecretType,
		})
		if !ok {
			continue
		}
		if byKey[key] == nil {
			keys = append(keys, key)
		}
		byKey[key] = append(byKey[key], f.ID)
	}
	tasked := make(map[shared.ID]bool)
	for _, key := range keys {
		task, err := e.tasks.ActiveTaskByActionKey(ctx, run.TenantID, key)
		if err != nil {
			e.log.Warn("ci secret rotation task not looked up", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
			continue
		}
		if task == nil {
			continue
		}
		for _, id := range byKey[key] {
			tasked[id] = true
		}
		_, _, err = e.tasks.AddMembers(ctx, remediation.AddMembersRequest{TenantID: run.TenantID, TaskID: task.ID,
			ExpectedVersion: task.Version, FindingIDs: byKey[key], Role: remediation.MemberRolePrimary,
			Source: remediation.JoinSourceAutoJoin, Conflicts: remediation.ConflictResolution{Skip: true}})
		if err != nil && !errors.Is(err, remediation.ErrNoFindingLeft) {
			e.log.Warn("ci secret not added to its rotation task", "run_id", run.ID.String(), "task_id", task.ID.String(), "error", logger.SanitizeError(err))
		}
	}
	return tasked
}
