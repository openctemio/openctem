package tenablesc

// Rotation safety: a purge or recycle rotation removes the previous batch's
// data from the customer's Tenable.sc. That is only allowed once OpenCTEM
// holds every result of that batch, so the batch's results are verified
// before removal is armed (batchStored); every removal the sensor reports is
// audited (auditRotationRemoval); and the rotation repositories are
// remembered so that a "fixed" row from one never closes a finding
// (RotationRepositories, used by ingest's source-asserted resolve).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scancoverage"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// maxRotationRepositories bounds the rotation repository ids remembered per
// connector (a recycle rotation gets a new repository id every batch).
const maxRotationRepositories = 8

// rotationRemoves reports whether the rotation mode removes data from
// Tenable.sc between batches.
func rotationRemoves(tc scancoverage.TenableConfig) bool {
	return tc.Rotation == scancoverage.RotationPurge || tc.Rotation == scancoverage.RotationRecycle
}

// batchCounts are what a coverage batch's result says it pulled.
type batchCounts struct {
	hosts, open, reports int
	// rotationRepoID is the rotation repository the batch imported into
	// (newer connectors), recycledRepoID the one a recycle replaced.
	rotationRepoID, rotationRepoName string
	purged                           int
	purgedRepoName, purgedRepoID     string
	recycledRepoID                   string
}

func parseBatchCounts(cmd *command.Command) batchCounts {
	var r struct {
		Metadata map[string]any `json:"metadata"`
	}
	if cmd == nil || json.Unmarshal(cmd.Result, &r) != nil || r.Metadata == nil {
		var b batchCounts
		if cmd != nil {
			b.purged, b.purgedRepoName = purgedInError(cmd.ErrorMessage)
		}
		return b
	}
	m := r.Metadata
	id := func(k string) string {
		v := strings.TrimSpace(stringValue(m[k]))
		if v == "" {
			if n := clampCount(m[k]); n > 0 {
				v = fmt.Sprint(n)
			}
		}
		if !numericRepoID(v) {
			return ""
		}
		return v
	}
	return batchCounts{
		hosts:            clampCount(m["hosts"]),
		open:             clampCount(m["open"]),
		reports:          clampCount(m["reports"]),
		rotationRepoID:   id("rotation_repository_id"),
		rotationRepoName: capText(stringValue(m["rotation_repository_name"]), 128),
		purged:           clampCount(m["purged_addresses"]),
		purgedRepoName:   capText(stringValue(m["purged_repository_name"]), 128),
		purgedRepoID:     id("purged_repository_id"),
		recycledRepoID:   id("recycled_repository_id"),
	}
}

// purgedInErrorRE reads the removal a failed batch reports in its error
// (the connector says so when the batch failed after its purge).
var purgedInErrorRE = regexp.MustCompile(`after purging (\d{1,6}) address\(es\) of the previous batch from "([^"]{1,128})"`)

func purgedInError(msg string) (int, string) {
	m := purgedInErrorRE.FindStringSubmatch(msg)
	if m == nil {
		return 0, ""
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, ""
	}
	return n, capText(m[2], 128)
}

func numericRepoID(s string) bool {
	if s == "" || len(s) > 12 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != "0"
}

// Plain reasons a batch's results are not confirmed stored. They are shown
// to the organization as the pause reason; none carries an address.
const (
	notStoredPrefix  = "Paused: the last batch was not fully saved, so nothing was removed from Tenable.sc. "
	notStoredResume  = " Check the connector's last batch, then resume rotation."
	reasonNotIngest  = "A result report of the batch failed or expired before it was saved."
	reasonOtherTool  = "A result report of the batch names another tool."
	reasonNoReport   = "The batch found hosts but no saved result report was found."
	reasonRefused    = "Some of the batch's results were refused when saved."
	reasonFewReports = "The sensor sent %d result reports for the batch; %d were saved."
	reasonFewHosts   = "The batch found %d hosts; %d were saved."
)

func notStored(reason string) string { return notStoredPrefix + reason + notStoredResume }

// batchStored checks that every result of a completed coverage batch is
// stored, before its data may be removed from Tenable.sc: every report it
// filed completed under this tool (reportsSettled already waited for them),
// as many reports as the sensor says it sent, no result refused (an asset or
// finding the organization's own scope exclusions left out is not a
// refusal), and at least as many saved assets as the hosts the batch found.
// It returns "" when stored, else the plain pause reason.
func (s *Service) batchStored(ctx context.Context, tenantID shared.ID, cmd *command.Command, settleFailure string) (string, error) {
	switch {
	case strings.Contains(settleFailure, "another tool"):
		return notStored(reasonOtherTool), nil
	case settleFailure != "":
		return notStored(reasonNotIngest), nil
	}
	if s.reports == nil {
		return "", nil
	}
	counts := parseBatchCounts(cmd)
	cov, err := s.reports.CommandCoverage(ctx, tenantID, cmd.ID)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		cov = nil
	case err != nil:
		return "", err
	}
	completed, assets, refused := 0, 0, 0
	truncated := false
	if cov != nil {
		for _, r := range cov.Reports {
			if r.State != protov2.StateCompleted {
				return notStored(reasonNotIngest), nil
			}
			completed++
			for _, o := range r.SegmentOutcomes {
				excludedAssets, excludedFindings, other := 0, 0, 0
				for _, e := range o.Errors {
					switch {
					case e.Code == protov2.CodeAssetExcluded && strings.HasPrefix(e.Pointer, "/assets/"):
						excludedAssets++
					case e.Code == protov2.CodeAssetExcluded:
						excludedFindings++
					default:
						other++
					}
				}
				bad := o.RejectedAssets + o.RejectedFindings + o.QuarantinedAssets + o.QuarantinedFindings - excludedFindings
				if o.ErrorsTruncated {
					// The errors past the cap are not listed: count only
					// what is visibly not an exclusion.
					truncated = true
					bad = other
				}
				refused += max(bad, 0)
				assets += o.AcceptedAssets + excludedAssets
			}
		}
	}
	switch {
	case refused > 0:
		return notStored(reasonRefused), nil
	case (counts.hosts > 0 || counts.open > 0) && completed == 0:
		return notStored(reasonNoReport), nil
	case counts.reports > completed:
		return notStored(fmt.Sprintf(reasonFewReports, counts.reports, completed)), nil
	case !truncated && counts.hosts > assets:
		return notStored(fmt.Sprintf(reasonFewHosts, counts.hosts, assets)), nil
	}
	return "", nil
}

// noteRotationRepositories remembers the rotation repositories a batch's
// result names (newest first, bounded).
func noteRotationRepositories(state *SyncState, counts batchCounts) {
	for _, id := range []string{counts.recycledRepoID, counts.purgedRepoID, counts.rotationRepoID} {
		if id == "" {
			continue
		}
		state.RotationRepositoryIDs = slices.DeleteFunc(state.RotationRepositoryIDs, func(s string) bool { return s == id })
		state.RotationRepositoryIDs = append([]string{id}, state.RotationRepositoryIDs...)
	}
	if len(state.RotationRepositoryIDs) > maxRotationRepositories {
		state.RotationRepositoryIDs = state.RotationRepositoryIDs[:maxRotationRepositories]
	}
}

// auditRotationRemoval records a removal the sensor reports in a batch's
// result: which repository, how many addresses, which batch. The addresses
// themselves stay in the command (never in the audit message).
func (s *Service) auditRotationRemoval(ctx context.Context, intg *integration.Integration, cmd *command.Command, counts batchCounts) {
	sent := sentPayload(cmd)
	switch {
	case counts.purged > 0:
		repo := counts.purgedRepoName
		if repo == "" {
			repo = counts.rotationRepoName
		}
		ev := auditapp.NewSuccessEvent(audit.ActionIntegrationUpdated, audit.ResourceTypeIntegration, intg.ID().String()).
			WithResourceName(intg.Name()).
			WithMessage(fmt.Sprintf("Tenable.sc license rotation removed %d IP address(es) of the previous batch from repository '%s'",
				counts.purged, repo)).
			WithMetadata("change", "coverage_rotation_removed").
			WithMetadata("repository", repo).
			WithMetadata("addresses", counts.purged).
			WithMetadata("batch_id", cmd.ID.String()).
			WithMetadata("previous_batch_id", sent.purgeFrom)
		if counts.purgedRepoID != "" {
			ev = ev.WithMetadata("repository_id", counts.purgedRepoID)
		}
		s.logAudit(ctx, systemAuditContext(intg), ev)
	case counts.recycledRepoID != "":
		s.logAudit(ctx, systemAuditContext(intg),
			auditapp.NewSuccessEvent(audit.ActionIntegrationUpdated, audit.ResourceTypeIntegration, intg.ID().String()).
				WithResourceName(intg.Name()).
				WithMessage("Tenable.sc license rotation replaced the rotation repository holding the previous batch").
				WithMetadata("change", "coverage_rotation_recycled").
				WithMetadata("repository_id", counts.recycledRepoID).
				WithMetadata("batch_id", cmd.ID.String()))
	}
}

// systemAuditContext is the audit context of an action the platform took on
// the integration's behalf (no user).
func systemAuditContext(intg *integration.Integration) *auditapp.AuditContext {
	return &auditapp.AuditContext{TenantID: intg.TenantID().String()}
}

// RotationRepositories says, for the connector command commandID, whether
// its connector rotates data out of Tenable.sc (purge or recycle) and which
// repositories it rotates. Ingest uses it so that a "fixed" row from a
// rotation repository never closes a finding: a purge may make Tenable.sc
// report a removed host's vulnerabilities as fixed. Read tenant-scoped; a
// command or integration that is not found rotates nothing.
func (s *Service) RotationRepositories(ctx context.Context, tenantID, commandID shared.ID) (bool, map[string]bool, error) {
	cmd, err := s.commands.GetByTenantAndID(ctx, tenantID, commandID)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		return false, nil, nil
	case err != nil:
		return false, nil, err
	}
	var p struct {
		IntegrationID string `json:"integration_id"`
	}
	_ = json.Unmarshal(cmd.Payload, &p) // an unreadable payload names no connector
	if p.IntegrationID == "" {
		return false, nil, nil
	}
	iid, err := shared.IDFromString(p.IntegrationID)
	if err != nil {
		return false, nil, nil //nolint:nilerr // a malformed id names no connector
	}
	intg, err := s.integrations.GetByTenantAndID(ctx, tenantID, iid)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		return false, nil, nil
	case err != nil:
		return false, nil, err
	}
	state := readState(intg)
	repos := make(map[string]bool, len(state.RotationRepositoryIDs))
	for _, id := range state.RotationRepositoryIDs {
		repos[id] = true
	}
	tc, err := scancoverage.ParseTenableConfig(intg.Config())
	if err != nil {
		// An unreadable config: the remembered repositories still count.
		return len(repos) > 0, repos, nil //nolint:nilerr // decided from the remembered repositories
	}
	// Aging scans into the coverage repository, whose data Tenable.sc
	// ages out: it is a rotation repository too (an address there is the
	// same machine as in the organization's own repositories, and a "fixed"
	// row from it proves nothing).
	if tc.Rotation == scancoverage.RotationAging {
		if id, ok, err := intValue(intg.Config()["coverage_repository_id"]); err == nil && ok && id > 0 {
			repos[strconv.Itoa(id)] = true
		}
	}
	return rotationRemoves(tc) || len(repos) > 0, repos, nil
}
