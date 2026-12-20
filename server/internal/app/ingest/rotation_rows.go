package ingest

// License rotation backstop (docs/architecture/tenable-sc-connector.md,
// "License rotation"): a Tenable.sc connector that rotates scan batches
// through a license removes each batch's hosts from one dedicated rotation
// repository. Tenable.sc may then report those hosts' vulnerabilities as
// fixed, which says nothing about the hosts themselves. The connector does
// not report such rows; this check makes sure one that does never resolves
// a finding: a mitigated row from a rotation repository is dropped, and
// while the connector rotates but its rotation repositories are not known
// yet, every mitigated row of its commands is dropped (fail closed). A
// finding of a rotated-out host closes only through a later batch that
// scanned the host and no longer reports the vulnerability.

import (
	"context"
	"fmt"
	"strings"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// RotationRepositoryReader is implemented by the Tenable.sc connector
// service: for a connector command, whether its connector rotates data out
// of the source and the repositories it rotates. Read tenant-scoped.
type RotationRepositoryReader interface {
	RotationRepositories(ctx context.Context, tenantID, commandID shared.ID) (bool, map[string]bool, error)
}

// SetRotationRepositoryReader wires the license rotation backstop.
func (s *Service) SetRotationRepositoryReader(r RotationRepositoryReader) {
	s.findingProcessor.rotationRepos = r
}

// sourceRepositoryProperty is the property a Tenable.sc connector sets on
// a finding (newer releases) and on its asset with the repository id.
const sourceRepositoryProperty = "tenable_repository_id"

// sourceRepositoryLookup returns a function giving the source repository
// of a report finding: the finding's own property, else its asset's.
func sourceRepositoryLookup(report *ctis.Report) func(f *ctis.Finding) string {
	var byRef map[string]string
	return func(f *ctis.Finding) string {
		if f == nil {
			return ""
		}
		if v := repositoryValue(f.Properties[sourceRepositoryProperty]); v != "" {
			return v
		}
		if report == nil || f.AssetRef == "" {
			return ""
		}
		if byRef == nil {
			byRef = make(map[string]string, len(report.Assets))
			for i := range report.Assets {
				a := &report.Assets[i]
				if v := repositoryValue(a.Properties[sourceRepositoryProperty]); v != "" {
					byRef[a.ID] = v
				}
			}
		}
		return byRef[f.AssetRef]
	}
}

func repositoryValue(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t > 0 && t == float64(int64(t)) {
			return fmt.Sprint(int64(t))
		}
	case int:
		if t > 0 {
			return fmt.Sprint(t)
		}
	case int64:
		if t > 0 {
			return fmt.Sprint(t)
		}
	}
	return ""
}

// withoutRotationRows drops the mitigations that came from a rotation
// repository of the command's connector. A read failure drops them all.
func (p *FindingProcessor) withoutRotationRows(ctx context.Context, tenantID shared.ID, scope *alterScope,
	items []vulnerability.SourceMitigation, output *Output) []vulnerability.SourceMitigation {
	if p.rotationRepos == nil || scope == nil || scope.commandID == nil {
		return items
	}
	active, repos, err := p.rotationRepos.RotationRepositories(ctx, tenantID, *scope.commandID)
	if err != nil {
		p.logger.Warn("license rotation repositories unavailable: no mitigated row resolves a finding",
			"tenant_id", tenantID.String(), "error", err)
		output.FindingsSourceRotationSkipped += len(items)
		return nil
	}
	if !active {
		return items
	}
	kept := items[:0:0]
	for _, it := range items {
		if len(repos) == 0 || it.Repository == "" || repos[it.Repository] {
			continue
		}
		kept = append(kept, it)
	}
	if skipped := len(items) - len(kept); skipped > 0 {
		output.FindingsSourceRotationSkipped += skipped
		p.logger.Info("mitigated rows from a license rotation repository resolve nothing",
			"tenant_id", tenantID.String(), "rows", skipped)
	}
	return kept
}
