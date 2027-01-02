package finding

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A fix report never confirms a finding: one that is still new waits for
// somebody who may confirm it (docs/specs/reviewer-and-fixer.md). The
// answer says who that can be.
const (
	// BulkWaitsForConfirmation is the row code of a finding left new.
	BulkWaitsForConfirmation = "waits_confirmation"

	maxConfirmerCandidates = 30
	maxConfirmerNames      = 3
	confirmerSampleSize    = 3
)

// ConfirmerNames returns the display names of up to three people who may
// confirm the waiting findings: they hold findings:status and may open them
// (checked on the first few), the reviewers of those findings first. Empty
// when it cannot be read.
func (s *VulnerabilityService) ConfirmerNames(ctx context.Context, tenantID shared.ID, waiting []*vulnerability.Finding) []string {
	reader, ok := s.findingRepo.(vulnerability.ConfirmerReader)
	if !ok || len(waiting) == 0 {
		return nil
	}
	sample := waiting[:min(len(waiting), confirmerSampleSize)]
	var reviewers []shared.ID
	if people, ok := s.findingRepo.(reviewerRepo); ok {
		ids := make([]shared.ID, len(sample))
		for i, f := range sample {
			ids[i] = f.ID()
		}
		read, err := people.FindingPeople(ctx, tenantID, ids)
		if err != nil {
			s.logger.Warn("failed to read the reviewers of waiting findings", "error", err)
		}
		for _, p := range read {
			if p.Reviewer != nil {
				reviewers = append(reviewers, p.Reviewer.UserID)
			}
		}
	}
	candidates, err := reader.ConfirmerCandidates(ctx, tenantID, reviewers, maxConfirmerCandidates)
	if err != nil {
		s.logger.Warn("failed to read who may confirm", "error", err)
		return nil
	}
	var names []string
candidates:
	for _, c := range candidates {
		for _, f := range sample {
			may, err := s.userMayReadFinding(ctx, f, c.ID)
			if err != nil || !may {
				continue candidates
			}
		}
		if names = append(names, vulnerability.ShownPersonName(c.Name)); len(names) == maxConfirmerNames {
			break
		}
	}
	return names
}
