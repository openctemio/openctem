package ingest

// Screen of stored findings (docs/architecture/held-findings.md, "Stored
// findings"). The match screen runs when a finding is built, so a finding
// stored before a rule existed was never screened. This sweep screens the
// open, unchecked ones from their stored evidence and holds those whose every
// stored HTTP answer is a refusal or an edge page. It only adds a hold.

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// storedScreenBatch is how many findings one query of the sweep reads.
const storedScreenBatch = 200

// storedScreenReasons are the reasons stored evidence can prove.
var storedScreenReasons = []string{
	vulnerability.HoldEdgeBlockPage, vulnerability.HoldThrottledResponse, vulnerability.HoldRefusedResponse,
}

// StoredScreenRepository reads and holds the findings of one organization.
type StoredScreenRepository interface {
	// ScreenCandidates returns, by id after `after`, open findings no one
	// has confirmed, never checked and never held by the sweep.
	ScreenCandidates(ctx context.Context, tenantID, after shared.ID, limit int) ([]vulnerability.ScreenCandidate, error)
	// HoldScreened holds one finding and writes its timeline row; false
	// when it no longer qualifies.
	HoldScreened(ctx context.Context, tenantID, findingID shared.ID, reasons []string) (bool, error)
}

// ActiveTenantLister lists the organizations the sweep visits.
type ActiveTenantLister interface {
	ListActiveTenantIDs(ctx context.Context) ([]shared.ID, error)
}

// StoredScreen is the sweep.
type StoredScreen struct {
	repo    StoredScreenRepository
	tenants ActiveTenantLister
	logger  *logger.Logger
}

// NewStoredScreen builds the sweep.
func NewStoredScreen(repo StoredScreenRepository, tenants ActiveTenantLister, log *logger.Logger) *StoredScreen {
	return &StoredScreen{repo: repo, tenants: tenants, logger: log}
}

// Sweep screens every organization and returns how many findings it held. A
// second run holds nothing more.
func (s *StoredScreen) Sweep(ctx context.Context) (int, error) {
	tenantIDs, err := s.tenants.ListActiveTenantIDs(ctx)
	if err != nil {
		return 0, fmt.Errorf("list organizations: %w", err)
	}
	total := 0
	for _, tenantID := range tenantIDs {
		n, err := s.sweepTenant(ctx, tenantID)
		total += n
		if err != nil {
			if ctx.Err() != nil {
				return total, ctx.Err()
			}
			s.logger.Error("screen of stored findings failed", "tenant_id", tenantID.String(), "error", err)
		}
	}
	return total, nil
}

func (s *StoredScreen) sweepTenant(ctx context.Context, tenantID shared.ID) (int, error) {
	held := 0
	var after shared.ID
	for {
		batch, err := s.repo.ScreenCandidates(ctx, tenantID, after, storedScreenBatch)
		if err != nil {
			return held, err
		}
		for _, c := range batch {
			after = c.ID
			reasons := screenStored(c)
			if len(reasons) == 0 {
				continue
			}
			ok, err := s.repo.HoldScreened(ctx, tenantID, c.ID, reasons)
			if err != nil {
				return held, err
			}
			if ok {
				held++
			}
		}
		if len(batch) < storedScreenBatch {
			return held, nil
		}
	}
}

// screenStored returns the hold reasons of a stored finding: nil unless
// every stored HTTP answer gives one. One clean answer keeps the finding as
// it is.
func screenStored(c vulnerability.ScreenCandidate) []string {
	f := ctis.Finding{Severity: ctis.Severity(c.Severity), Tags: c.Tags}
	if c.CVEID != "" {
		f.Vulnerability = &ctis.VulnerabilityDetails{IDs: []ctis.VulnerabilityID{{Type: ctis.VulnerabilityIDCVE, ID: c.CVEID}}}
	}
	var out []string
	for _, raw := range c.Evidence {
		it, ok := evidence.Decode(raw)
		if !ok || it.HTTP == nil || it.HTTP.Response == nil {
			continue
		}
		r := it.HTTP.Response
		resp := &ctis.EvidenceResponse{Status: r.Status, Body: r.Body, BodyEncoding: r.BodyEncoding}
		for _, h := range r.Headers {
			resp.Headers = append(resp.Headers, ctis.EvidenceHeader{Name: h.Name, Value: h.Value})
		}
		f.EvidenceItems = []ctis.EvidenceItem{{Kind: it.Kind, HTTP: &ctis.EvidenceHTTP{Response: resp}}}
		proven := false
		for _, reason := range screenMatch(nil, &f).Reasons {
			if !slices.Contains(storedScreenReasons, reason) {
				continue
			}
			proven = true
			if !slices.Contains(out, reason) {
				out = append(out, reason)
			}
		}
		if !proven {
			return nil
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		return slices.Index(vulnerability.HoldReasons, a) - slices.Index(vulnerability.HoldReasons, b)
	})
	return out
}
