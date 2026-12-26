package mcpoauth

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// DetailsAccess says whether a connection may read the details of findings.
// The zero value is no.
type DetailsAccess string

const (
	// DetailsAllowed: the organization, the person and the application's
	// verification all allow it now.
	DetailsAllowed DetailsAccess = "allowed"
	// DetailsOff: the organization's switch is off, or could not be read.
	DetailsOff DetailsAccess = "off"
	// DetailsNotConsented: the person did not allow it since the switch was
	// last turned on.
	DetailsNotConsented DetailsAccess = "not_consented"
	// DetailsUnverified: the application is not verified.
	DetailsUnverified DetailsAccess = "unverified_application"
)

// ErrDetailsNotAvailable means the person asked to let the application read
// the details of findings while that cannot be given.
var ErrDetailsNotAvailable = fmt.Errorf("%w: details of findings cannot be given to this application now", shared.ErrForbidden)

// Choice is what the person chose on the consent page beyond the scopes.
type Choice struct {
	FullData       bool
	FindingDetails bool
}

// detailsUnder is when the switch was turned on under which a person may let
// the application read the details of findings now; zero when they may not.
func (s *Service) detailsUnder(pol tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID, flow mcpoauth.Flow) time.Time {
	if pol.FindingDetails == nil || s.detailsAccess(pol, c, tenantID, flow, pol.FindingDetails.At) != DetailsAllowed {
		return time.Time{}
	}
	return pol.FindingDetails.At
}

// detailsAccess decides from the policy as it is now. under is the switch the
// person agreed under: another one, turned on later, asks again. A terminal
// says itself what it is, so it is never verified.
func (s *Service) detailsAccess(pol tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID, flow mcpoauth.Flow, under time.Time) DetailsAccess {
	switch {
	case pol.FindingDetails == nil || pol.FindingDetails.At.IsZero():
		return DetailsOff
	case flow == mcpoauth.FlowDevice || !s.verifiedClient(pol, c, tenantID):
		return DetailsUnverified
	case !under.Truncate(time.Microsecond).Equal(pol.FindingDetails.At.Truncate(time.Microsecond)):
		return DetailsNotConsented
	}
	return DetailsAllowed
}

// StopDetails takes the details of findings from a connection; it stays
// connected. A person may change only their own (asAdmin false); an
// organization administrator any in the organization. Another person's
// connection, or another organization's, is not found.
func (s *Service) StopDetails(ctx context.Context, tenantID, grantID, actorID shared.ID, asAdmin bool, actor Actor) error {
	store, err := s.connectionStore()
	if err != nil {
		return err
	}
	g, err := store.GetGrant(ctx, tenantID, grantID)
	if err != nil {
		return err
	}
	if !asAdmin && g.UserID != actorID {
		return mcpoauth.ErrNotFound
	}
	changed, err := s.repo.StopGrantDetails(ctx, tenantID, g.ID)
	if err != nil {
		return fmt.Errorf("stop details of a connection: %w", err)
	}
	if !changed {
		return nil
	}
	s.logAudit(ctx, tenantID.String(), actorID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPDetailsRemoved, auditdom.ResourceTypeMCPGrant, g.ID.String()).
			WithResourceName(g.Client.Name).
			WithMessage("MCP connection to "+g.Client.Name+" no longer reads details of findings").
			WithMetadata("client_id", g.Client.ClientID).
			WithMetadata("user_id", g.UserID.String()))
	return nil
}
