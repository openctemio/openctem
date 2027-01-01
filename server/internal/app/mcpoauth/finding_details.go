package mcpoauth

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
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
	FindingDetails bool
	// WideRead answers "Read for you"; nil when the page did not ask.
	WideRead *bool
	// Level is how much the application may do; empty when the page did not
	// offer the choice.
	Level AccessLevel
	// AskBeforeChanges: whether the person wants to be asked before each
	// change. nil means that the page did not say: the choice of their last
	// connection of this application stays.
	AskBeforeChanges *bool
	// Work is the kinds of work the person ticked. nil means that the page said
	// nothing about work: what they agreed to before stays.
	Work []aiagentwork.Kind
}

// detailsUnder is when the switch was turned on under which a person may let
// the application read the details of findings now; zero when they may not.
func (s *Service) detailsUnder(pol tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID, flow mcpoauth.Flow) time.Time {
	if pol.FindingDetails == nil || s.detailsAccess(pol, c, tenantID, flow, pol.FindingDetails.At) != DetailsAllowed {
		return time.Time{}
	}
	return pol.FindingDetails.At
}

// chosenDetails is detailsUnder for a person who asked for the details, an
// error when they cannot be given; zero for one who did not ask.
func (s *Service) chosenDetails(choice Choice, pol tenantdom.MCPSettings, req *mcpoauth.AuthRequest, tenantID shared.ID) (time.Time, error) {
	if !choice.FindingDetails {
		return time.Time{}, nil
	}
	under := s.detailsUnder(pol, req.Client, tenantID, req.Flow)
	if under.IsZero() {
		return time.Time{}, ErrDetailsNotAvailable
	}
	return under, nil
}

// detailsUnavailable says on the consent page why details cannot be ticked
// while the organization has them on; empty when they can, or when it is off.
func (s *Service) detailsUnavailable(pol tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID, flow mcpoauth.Flow) DetailsAccess {
	if pol.FindingDetails == nil {
		return ""
	}
	if a := s.detailsAccess(pol, c, tenantID, flow, pol.FindingDetails.At); a == DetailsUnverified {
		return a
	}
	return ""
}

// auditDetailsChoice records that the person let the application read details.
func (s *Service) auditDetailsChoice(ctx context.Context, choice Choice, req *mcpoauth.AuthRequest, tenantID, userID shared.ID, actor Actor) {
	if !choice.FindingDetails {
		return
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor,
		approvalMetadata(auditapp.NewSuccessEvent(auditdom.ActionMCPDetailsAllowed, auditdom.ResourceTypeMCPGrant, req.ID.String()).
			WithResourceName(req.Client.Name).
			WithMessage("Details and evidence of findings allowed for "+req.Client.Name).
			WithMetadata("client_id", req.Client.ClientID).
			WithMetadata("client_host", clientHost(req.Client)), req))
}

// detailsAccess decides from the policy as it is now. under is the switch the
// person agreed under: another one, turned on later, asks again.
//
// SECURITY: a terminal sign-in is not asked to be verified. Its application's
// name cannot be checked, so the consent page says so and shows where the
// request came from, only an application of the organization or the platform
// may use the flow, and allowing details there needs a fresh step-up.
func (s *Service) detailsAccess(pol tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID, flow mcpoauth.Flow, under time.Time) DetailsAccess {
	switch {
	case pol.FindingDetails == nil || pol.FindingDetails.At.IsZero():
		return DetailsOff
	case flow != mcpoauth.FlowDevice && !s.verifiedClient(pol, c, tenantID):
		return DetailsUnverified
	case !under.Truncate(time.Microsecond).Equal(pol.FindingDetails.At.Truncate(time.Microsecond)):
		return DetailsNotConsented
	}
	return DetailsAllowed
}

// SendsDetails reports whether the person's application (the row id of the
// client) gets the details of findings now, for a caller that has no request
// of it. It is true only when the person is connected and every live connection
// of the application may read them; which one will ask is not known. What the
// person may see is checked elsewhere.
func (s *Service) SendsDetails(ctx context.Context, tenantID, personID, clientID shared.ID) (bool, error) {
	store, err := s.connectionStore()
	if err != nil {
		return false, err
	}
	pol, err := s.policy(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("details of findings: %w", err)
	}
	list, err := store.ListConnections(ctx, tenantID, &personID, s.now())
	if err != nil {
		return false, fmt.Errorf("details of findings: %w", err)
	}
	connected := false
	for _, c := range list {
		g := c.Grant
		if g.Client.ID != clientID {
			continue
		}
		if g.Client.BlockedAt != nil || s.detailsAccess(pol, g.Client, tenantID, g.Flow, g.FindingDetails) != DetailsAllowed {
			return false, nil
		}
		connected = true
	}
	return connected, nil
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
