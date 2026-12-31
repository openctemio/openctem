package mcpoauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Which connections may be given work (docs/specs/agent-work.md). This service
// knows the sign-ins and the organization's policy; the agreements are kept by
// the work service.

// WorkAgreements is what a person agreed to with an application
// (*aiagentwork.Service).
type WorkAgreements interface {
	Agreement(ctx context.Context, tenantID, userID, client shared.ID) (aiagentwork.Connection, error)
	Agree(ctx context.Context, tenantID, userID, client shared.ID, clientName string, kinds []aiagentwork.Kind, actor Actor) error
}

// SetWork lets the consent page ask about work. Without it no connection takes
// any.
func (s *Service) SetWork(w WorkAgreements) { s.work = w }

// Why an application is given no work, whatever its person agreed to.
const (
	WorkOffApplication = "application_off"
	WorkOffUnverified  = "unverified_off"
	WorkOffScope       = "scope_not_allowed"
)

// WorkAIAgent is an application a person connected.
type WorkAIAgent struct {
	Client      mcpoauth.Client
	Host        string
	Verified    bool
	ConnectedAt time.Time
	ExpiresAt   time.Time
	// FullData: every sign-in of it reads all data its person may read.
	FullData bool
	// Off is why it is given no work, or "".
	Off string
}

// workOff is why the policy gives an application no work, or "".
func (s *Service) workOff(p tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID) string {
	switch {
	case c.BlockedAt != nil:
		return BlockedClientNotFound
	case s.blockedReason(p, c, tenantID) != "":
		return s.blockedReason(p, c, tenantID)
	case slices.Contains(p.NoWorkClients, c.ID.String()):
		return WorkOffApplication
	case p.NoWorkUnverified && !s.verifiedClient(p, c, tenantID):
		return WorkOffUnverified
	case !allowsScope(p, mcpoauth.ScopeWorkTake):
		return WorkOffScope
	}
	return ""
}

// WorkOff is why the organization gives the application no work, or "".
func (s *Service) WorkOff(ctx context.Context, tenantID shared.ID, c mcpoauth.Client) (string, error) {
	pol, err := s.policy(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("read mcp policy: %w", err)
	}
	return s.workOff(pol, c, tenantID), nil
}

var errNoAIAccess = errors.New("the list of who can use AI is not wired")

// MayHaveWorkTaken reports whether the person holds, right now, what an agent
// needs to work for them: everything giving it work needs, a place on the list of
// who can use AI first. SECURITY: owners and administrators pass the permissions,
// not the list. A list that is missing or cannot be read is an error: never a
// yes, and no reason to end what is held.
func (s *Service) MayHaveWorkTaken(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	if s.aiAccess == nil {
		return false, errNoAIAccess
	}
	level, err := s.aiAccess.LevelOf(ctx, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("read who can use AI: %w", err)
	}
	if !level.Covers(aiaccess.Use) {
		return false, nil
	}
	all, held, err := s.permissions.HeldPermissions(ctx, tenantID, userID)
	if err != nil {
		return false, fmt.Errorf("read permissions: %w", err)
	}
	for _, p := range []permission.Permission{permission.FindingsRead, permission.AITriageTrigger, permission.AIWorkTake} {
		if !all && !slices.Contains(held, string(p)) {
			return false, nil
		}
	}
	return true, nil
}

// WorkAIAgents lists the applications the person has connected in the
// organization, the newest connection first. Several sign-ins of one
// application are one agent.
func (s *Service) WorkAIAgents(ctx context.Context, tenantID, userID shared.ID) ([]WorkAIAgent, error) {
	store, err := s.connectionStore()
	if err != nil {
		return nil, err
	}
	pol, err := s.policy(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read mcp policy: %w", err)
	}
	list, err := store.ListConnections(ctx, tenantID, &userID, s.now())
	if err != nil {
		return nil, err
	}
	out := []WorkAIAgent{}
	at := map[shared.ID]int{}
	for _, c := range list {
		g := c.Grant
		if g.Client.BlockedAt != nil {
			continue
		}
		if i, ok := at[g.Client.ID]; ok {
			a := &out[i]
			a.FullData = a.FullData && g.ReadsAsPerson()
			if g.ExpiresAt.After(a.ExpiresAt) {
				a.ExpiresAt = g.ExpiresAt
			}
			continue
		}
		at[g.Client.ID] = len(out)
		out = append(out, WorkAIAgent{Client: g.Client, Host: clientHost(g.Client), Verified: s.verifiedClient(pol, g.Client, tenantID),
			ConnectedAt: g.CreatedAt, ExpiresAt: g.ExpiresAt, FullData: g.ReadsAsPerson(), Off: s.workOff(pol, g.Client, tenantID)})
	}
	return out, nil
}

// mayTakeWork reports whether a connection of this person could take work at
// all: the policy allows it, and the person holds the permission.
func (s *Service) mayTakeWork(pol tenantdom.MCPSettings, c mcpoauth.Client, tenantID shared.ID, all bool, held []string) bool {
	return s.work != nil && s.workOff(pol, c, tenantID) == "" && (all || slices.Contains(held, string(permission.AIWorkTake)))
}

// consentWork fills the part of the consent page about work.
func (s *Service) consentWork(ctx context.Context, view *ConsentView, pol tenantdom.MCPSettings, c mcpoauth.Client, userID, tenantID shared.ID, all bool, held []string) error {
	if !s.mayTakeWork(pol, c, tenantID, all, held) {
		return nil
	}
	w, err := s.work.Agreement(ctx, tenantID, userID, c.ID)
	if err != nil {
		return fmt.Errorf("read the agreement about work: %w", err)
	}
	view.Work = &w
	return nil
}

// approvedWork reports whether the approved connection takes work.
func (s *Service) approvedWork(ctx context.Context, pol tenantdom.MCPSettings, c mcpoauth.Client, userID, tenantID shared.ID, ticked []aiagentwork.Kind, all bool, held []string) (bool, error) {
	if !s.mayTakeWork(pol, c, tenantID, all, held) {
		if len(ticked) > 0 {
			return false, aiagentwork.ErrOff
		}
		return false, nil
	}
	if ticked != nil {
		return len(ticked) > 0, nil
	}
	w, err := s.work.Agreement(ctx, tenantID, userID, c.ID)
	if err != nil {
		return false, fmt.Errorf("read the agreement about work: %w", err)
	}
	return len(w.Agreed) > 0, nil
}
