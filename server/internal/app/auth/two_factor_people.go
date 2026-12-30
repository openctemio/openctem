package auth

// Whom an organization's two-factor rule touches: the numbers shown before it
// is saved, the list of people in Members, and the refusal of an owner who
// would shut themselves out all use the decision in this file.
// docs/specs/stricter-two-factor-rule.md.

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// SetMFAPeople wires the store that lists the people a rule can cover.
func (s *AuthService) SetMFAPeople(r mfa.PeopleRepository) { s.mfaPeople = r }

// PeopleUnderRule counts the active people sec, the organization's own rule,
// covers, and names those who have to act. The count is nil when this server
// has no two-factor sign-in: the rule then refuses nobody and there is
// nothing to say.
func (s *AuthService) PeopleUnderRule(ctx context.Context, tenantID shared.ID, sec tenantdom.SecuritySettings) (*tenantdom.TwoFactorPeople, []string, error) {
	if !s.mfaEnabled() {
		return nil, nil, nil
	}
	if s.mfaPeople == nil {
		return nil, nil, errNoMFAAccess
	}
	people, err := s.mfaPeople.People(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	var (
		n     tenantdom.TwoFactorPeople
		toDo  []string
		homes = map[homeSignIn]string{}
	)
	for _, p := range people {
		if !sec.RequiresMFAByOrganization(p.Role, p.AboveMember) {
			continue
		}
		n.Covered++
		way := s.wayOf(ctx, tenantID, p, sec, homes)
		switch {
		case !proofMeets(way.proof, false, sec):
			n.ToDo++
			toDo = append(toDo, p.UserID.String())
			if way.elsewhere {
				n.Cannot++
			}
		case way.ownProvider:
			n.ByProvider++
		default:
			n.SetUp++
		}
	}
	return &n, toDo, nil
}

// signInWay is how a person's usual sign-in counts for the organization.
type signInWay struct {
	// proof is what it proves (mfa.Proof…).
	proof string
	// ownProvider: it is at the organization's own identity provider.
	ownProvider bool
	// elsewhere: the account signs in only at another organization's
	// provider, so its owner cannot set up our second factor.
	elsewhere bool
}

type homeSignIn struct {
	home     shared.ID
	domain   string
	evidence bool
}

// wayOf judges a person by the rules of SessionProof, from the account
// instead of a session: the person's next session is not known. Somebody who
// has a password or a social sign-in and also uses the provider is judged by
// the password or social sign-in, which works without the provider. While the
// organization requires single sign-on a password does not open it, so the
// last single sign-on decides.
func (s *AuthService) wayOf(ctx context.Context, tenantID shared.ID, p mfa.Person, sec tenantdom.SecuritySettings, homes map[homeSignIn]string) signInWay {
	company := companyAccount(p.HasPassword, userdom.AuthProvider(p.Provider))
	lastIsOwn := p.SignedInAt.Equals(tenantID) && !p.SignedInAt.IsZero()
	if !company && (!lastIsOwn || (!sec.SSOEnforced && p.HasPassword)) {
		if p.Enrolled {
			return signInWay{proof: mfa.ProofFactor}
		}
		return signInWay{proof: mfa.ProofNone}
	}
	if lastIsOwn {
		if p.Evidence {
			return signInWay{proof: mfa.ProofFactor, ownProvider: true}
		}
		return signInWay{proof: mfa.ProofProvider, ownProvider: true}
	}
	at := p.SignedInAt
	if at.IsZero() {
		at = p.HomeTenantID
	}
	if at.IsZero() {
		// Nothing says which provider: the account came in through this
		// organization's, as proofMeets takes it for a connection.
		return signInWay{proof: mfa.ProofProvider, ownProvider: true}
	}
	if !at.Equals(p.HomeTenantID) {
		return signInWay{proof: mfa.ProofNone, elsewhere: true}
	}
	key := homeSignIn{home: at, domain: p.HomeDomain, evidence: p.Evidence}
	proof, known := homes[key]
	if !known {
		proof = mfa.ProofNone
		if fed, proved := s.homeAssurance(ctx, tenantID, at, p.HomeDomain, p.Evidence); fed && proved {
			proof = mfa.ProofFactor
		}
		homes[key] = proof
	}
	return signInWay{proof: proof, elsewhere: true}
}

// RuleRefusesSession reports whether sec, the organization's own rule, would
// refuse the session at its next request. A caller without a session of this
// platform is not refused: their provider owns the second factor.
func (s *AuthService) RuleRefusesSession(ctx context.Context, sessionID string, tenantID shared.ID, sec tenantdom.SecuritySettings) (bool, error) {
	if !s.mfaEnabled() || sessionID == "" {
		return false, nil
	}
	sid, err := shared.IDFromString(sessionID)
	if err != nil {
		return false, fmt.Errorf("session for the two-factor rule: %w", err)
	}
	sess, err := s.sessionRepo.GetByID(ctx, sid)
	if err != nil {
		return false, fmt.Errorf("load session for the two-factor rule: %w", err)
	}
	req, err := s.mfaRequirementFor(ctx, sess.UserID(), tenantID, sec)
	if err != nil {
		return false, err
	}
	if !req.ByOrganization {
		return false, nil
	}
	proof, err := s.SessionProof(ctx, sess.UserID(), tenantID, sessionID)
	if err != nil {
		return false, err
	}
	return !proofMeets(proof, false, sec), nil
}
