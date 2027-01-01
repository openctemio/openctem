package ownersso

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// The turn-on transaction holds a database connection and the organization's
// row. Who a connection would let in is read through the pool, so reading it
// there would wait for a second connection, and enough turn-ons at once would
// wait for each other. It is asked right before the transaction instead, and
// inside it only those answers are given: a question about other values than
// the ones asked about means something changed, and refuses with
// ssodraft.ErrChanged.

// answeredAhead returns turnOn with every admissions question answered.
func (s *Service) answeredAhead(ctx context.Context, turnOn ssodraft.TurnOn) (ssodraft.TurnOn, error) {
	facts, err := s.d.TurnOns.Facts(ctx, turnOn.TenantID, turnOn.DraftID)
	if err != nil {
		return turnOn, err
	}
	ahead := &answers{from: s.d.Admissions, given: map[string]answer{}}
	asking := s.asking(turnOn, ahead)
	if _, err := asking.Check(ctx, facts); err != nil {
		return turnOn, err
	}
	ahead.from = nil
	review := asking.Review
	// The room for one more connection was looked up for this many.
	asking.Review = func(ctx context.Context, f *ssodraft.Facts) (ssodraft.Review, error) {
		if f.Connections != facts.Connections {
			return ssodraft.Review{}, ssodraft.ErrChanged
		}
		return review(ctx, f)
	}
	return asking, nil
}

// answers records what from answers, and once from is nil repeats it.
type answers struct {
	from  Admissions
	given map[string]answer
}

type answer struct {
	domains []string
	role    string
	same    bool
	err     error
}

func (a *answers) get(question string, ask func(Admissions) answer) answer {
	if a.from == nil {
		out, ok := a.given[question]
		if !ok {
			out.err = ssodraft.ErrChanged
		}
		return out
	}
	out := ask(a.from)
	a.given[question] = out
	return out
}

// connection is every value of a replaced connection, so a question about a
// changed one is another question.
func connection(r *ssodraft.Replaced) string {
	if r == nil {
		return "none"
	}
	return fmt.Sprintf("%s %q %q %q %v %q %v",
		r.ID, r.ClientID, r.DirectoryID, r.Domains, r.AutoProvision, r.Role, r.On)
}

func (a *answers) NewPeople(ctx context.Context, tenantID shared.ID, replaced *ssodraft.Replaced, workspaceDomain string) ([]string, string, error) {
	out := a.get(fmt.Sprintf("new %s %q %s", tenantID, workspaceDomain, connection(replaced)), func(from Admissions) answer {
		domains, role, err := from.NewPeople(ctx, tenantID, replaced, workspaceDomain)
		return answer{domains: domains, role: role, err: err}
	})
	return slices.Clone(out.domains), out.role, out.err
}

func (a *answers) SameWorkspace(ctx context.Context, tenantID shared.ID, replaced *ssodraft.Replaced, workspaceDomain string) (bool, error) {
	out := a.get(fmt.Sprintf("same %s %q %s", tenantID, workspaceDomain, connection(replaced)), func(from Admissions) answer {
		same, err := from.SameWorkspace(ctx, tenantID, replaced, workspaceDomain)
		return answer{same: same, err: err}
	})
	return out.same, out.err
}

func (a *answers) RoomForConnection(ctx context.Context, tenantID shared.ID) error {
	return a.get(fmt.Sprintf("room %s", tenantID), func(from Admissions) answer {
		return answer{err: from.RoomForConnection(ctx, tenantID)}
	}).err
}
