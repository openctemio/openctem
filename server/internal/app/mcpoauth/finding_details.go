package mcpoauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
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

// ApproveChoice is ApproveAccess with every choice of the consent page.
func (s *Service) ApproveChoice(ctx context.Context, requestID, userID, tenantID shared.ID, c Choice, actor Actor) (string, error) {
	if c.FindingDetails {
		return "", errors.New("not built")
	}
	return s.ApproveAccess(ctx, requestID, userID, tenantID, c.FullData, actor)
}
