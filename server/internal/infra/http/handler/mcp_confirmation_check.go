package handler

import (
	"github.com/openctemio/openctem/server/pkg/apierror"
)

// Why a press on Confirm did nothing (docs/specs/agent-press.md).
const (
	// codeConfirmationChanged: the change is not what the person saw. The
	// details hold what differs, or the change as it is now.
	codeConfirmationChanged apierror.Code = "CONFIRMATION_CHANGED"
	// codeConfirmationRestricted: since the page opened, the campaign of one
	// of the findings was closed to AI applications.
	codeConfirmationRestricted apierror.Code = "CONFIRMATION_RESTRICTED"
	// codeConfirmationEnded: the connection has ended, or may not do this any
	// more.
	codeConfirmationEnded apierror.Code = "CONFIRMATION_ENDED"
)
