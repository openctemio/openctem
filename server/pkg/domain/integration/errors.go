package integration

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Domain errors for integration.
var (
	// Not found errors
	ErrIntegrationNotFound           = fmt.Errorf("%w: integration not found", shared.ErrNotFound)
	ErrSCMExtensionNotFound          = fmt.Errorf("%w: SCM extension not found", shared.ErrNotFound)
	ErrNotificationExtensionNotFound = fmt.Errorf("%w: notification extension not found", shared.ErrNotFound)

	// Conflict errors
	ErrIntegrationNameExists = fmt.Errorf("%w: integration name already exists", shared.ErrConflict)
	ErrIntegrationInUse      = fmt.Errorf("%w: integration is in use", shared.ErrConflict)

	// Validation errors
	ErrInvalidCategory          = fmt.Errorf("%w: invalid integration category", shared.ErrValidation)
	ErrInvalidProvider          = fmt.Errorf("%w: invalid integration provider", shared.ErrValidation)
	ErrInvalidStatus            = fmt.Errorf("%w: invalid integration status", shared.ErrValidation)
	ErrInvalidAuthType          = fmt.Errorf("%w: invalid authentication type", shared.ErrValidation)
	ErrCredentialsRequired      = fmt.Errorf("%w: credentials are required", shared.ErrValidation)
	ErrProviderCategoryMismatch = fmt.Errorf("%w: provider does not match category", shared.ErrValidation)
	// ErrProviderNotSupported is returned for a provider that is a valid,
	// recognized name but has no client behind it (see Provider.HasClient).
	// Accepting such an integration would store a row that never does anything.
	ErrProviderNotSupported = fmt.Errorf("%w: provider is not supported yet", shared.ErrValidation)

	// Connection errors
	ErrConnectionFailed = fmt.Errorf("%w: connection test failed", shared.ErrValidation)
	// ErrNoCredentials: the integration has no stored credentials.
	ErrNoCredentials = fmt.Errorf("%w: the connection has no credentials", shared.ErrValidation)
	// ErrCredentialsUnreadable: the stored credentials do not decrypt with
	// the configured key (fail closed: never sent upstream).
	ErrCredentialsUnreadable = fmt.Errorf("%w: the saved credentials cannot be read", shared.ErrValidation)
	ErrCredentialsInvalid    = fmt.Errorf("%w: credentials are invalid", shared.ErrValidation)
)

// TicketLinksError refuses deleting an integration that still owns tracker
// issue links: deleting it would delete the links (their issue keys, last
// status and tracker assignee) with it. "Disconnect and keep history" stops
// the integration and keeps them instead.
type TicketLinksError struct {
	// Links is the number of issue links the integration owns (every state:
	// an unlinked or deleted link is history too).
	Links int
}

func (e *TicketLinksError) Error() string {
	return fmt.Sprintf("integration still owns %d ticket links", e.Links)
}

// Unwrap makes the error a conflict.
func (e *TicketLinksError) Unwrap() error { return shared.ErrConflict }
