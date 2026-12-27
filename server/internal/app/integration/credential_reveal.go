package integration

// Showing one stored value of a leaked account. The page never holds a value:
// it asks for a single one, and this is the only way to it.

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// One person shows at most MaxRevealsPerPerson values in RevealWindow, in all
// organizations together. Handling a leak takes one or two; more is copying
// the list out.
const (
	MaxRevealsPerPerson = 20
	RevealWindow        = 10 * time.Minute
)

// ErrNoSecret is returned by RevealSecret when the credential has no stored
// secret value, or no such field.
var ErrNoSecret = fmt.Errorf("%w: credential has no stored secret", shared.ErrNotFound)

// RevealSecret returns one stored value of one leaked credential in the
// tenant: its secret (field "") or one of its sealed extra fields. Callers
// must gate it on findings:credentials:reveal and audit it.
func (s *CredentialImportService) RevealSecret(ctx context.Context, tenantID, id, field string) (string, error) {
	parsedID, err := shared.IDFromString(id)
	if err != nil {
		return "", fmt.Errorf("%w: invalid credential ID", shared.ErrValidation)
	}
	parsedTenant, err := shared.IDFromString(tenantID)
	if err != nil {
		return "", fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	event, err := s.exposureRepo.GetByTenantAndID(ctx, parsedTenant, parsedID)
	if err != nil {
		return "", err
	}
	if event == nil || event.TenantID() != parsedTenant || event.EventType() != exposure.EventTypeCredentialLeaked {
		return "", exposure.NewExposureEventNotFoundError(id)
	}
	if err := s.assertInScope(ctx, event); err != nil {
		return "", exposure.NewExposureEventNotFoundError(id)
	}
	if field != "" {
		return s.revealExtra(event.Details(), field)
	}
	secret, ok, err := s.secrets.Open(event.Details())
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNoSecret
	}
	return secret, nil
}

func (s *CredentialImportService) revealExtra(details map[string]any, field string) (string, error) {
	extra, err := s.secrets.OpenExtra(details)
	if err != nil {
		return "", err
	}
	v, ok := extra[field]
	if !ok {
		return "", ErrNoSecret
	}
	if text, isText := v.(string); isText {
		return text, nil
	}
	return fmt.Sprint(v), nil
}

// hiddenFields names the extra fields whose value the eye can open: sealed
// ones, not those whose value was not kept.
func hiddenFields(details map[string]any) []string {
	if ct, _ := details[credential.DetailExtraCiphertext].(string); ct == "" {
		return nil
	}
	var out []string
	switch names := details[credential.DetailExtraNames].(type) {
	case []string:
		out = slices.Clone(names)
	case []any:
		for _, n := range names {
			if s, ok := n.(string); ok {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}
