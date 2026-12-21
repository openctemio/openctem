package apikey

// Import-only API keys (issue #4899): a service account's key that may only
// send finding uploads and read their result. The API-key middleware holds
// the route allow-list; this file decides who may mint one and with which
// limits.

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DefaultImportRateLimit is the requests-per-hour budget of a new import
// key when none is given: an upload and the reads of its result.
const DefaultImportRateLimit = 300

// MaxImportRateLimit is the most requests per hour an import key may be
// given.
const MaxImportRateLimit = 3600

// ImportGroupChecker reports whether groupID is an asset group of tenantID.
type ImportGroupChecker func(ctx context.Context, tenantID, groupID shared.ID) (bool, error)

// SetImportGroupChecker wires the asset group lookup for import key limits.
// Without it a key limited to a group is refused (fail closed).
func (s *Service) SetImportGroupChecker(c ImportGroupChecker) { s.importGroups = c }

// Errors of minting an import key.
var (
	ErrImportKeyServiceAccount = fmt.Errorf("%w: only a service account's key can be import only", shared.ErrValidation)
	ErrImportKeyAdmin          = fmt.Errorf("%w: only an owner or administrator can create an import-only key", shared.ErrForbidden)
	ErrImportKeyScopes         = fmt.Errorf("%w: an import-only key has fixed rights; send no scopes", shared.ErrValidation)
	ErrImportKeyLimits         = fmt.Errorf("%w: an asset group or format limit needs access \"import\"", shared.ErrValidation)
	ErrImportKeyFormat         = fmt.Errorf("%w: import_format must be a format name (for example ctis or sarif) or mapping:<name>", shared.ErrValidation)
	ErrImportKeyGroup          = fmt.Errorf("%w: asset group not found", shared.ErrValidation)
	ErrImportKeyRole           = fmt.Errorf("%w: the service account cannot import findings: give it a role with Update findings, Manage assets, Import assets and View findings", shared.ErrValidation)
)

// importFormatRe is a ctis format name or a saved mapping reference
// (mapping:<name>, without a version: the key follows the mapping's
// current version, as the upload route does).
var importFormatRe = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9_.-]{0,63}|mapping:[A-Za-z0-9][A-Za-z0-9_.-]{0,127})$`)

// ValidImportFormat reports whether f has the shape of an import format
// limit. The handler additionally checks a non-mapping name against the
// importer's formats.
func ValidImportFormat(f string) bool { return importFormatRe.MatchString(f) }

// checkImportAccess validates the import fields of a new key. It returns
// whether the key is an import key and its asset group limit.
func (s *Service) checkImportAccess(ctx context.Context, tenantID shared.ID, in *CreateInput) (bool, *shared.ID, error) {
	if in.Access != string(apikeydom.AccessImport) {
		if in.Access != "" && in.Access != string(apikeydom.AccessRead) {
			return false, nil, fmt.Errorf("%w: access must be read or import", shared.ErrValidation)
		}
		if in.ImportAssetGroupID != "" || in.ImportFormat != "" {
			return false, nil, ErrImportKeyLimits
		}
		return false, nil, nil
	}
	if !in.ForServiceAccount || in.UserID == "" {
		return false, nil, ErrImportKeyServiceAccount
	}
	if !in.CallerIsAdmin {
		return false, nil, ErrImportKeyAdmin
	}
	if len(in.Scopes) > 0 {
		return false, nil, ErrImportKeyScopes
	}
	if in.ImportFormat != "" && !ValidImportFormat(in.ImportFormat) {
		return false, nil, ErrImportKeyFormat
	}
	// Nobody mints a key carrying a right they do not hold (an administrator
	// holds them all; kept for internal callers that pass CallerHolds).
	for _, sc := range apikeydom.ImportScopes() {
		if in.CallerHolds != nil && !in.CallerHolds(sc) {
			return false, nil, fmt.Errorf("%w: %w: scope %q is not held by the caller", shared.ErrForbidden, ErrScopeNotHeld, sc)
		}
	}
	accountID, err := shared.IDFromString(in.UserID)
	if err != nil {
		return false, nil, fmt.Errorf("%w: invalid user ID", shared.ErrValidation)
	}
	// The key carries only what the account holds when it is used; refuse a
	// key that could never import rather than mint dead weight.
	if s.holder != nil {
		all, held, err := s.holder.HeldPermissions(ctx, tenantID, accountID)
		if err != nil {
			return false, nil, fmt.Errorf("read the service account's permissions: %w", err)
		}
		if !all && !holdsAll(held, apikeydom.ImportScopes()) {
			return false, nil, ErrImportKeyRole
		}
	}
	var group *shared.ID
	if in.ImportAssetGroupID != "" {
		gid, err := shared.IDFromString(in.ImportAssetGroupID)
		if err != nil {
			return false, nil, ErrImportKeyGroup
		}
		if s.importGroups == nil {
			return false, nil, errors.New("asset group limits are not available")
		}
		ok, err := s.importGroups(ctx, tenantID, gid)
		if err != nil {
			return false, nil, fmt.Errorf("read the asset group: %w", err)
		}
		if !ok {
			// Another organization's group reads as not found.
			return false, nil, ErrImportKeyGroup
		}
		group = &gid
	}
	return true, group, nil
}

func holdsAll(held, want []string) bool {
	set := make(map[string]struct{}, len(held))
	for _, p := range held {
		set[p] = struct{}{}
	}
	for _, w := range want {
		if _, ok := set[w]; !ok {
			return false
		}
	}
	return true
}

// importEffective narrows an import key's permissions to ImportScopes,
// whatever its stored scopes say.
func importEffective(perms []string) []string {
	allowed := apikeydom.ImportScopes()
	out := make([]string, 0, len(allowed))
	for _, p := range perms {
		for _, a := range allowed {
			if p == a {
				out = append(out, p)
				break
			}
		}
	}
	return out
}
