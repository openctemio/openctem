package mcpoauth

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// lookalikes are letters of other scripts drawn like a Latin one.
var lookalikes = map[rune]rune{ //nolint:gochecknoglobals // fixed table
	'\u0430': 'a', '\u0441': 'c', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0442': 't', '\u043c': 'm', '\u0455': 's',
	'\u0456': 'i', '\u0445': 'x', '\u0443': 'y', '\u043d': 'h', '\u043a': 'k', '\u0432': 'b',
	'\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e', '\u03c4': 't', '\u03bc': 'm', '\u03bd': 'n', '\u03b1': 'a', '\u03b9': 'i', '0': 'o',
}

// showsBlank reports a character that counts as a letter, mark or symbol but
// shows nothing (Hangul fillers, variation selectors, the empty Braille cell).
func showsBlank(r rune) bool {
	return r == '\u2800' || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// foldName reduces a name to what a reader sees: lower case, letters and
// digits only, full-width and look-alike letters as Latin ones.
func foldName(s string) string {
	var b strings.Builder
	for _, r := range norm.NFC.String(s) { // a letter and its accent in one
		if r >= 0xFF01 && r <= 0xFF5E { // full-width ASCII
			r -= 0xFEE0
		}
		if showsBlank(r) {
			continue
		}
		r = unicode.ToLower(r)
		if l, ok := lookalikes[r]; ok {
			r = l
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// reservedClientName reports whether an application's name starts with the
// product's own name, so it could pass for a part of the platform. A name
// that mentions it later ("Assistant for OpenCTEM") is fine.
func reservedClientName(name string) bool {
	n := foldName(name)
	for _, p := range []string{brand.DefaultName, brand.Name()} {
		if f := foldName(p); f != "" && strings.HasPrefix(n, f) {
			return true
		}
	}
	return false
}

// nameRefused reports whether c may not ask for access under its name. The
// organization's own registrations and publishers the platform operator
// trusts may use the product name.
func (s *Service) nameRefused(c *mcpoauth.Client) bool {
	if c.Kind == mcpoauth.ClientKindOrganization || !reservedClientName(c.Name) {
		return false
	}
	return c.Kind != mcpoauth.ClientKindMetadataDocument || !slices.Contains(s.trustedHosts, clientHost(*c))
}

// ErrNameTaken: the application carries the name of a member or an AI agent
// of the organization, so its work could pass for theirs. Only the person
// who is connecting it, a member themselves, is told.
var ErrNameTaken = fmt.Errorf("%w: this application has the name of a member or an AI agent of your organization", shared.ErrForbidden)

// refuseMemberName refuses c in an organization where a member or an AI
// agent has its name, compared as a reader sees them. The organization's own
// registrations are not concerned.
func (s *Service) refuseMemberName(ctx context.Context, c mcpoauth.Client, tenantID shared.ID) error {
	name := foldName(c.Name)
	if c.Kind == mcpoauth.ClientKindOrganization || name == "" {
		return nil
	}
	names, err := s.repo.MemberNames(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("compare the application's name: %w", err)
	}
	for _, n := range names {
		if foldName(n) == name {
			return ErrNameTaken
		}
	}
	return nil
}
