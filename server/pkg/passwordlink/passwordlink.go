// Package passwordlink builds the one-time links a person chooses a password
// with (docs/specs/sign-in-with-the-right-password.md).
//
// The token and the account's address travel in the fragment, which a browser
// never sends to a server: neither lands in access logs or a Referer. The
// page needs the address so the password manager stores the new password under
// the right account; it never asks the API for it.
package passwordlink

import (
	"net/url"
	"strings"
)

const (
	resetPage = "/reset-password"
	setupPage = "/set-password"
)

// Reset is the link that replaces a password.
func Reset(base, token, email string) string { return link(base, resetPage, token, email) }

// Setup is the link that sets the first password of an account.
func Setup(base, token, email string) string { return link(base, setupPage, token, email) }

func link(base, page, token, email string) string {
	u := strings.TrimSuffix(base, "/") + page + "#token=" + url.QueryEscape(token)
	if email != "" {
		u += "&email=" + url.QueryEscape(email)
	}
	return u
}
