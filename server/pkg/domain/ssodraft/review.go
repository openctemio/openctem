package ssodraft

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Review is what an owner is shown before turning a draft on: its real values
// and what turning them on would do.
type Review struct {
	DraftID         shared.ID
	Revision        int
	Provider        identityprovider.Provider
	ClientID        string
	DirectoryID     string
	SecretExpiresOn *time.Time
	// PreparedBy is the preparer's name, empty for somebody who is no longer a
	// member, with the role they have now.
	PreparedBy     string
	PreparedByRole string
	PreparedAt     time.Time
	Test           ReviewTest
	// Replaces is the client id of the connection turning on would change,
	// empty when there is none.
	Replaces string
	// The Kept values are what that connection has and turning on does not
	// change: whom it lets in, with which role, and whether it is on now.
	KeptDomains       []string
	KeptAutoProvision bool
	KeptRole          string
	KeptOn            bool
	SSORequired       bool
	// NewPeopleDomains are the domains whose people would get in without
	// being invited, with NewPeopleRole. Empty: nobody new.
	NewPeopleDomains []string
	NewPeopleRole    string
	// Members is shown and is not part of Seen: it changes all day.
	Members int
}

// ReviewTest is the test an owner is shown.
type ReviewTest struct {
	By              string
	Account         string
	WorkspaceDomain string
	At              time.Time
}

// Seen is the fingerprint of what was shown. Turning on sends it back and the
// server works it out again, so nothing changes between the look and the act.
func (r Review) Seen() string {
	domains := slices.Sorted(slices.Values(r.NewPeopleDomains))
	kept := slices.Sorted(slices.Values(r.KeptDomains))
	expires := ""
	if r.SecretExpiresOn != nil {
		expires = r.SecretExpiresOn.UTC().Format(time.DateOnly)
	}
	instant := func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
	// A list of quoted values in a fixed order, so no value can run into the
	// next one. A value that is added to Review goes at the end.
	b, err := json.Marshal([]any{
		r.DraftID.String(), r.Revision, string(r.Provider), r.ClientID, r.DirectoryID, expires,
		r.PreparedBy, r.PreparedByRole, instant(r.PreparedAt),
		r.Test.By, r.Test.Account, r.Test.WorkspaceDomain, instant(r.Test.At),
		r.Replaces, r.SSORequired, domains, r.NewPeopleRole,
		kept, r.KeptAutoProvision, r.KeptRole, r.KeptOn,
	})
	if err != nil {
		return "" // strings, numbers and booleans always encode
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
