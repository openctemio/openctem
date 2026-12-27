package workmail

import "github.com/openctemio/openctem/server/pkg/domain/shared"

// CheckMail is what an e-mail about an AI check says: which event, why, and how
// far it is. It names no finding and no asset.
type CheckMail struct {
	TenantID, CheckID shared.ID
	To, Organization  string
	Event, Reason     string
	Answered, Total   int
}
