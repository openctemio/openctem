package tenant

// Values of MemberSearchFilters.TwoFactor and TwoFactorRule.
const (
	// MemberTwoFactorToDo lists the people who have to set up two-factor
	// under the rule asked about.
	MemberTwoFactorToDo = "to_do"
	// TwoFactorRuleEveryone and TwoFactorRuleAdmins name that rule.
	TwoFactorRuleEveryone = "everyone"
	TwoFactorRuleAdmins   = "admins"
)

// TwoFactorPeople is whom a two-factor rule touches. Covered is SetUp,
// ByProvider and ToDo together.
type TwoFactorPeople struct {
	// Covered: the active people the rule asks for a second factor.
	Covered int `json:"covered"`
	// SetUp have a second factor the organization accepts.
	SetUp int `json:"set_up"`
	// ByProvider sign in through the organization's own identity provider,
	// which owns their second factor. Nothing changes for them.
	ByProvider int `json:"by_provider"`
	// ToDo have to act: sign-in refuses them until they do.
	ToDo int `json:"to_do"`
	// Cannot is the part of ToDo that cannot set it up here: no password and
	// no social sign-in, and another organization's provider signs them in.
	Cannot int `json:"cannot"`
	// YouToDo: the person asking has to act first.
	YouToDo bool `json:"you_to_do"`
}
