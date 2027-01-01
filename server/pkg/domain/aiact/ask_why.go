package aiact

import (
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
)

// AskCause is who makes a change of an AI application wait for its person.
type AskCause string

const (
	// AskYourSetting: the person switched on asking for this application, and
	// can switch it off.
	AskYourSetting AskCause = "your_setting"
	// AskOrganization: the organization chose to be asked; an administrator
	// changes that.
	AskOrganization AskCause = "organization"
	// AskAlways: this kind of change asks whatever anyone chose.
	AskAlways AskCause = "always"
)

// WhyAsks is the cause of the question about an act that waits. It decides
// nothing: DecideAct and the connection do. An act that DecideAct lets run can
// only wait because of the person's own switch.
func WhyAsks(s Settings, perm string, acts ...Group) AskCause {
	if DecideAct(s, perm, Facts{}, acts...) == WayRun {
		return AskYourSetting
	}
	perm = aiperm.Canonical(perm)
	kinds := KindsOf(perm, acts...)
	fixed := fixedList.permissions[perm] || notCarried[perm] ||
		slices.ContainsFunc(kinds, func(g Group) bool { return rules[g].floor == WayAsk })
	if !fixed && s.organizationAsks(kinds) {
		return AskOrganization
	}
	return AskAlways
}
