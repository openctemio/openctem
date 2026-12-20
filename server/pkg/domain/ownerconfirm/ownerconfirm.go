// Package ownerconfirm holds the owner confirmation vocabulary: the states of
// a question to the owners of a key asset and the wording of the notices that
// carry it (docs/architecture/owner-confirmation.md).
package ownerconfirm

import (
	"fmt"
	"strings"
)

// States of an asset_owner_confirmations row.
const (
	StateDue       = "due"
	StateConfirmed = "confirmed"
	StateDisputed  = "disputed"
)

// Answers a person gives.
const (
	AnswerMine    = "mine"
	AnswerNotMine = "not_mine"
)

// Limits shared by the job, the answer endpoints and the notices.
const (
	// BatchSize is how many assets one tenant run asks about at most; a big
	// tenant is spread over days.
	BatchSize = 5000
	// RunEveryHours is the least time between two runs of one tenant.
	RunEveryHours = 24
	// ReminderAfterDays is when a question still waiting is repeated, once.
	ReminderAfterDays = 14
	// MaxNote is the longest answer note, in characters.
	MaxNote = 500
	// MaxBulk is the most assets one bulk answer takes.
	MaxBulk = 200
	// MaxNoticeNames is how many asset names a notice lists.
	MaxNoticeNames = 10
)

// QueueURL is where a notice leads: the Needs attention reason pane.
const QueueURL = "/assets/attention/owner-not-confirmed"

// OwnerAssets are the assets one person is asked about in one run: names
// only, at most MaxNoticeNames of them, and how many in all.
type OwnerAssets struct {
	UserID string
	Names  []string
	Total  int
}

// TenantPolicy is a tenant the daily job should visit, with its interval.
type TenantPolicy struct {
	ID           string
	IntervalDays int
}

// Run is what one tenant run did.
type Run struct {
	// Skipped is true when the tenant already ran within the last day.
	Skipped bool
	// Asked and Reminded are the asset ids that became due and the due ones
	// reminded in this run.
	Asked    []string
	Reminded []string
	// Removed counts due rows dropped because the asset is no longer eligible.
	Removed int
}

// namesList joins names as "a, b and 3 more" (names are capped by the caller).
func namesList(names []string, total int) string {
	list := strings.Join(names, ", ")
	if more := total - len(names); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return list
}

func assetsCount(n int) string {
	if n == 1 {
		return "1 asset"
	}
	return fmt.Sprintf("%d assets", n)
}

// AskNotice is the title and body of the question to one owner. It names
// assets only, never findings.
func AskNotice(o OwnerAssets) (title, body string) {
	verb := "waits"
	if o.Total != 1 {
		verb = "wait"
	}
	title = fmt.Sprintf("%s %s for you to confirm you own them", assetsCount(o.Total), verb)
	if o.Total == 1 {
		title = "1 asset waits for you to confirm you own it"
	}
	body = "Please confirm that you still own: " + namesList(o.Names, o.Total) + "."
	return title, body
}

// ReminderNotice is the one reminder of a question still waiting.
func ReminderNotice(o OwnerAssets) (title, body string) {
	title, body = AskNotice(o)
	return "Reminder: " + title, body
}

// DisputeNotice tells the owners and administrators that a person says an
// asset is not theirs. Names only; the note stays in the queue.
func DisputeNotice(person, asset string) (title, body string) {
	title = "An owner says an asset is not theirs"
	body = fmt.Sprintf("%s says %s is not theirs. They stay the owner until an administrator changes it.", person, asset)
	return title, body
}

// Result codes of one answer.
const (
	ResultAnswered  = "answered"
	ResultNotFound  = "not_found"
	ResultForbidden = "forbidden"
	ResultNothing   = "nothing"
)

// AnswerParams is one answer to store. Mine confirms; otherwise the asset is
// disputed. CanWrite is whether the caller holds assets:write, which may
// answer for any owner.
type AnswerParams struct {
	TenantID string
	AssetID  string
	UserID   string
	Mine     bool
	Note     string
	CanWrite bool
}

// AnswerOutcome is what storing one answer did.
type AnswerOutcome struct {
	Result string
	// Previous is the state the row had ("" when none); AssetName names the
	// asset for notices; OwnerUserIDs are the user owners of a disputed
	// asset, who are told.
	Previous     string
	AssetName    string
	OwnerUserIDs []string
}

// CleanNote trims a note and turns control characters into spaces. It
// reports false when the result is longer than MaxNote characters.
func CleanNote(note string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.TrimSpace(note) {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	return out, len([]rune(out)) <= MaxNote
}
