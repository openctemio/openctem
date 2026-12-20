package ticketmap

import "strings"

// What a done-category tracker status means, read from its name. A done
// status is not always "fixed": False Positive, Risk Accepted or a duplicate
// close are done in the tracker too, and treating them as a fix would send
// the finding to verification as if someone had fixed it. So each done
// status is mapped on its own, by status id, and a name that does not
// clearly mean one thing gets no rule: the admin decides, and until then a
// move there changes nothing and leaves a note on the issue.

// doneWords lists, per intent, the phrases a done status name may contain
// (English and Vietnamese, compared accent-folded). Checked in order: the
// specific meanings come before the plain "fixed" words, so "Closed as
// duplicate" is a duplicate, not a fix.
//
//nolint:gochecknoglobals // static word table (data, not code)
var doneWords = []struct {
	intent Intent
	words  []string
}{
	{IntentRequestFP, []string{"false positive", "not a bug", "not an issue", "cannot reproduce", "can t reproduce", "duong tinh gia", "bao dong gia", "khong phai loi"}},
	{IntentRequestAccept, []string{"risk accepted", "accepted risk", "accept risk", "wont fix", "won t fix", "wont do", "won t do", "chap nhan rui ro"}},
	{IntentSuggestDuplicate, []string{"duplicate", "trung lap"}},
	{IntentFixClaim, []string{"done", "fixed", "resolved", "remediated", "complete", "completed", "da sua", "da khac phuc", "hoan thanh", "da xu ly"}},
}

// DoneMeaning is the intent a done status's name clearly means, or false when
// the name does not clearly mean one ("Closed", "Cancelled", "Rejected": the
// admin decides).
func DoneMeaning(name string) (Intent, bool) {
	n := " " + normalizeWords(name) + " "
	for _, g := range doneWords {
		for _, w := range g.words {
			if strings.Contains(n, " "+w+" ") {
				return g.intent, true
			}
		}
	}
	return "", false
}
