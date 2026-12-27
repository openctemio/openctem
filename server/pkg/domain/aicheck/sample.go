package aicheck

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	sampleReasons = 10
	sampleLeast   = 3
)

// ErrNotOpened: the person has not opened the whole sample.
var ErrNotOpened = fmt.Errorf("%w: open every finding of the sample first", shared.ErrConflict)

// ErrPerReason: the group has too many reasons to be decided at once.
var ErrPerReason = fmt.Errorf("%w: decide this group for one reason at a time", shared.ErrConflict)

// GroupItem is a finding of a group and the reason of its answer.
type GroupItem struct {
	Finding shared.ID
	Reason  string
}

// Sample picks what a person has to open before the group can be decided: one
// finding of each of the most frequent reasons, and a few more when there are
// only one or two. The second result says that the group has more reasons than
// the sample can show.
func Sample(group []GroupItem) ([]GroupItem, bool) {
	by := map[string][]GroupItem{}
	for _, g := range group {
		by[g.Reason] = append(by[g.Reason], g)
	}
	reasons := make([]string, 0, len(by))
	for r, in := range by {
		slices.SortFunc(in, func(a, b GroupItem) int { return strings.Compare(a.Finding.String(), b.Finding.String()) })
		reasons = append(reasons, r)
	}
	slices.SortFunc(reasons, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(by[b]), len(by[a])), strings.Compare(a, b))
	})
	perReason := len(reasons) > sampleReasons
	if perReason {
		reasons = reasons[:sampleReasons]
	}
	var out []GroupItem
	for round := 0; ; round++ {
		added := false
		for _, r := range reasons {
			if round < len(by[r]) && (round == 0 || len(out) < sampleLeast) {
				out, added = append(out, by[r][round]), true
			}
		}
		if !added || len(out) >= sampleLeast {
			return out, perReason
		}
	}
}

// MayDecide reports why the group cannot be decided by a person who has opened
// these findings.
func MayDecide(group []GroupItem, opened map[shared.ID]bool) error {
	if len(group) == 0 {
		return ErrNotNow
	}
	sample, perReason := Sample(group)
	if perReason {
		return ErrPerReason
	}
	for _, g := range sample {
		if !opened[g.Finding] {
			return ErrNotOpened
		}
	}
	return nil
}

var digits = regexp.MustCompile(`[0-9]+`)

// ReasonKey is the same for quotes that differ only in the asset's names, in
// numbers and in spaces.
func ReasonKey(quote string, names ...string) string {
	s := strings.ToLower(Squeeze(quote))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			s = strings.ReplaceAll(s, n, "<asset>")
		}
	}
	h := sha256.Sum256([]byte(digits.ReplaceAllString(s, "#")))
	return hex.EncodeToString(h[:8])
}
