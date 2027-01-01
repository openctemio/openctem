// Package assetnotice writes the text of the new-asset notices from a list of
// assets, so a notice can be written again for a reader who sees only some of
// them.
package assetnotice

import (
	"fmt"
	"sort"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// MaxListed caps how many assets one notice names; its counts cover all.
const MaxListed = 10

// Text is a notice in English and as a message code for the web.
type Text struct {
	Title   string
	Body    string
	Message *notification.Message
}

// Compose writes the notice of assets for an audience of everyone. Assets
// still waiting for review are worded as "to review", never as the
// organization's new assets; addresses on a shared provider edge are said not
// to be the organization's.
func Compose(assets []notification.NoticeAsset) Text {
	var confirmed, review []notification.NoticeAsset
	shared, edge := 0, ""
	for _, a := range assets {
		if a.EdgeProvider != "" {
			shared++
			if edge == "" {
				edge = a.EdgeProvider
			}
		}
		if a.ToReview {
			review = append(review, a)
		} else {
			confirmed = append(confirmed, a)
		}
	}
	switch {
	case len(assets) == 0:
		return Text{}
	case shared == len(assets):
		return sharedEdge(assets, edge)
	case len(confirmed) == 0:
		return toReview(review)
	case len(review) == 0:
		return found(confirmed, shared, edge)
	}
	return withReview(confirmed, review)
}

// ComposeOwned writes the notice to a person or team about assets they own.
func ComposeOwned(assets []notification.NoticeAsset) Text {
	if len(assets) == 0 {
		return Text{}
	}
	if len(assets) == 1 {
		a := assets[0]
		return Text{
			Title:   "Internet-facing asset you own: " + a.Name,
			Body:    fmt.Sprintf("%s is reachable from the internet (exposure: %s).", a.Name, a.Exposure),
			Message: notification.Msg("asset.owned_one", "asset", a.Name, "exposure", exposureMsg(a.Exposure)),
		}
	}
	list, more := names(assets)
	n := len(assets)
	return Text{
		Title:   notifymsg.Count(n) + " internet-facing assets you own",
		Body:    fmt.Sprintf("Assets you own are reachable from the internet, including: %s.", listText(list, more)),
		Message: notification.Msg("asset.owned_many", "count", n, "names", list, "more", more),
	}
}

func sharedEdge(assets []notification.NoticeAsset, edge string) Text {
	// Not the organization's assets: the addresses of a provider's shared
	// edge that the organization's names resolve to.
	list, more := names(assets)
	count := len(assets)
	return Text{
		Title: fmt.Sprintf("%s on a shared provider edge (%s)", notifymsg.Counted(count, "new address", "new addresses"), edge),
		Body: fmt.Sprintf("These addresses belong to %s and are shared by many customers; they are not your assets: %s.",
			edge, listText(list, more)),
		Message: notification.Msg("asset.discovered_shared_edge", "count", count, "edge", edge, "names", list, "more", more),
	}
}

func toReview(assets []notification.NoticeAsset) Text {
	if len(assets) == 1 {
		a := assets[0]
		return Text{
			Title: "Asset to review: " + a.Name,
			Body: fmt.Sprintf("%s was found reachable from the internet (exposure: %s). It is waiting for review before it counts as yours.",
				withArticle(humanType(a.Type)), a.Exposure),
			Message: notification.Msg("asset.review_one", "asset", a.Name,
				"asset_type", typeMsg(a.Type), "exposure", exposureMsg(a.Exposure)),
		}
	}
	list, more := names(assets)
	n := len(assets)
	return Text{
		Title: notifymsg.Count(n) + " assets to review",
		Body: fmt.Sprintf("Found on the internet and waiting for review before they count as yours: %s.",
			listText(list, more)),
		Message: notification.Msg("asset.review_many", "count", n, "names", list, "more", more),
	}
}

func withReview(confirmed, review []notification.NoticeAsset) Text {
	list, more := names(confirmed)
	rlist, rmore := names(review)
	n, r := len(confirmed), len(review)
	return Text{
		Title: fmt.Sprintf("%s on the internet, %s to review",
			notifymsg.Counted(n, "new asset", "new assets"), notifymsg.Count(r)),
		Body: fmt.Sprintf("Newly reachable from the internet: %s. Waiting for review before they count as yours: %s.",
			listText(list, more), listText(rlist, rmore)),
		Message: notification.Msg("asset.with_review", "count", n, "names", list, "more", more,
			"review", r, "review_names", rlist, "review_more", rmore),
	}
}

// found is the notice of confirmed assets only.
func found(assets []notification.NoticeAsset, sharedCount int, edge string) Text {
	count, exposed := len(assets), 0
	for _, a := range assets {
		if a.BecameExposed {
			exposed++
		}
	}
	if count == 1 {
		return foundOne(assets[0])
	}

	list, more := names(assets)
	text := listText(list, more)
	if sharedCount > 0 {
		text += fmt.Sprintf(" (%s of them on a shared provider edge, %s)", notifymsg.Count(sharedCount), edge)
	}
	n := notifymsg.Count(count)
	t := Text{}
	code := "asset.discovered_many"
	switch exposed {
	case 0:
		t.Title = n + " new internet-facing assets discovered"
		t.Body = fmt.Sprintf("%s new internet-facing assets were discovered, including: %s.", n, text)
	case count:
		code = "asset.exposed_many"
		t.Title = n + " assets became internet-facing"
		t.Body = fmt.Sprintf("%s known assets are now reachable from the internet, including: %s.", n, text)
	default:
		code = "asset.exposed_mixed"
		t.Title = n + " assets newly exposed to the internet"
		t.Body = fmt.Sprintf("%s new and %s existing %s now reachable from the internet, including: %s.",
			notifymsg.Count(count-exposed), notifymsg.Count(exposed), isAre(exposed), text)
	}
	t.Message = notification.Msg(code, "count", count, "new_count", count-exposed, "existing_count", exposed,
		"names", list, "more", more, "shared_count", sharedCount, "edge", edge)
	return t
}

func foundOne(a notification.NoticeAsset) Text {
	code, title := "asset.discovered_one", "New internet-facing asset: "+a.Name
	body := fmt.Sprintf("%s was discovered and is reachable from the internet (exposure: %s).",
		withArticle(humanType(a.Type)), a.Exposure)
	if a.BecameExposed {
		code, title = "asset.exposed_one", "Asset now internet-facing: "+a.Name
		body = fmt.Sprintf("A known %s is now reachable from the internet according to the latest scan (exposure: %s).",
			humanType(a.Type), a.Exposure)
	}
	return Text{Title: title, Body: body, Message: notification.Msg(code, "asset", a.Name,
		"asset_type", typeMsg(a.Type), "exposure", exposureMsg(a.Exposure))}
}

// isAre agrees the verb with the last count named.
func isAre(n int) string {
	if n == 1 {
		return "asset is"
	}
	return "assets are"
}

// names are the sorted names of the first MaxListed assets and how many more
// there are.
func names(assets []notification.NoticeAsset) (string, int) {
	listed := assets[:min(len(assets), MaxListed)]
	out := make([]string, 0, len(listed))
	for _, a := range listed {
		out = append(out, a.Name)
	}
	sort.Strings(out)
	return strings.Join(out, ", "), len(assets) - len(listed)
}

func listText(list string, more int) string {
	if more > 0 {
		return list + " and " + notifymsg.Count(more) + " more"
	}
	return list
}

// humanType is the asset type in the words of a sentence ("IP address").
func humanType(t string) string {
	if t == "" {
		return "asset"
	}
	return asset.TypeWords(asset.AssetType(t))
}

// withArticle puts "A" or "An" before words. An acronym is read letter by
// letter ("an HTTP service", "an S3 bucket").
func withArticle(words string) string {
	if words == "" {
		return "An asset"
	}
	first, _, _ := strings.Cut(words, " ")
	vowels := "AEIOUaeiou"
	if len(first) > 1 && strings.ToUpper(first) == first {
		vowels = "AEFHILMNORSX"
	}
	if strings.ContainsRune(vowels, rune(words[0])) {
		return "An " + words
	}
	return "A " + words
}

func typeMsg(t string) *notification.Message {
	return notification.Msg("asset.type." + safeSegment(t))
}

func exposureMsg(e string) *notification.Message {
	return notification.Msg("asset.exposure." + safeSegment(e))
}

// safeSegment keeps a value usable as one code segment (lower-case letters,
// digits, underscores); anything else becomes "other".
func safeSegment(v string) string {
	if v == "" {
		return "other"
	}
	for _, r := range v {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return "other"
		}
	}
	return v
}
