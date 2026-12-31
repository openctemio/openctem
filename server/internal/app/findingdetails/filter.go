package findingdetails

import (
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// What a connected application may filter findings by: only what it is sent
// decides which findings it gets (docs/specs/mcp-finding-details.md, R32 to R35).
//
// The conditions run in SQL, because totals and pages do. They are stricter
// than Address, InText and the cleaning: a text they are not sure about counts
// as not matching. TestSentSQL_NeverMatchesWhatIsNotSent compares both.

// Fields of the findings list with texts an application may not be sent.
const (
	fieldFile        = "file_path"
	fieldDescription = "description"
)

// GuardedFields are the fields the application may not filter or sort by. The
// file can be filtered by, not sorted, once details are allowed. The description
// cannot: what the cleaning takes out of a long text cannot be told in a filter.
func GuardedFields() []string { return []string{fieldFile, fieldDescription} }

var (
	fieldsWithoutPlaces = vulnerability.FindingFields.Without(GuardedFields()...).WithSearch(searchBy(SentTitleSQL()))
	fieldsWithPlaces    = withFile(vulnerability.FindingFields.Without(GuardedFields()...)).
				WithSearch(searchBy(SentTitleSQL() + "\n\tOR " + sentFileSQL))
)

// FilterFields are the fields of the findings list for a connected application;
// places says whether details of findings go to it.
func FilterFields(places bool) *filterspec.Registry {
	if places {
		return fieldsWithPlaces
	}
	return fieldsWithoutPlaces
}

// SentTitleSQL is true when the title an application is sent contains {arg},
// a pattern of the list's search.
func SentTitleSQL() string { return sentSQL("findings.title", false) }

// SentPlaceSQL is SentTitleSQL for the file or address of a finding whose
// details may leave.
func SentPlaceSQL() string { return sentSQL("findings.file_path", true) }

func searchBy(texts string) filterspec.Search {
	return filterspec.Search{Template: vulnerability.FindingSearchSQL(texts), Pattern: true}
}

func withFile(r *filterspec.Registry) *filterspec.Registry {
	out, err := r.Extend(filterspec.Field{Name: fieldFile, Type: filterspec.TypeString, Ops: []filterspec.Op{filterspec.OpContains},
		SQL: "findings.file_path", Templates: map[filterspec.Op]string{filterspec.OpContains: sentFileSQL}})
	if err != nil {
		panic(err)
	}
	return out
}

// sentFileSQL: the place of a finding whose details may leave (Shared).
var sentFileSQL = "(findings.pentest_campaign_id IS NULL AND findings.source IN (" + sharedSources() + ") AND " + SentPlaceSQL() + ")"

func sharedSources() string {
	var names []string
	for s, k := range kinds {
		if k.shared {
			names = append(names, "'"+string(s)+"'")
		}
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

const (
	// beginsSecret are the beginnings of the tokens safetext.FindSecrets knows by
	// their look, as patterns of LIKE.
	beginsSecret = `'%AKIA%','%ASIA%','%AGPA%','%AIDA%','%AROA%','%AIPA%','%ANPA%','%ANVA%','%eyJ%',` +
		`'%ghp\_%','%gho\_%','%ghu\_%','%ghs\_%','%ghr\_%','%github\_pat\_%','%xox%','%xapp-%','%AIza%','%ya29.%','%-----BEGIN %'`
	// beforeSecret are what stands in front of a ":" or "=" with something behind
	// it that is not sent: an address, also written as in JSON, and every name of
	// a secret.
	beforeSecret = `'%:/%','%:\\/%','%password%','%passwd%','%pwd%','%secret%','%token%','%key%','%auth%','%cookie%'`
	// personalText is wider than safetext.MaskPersonal, which also knows an
	// address written with %40.
	personalText = `[^\s/]@|%40|([0-9][ .()-]{0,3}){8}[0-9]`
	// anAddress is an address in a place: only that is sent then, and nothing of
	// the text around it.
	anAddress = `'%http://%','%https://%'`
)

// hiddenText are the characters that hide a secret from the rules: those a
// reader does not see, and the two that count as "s" and "k" without regard to
// case.
var hiddenText = "[" + safetext.HiddenClassSQL + `\u017F\u212A]`

// isLeakSQL is leakedSecret. The title and the place of such a finding go out
// without the words that may be the value (hideParts), so one with a long word
// that has a number or capitals in it is not found by them.
const isLeakSQL = "(findings.source = 'secret' OR findings.finding_type = 'secret' OR COALESCE(findings.secret_type, '') <> '')"

// sentSQL is true when a column, as the application is sent it, contains the
// text a request looks for. The first condition is the one of the list, which
// its index serves; the others run only on the rows it finds, and there can be
// very many, so they look for words and places instead of cutting out what is
// hidden: behind an address or the name of a secret, nothing of the text counts.
// place: the text is the place of a finding, which goes out with personal data
// masked, or as its address alone.
func sentSQL(col string, place bool) string {
	never := col + " ~ '" + hiddenText + "' OR " + col + " LIKE ANY (ARRAY[" + beginsSecret + "]) OR lower(" + col + ") LIKE '%bearer%'"
	if place {
		never += " OR " + col + " ~ '" + personalText + "' OR lower(" + col + ") LIKE ANY (ARRAY[" + anAddress + "])"
	}
	leak := isLeakSQL + " AND (" + col + " ~ '[A-Za-z0-9+=_-]{14}' AND " + col + " ~ '[0-9]|[a-z][A-Z]' OR " + col + " ~ '[A-Za-z0-9+=_-]{40}|[=%~]')"
	if place { // a part of a path is hidden as a whole, with the name in front of a ":" (not of a drive)
		leak = "(" + leak + " OR " + isLeakSQL + " AND strpos(substr(" + col + ", 3), ':') > 0)"
	}
	whole := "strpos(" + col + ", ':') = 0 AND strpos(" + col + ", '=') = 0 OR NOT lower(" + col + ") LIKE ANY (ARRAY[" + beforeSecret + "])"
	front := "split_part(split_part(split_part(lower(" + col + "), 'http', 1), ':', 1), '=', 1)"
	return "(" + col + " ILIKE {arg} AND CASE WHEN " + never + " THEN false" +
		" WHEN " + leak + " THEN false" +
		" WHEN " + whole + " THEN length(" + col + ") <= " + maxMatched + " OR left(" + col + ", " + maxMatched + ") ILIKE {arg}" +
		" ELSE left(" + front + ", " + maxMatched + ") ILIKE {arg} END)"
}

// maxMatched is how much of a text counts: titles are sent up to
// safetext.MaxTitleRunes characters, the last of which says that there is more.
const maxMatched = "239"
