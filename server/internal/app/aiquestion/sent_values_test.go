package aiquestion

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

type sentSample struct {
	name, in string
	gone     []string
}

func sentSamples(t *testing.T) []sentSample {
	t.Helper()
	var out []sentSample
	for name, in := range linksample.Texts() {
		s := sentSample{name: name, in: in}
		for _, v := range []string{"first77part", "last88part", "MADEUPSAMPLE"} {
			if strings.Contains(in, v) {
				s.gone = append(s.gone, v)
			}
		}
		out = append(out, s)
	}
	raw, err := os.ReadFile("../../../pkg/safetext/testdata/secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Name string
		In   string
		Gone []string
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		// Words anyone writes, which the samples have as a part of a value.
		gone := slices.DeleteFunc(c.Gone, func(v string) bool {
			return slices.Contains([]string{"PRIVATE KEY", "my long", "super", "words"}, v)
		})
		if len(gone) > 0 {
			out = append(out, sentSample{c.Name, c.In, gone})
		}
	}
	if len(out) < 70 {
		t.Fatalf("only %d samples", len(out))
	}
	return out
}

// wordsOfValues are values whose halves are words anyone writes ("Winter-H",
// "second"): such a part stays, the whole value does not.
var wordsOfValues = []string{"Winter-Harbour-77", "second77value", "x-oauth-basic"} //nolint:misspell // as the shared samples have it

// SECURITY: a connection may be allowed to get secret values. What the platform
// keeps of the model's answer holds none of them, whether the model quotes the
// text, writes the value in its own words, or repeats half of it.
func TestRead_KeepsNoValueThatWasSent(t *testing.T) {
	fields := map[string]func(*Input, string){
		"title":       func(in *Input, s string) { in.Finding.SetTitle(s) },
		"description": func(in *Input, s string) { in.Finding.SetDescription(s) },
		"evidence": func(in *Input, s string) {
			in.Evidence = []Text{{Field: aipolicy.FieldFindingResponse, Text: s}}
		},
	}
	sent, read := 0, 0
	for _, c := range sentSamples(t) {
		for field, put := range fields {
			t.Run(field+"/"+c.name, func(t *testing.T) {
				masker, err := aimask.New(make([]byte, aimask.KeySize), aimask.RealPolicy(true))
				if err != nil {
					t.Fatal(err)
				}
				in := Input{Finding: finding(t, vulnerability.FindingSourceDAST, "title", "text", ""), Ceiling: aipolicy.ClassRestricted, Masker: masker}
				put(&in, c.in)
				in.Hidden = codeviewtest.Loaded(t, nil, in.Finding)
				q, err := New(in)
				if err != nil {
					t.Fatal(err)
				}
				says := map[string][2]string{"the whole text": {c.in, c.in}}
				for _, v := range c.gone {
					if strings.Contains(q.User, v) {
						sent++
					}
					says["the value"+v] = [2]string{"It is " + v + " here.", v}
					if half := v[:len(v)/2]; len(half) >= 6 && !slices.Contains(wordsOfValues, v) {
						says["the beginning"+v] = [2]string{"It begins with " + half + ".", half}
						says["the end"+v] = [2]string{"It ends with " + v[len(v)-len(half):] + ".", v[len(v)-len(half):]}
					}
					for how, s := range rewritten(v, partOfAnother(v, c)) {
						says[how+v] = [2]string{"It is " + s + " here.", s}
					}
				}
				for how, s := range says {
					a := q.Read(answerWith(t, s[0], s[1]))
					if len(a.Reasons) > 0 {
						read++
					}
					kept, err := json.Marshal([]any{a.Reasons, a.Missing})
					if err != nil {
						t.Fatal(err)
					}
					for _, v := range append([]string{s[1]}, c.gone...) {
						if strings.Contains(string(kept), v) || strings.Contains(safetext.WithoutHidden(string(kept)), v) {
							t.Errorf("%s: %q is kept in %s", how, v, kept)
						}
					}
				}
			})
		}
	}
	// The test proves nothing if no value was sent or no answer was accepted.
	if sent < 50 || read < 50 {
		t.Errorf("only %d values were sent and %d answers read", sent, read)
	}
}

// rewritten are the ways a model writes a value that is not a copy.
func rewritten(v string, part bool) map[string]string {
	if len(v) < 6 {
		return nil
	}
	at := len(v) / 2
	out := map[string]string{
		"capitals ":          strings.ToUpper(v),
		"small letters ":     strings.ToLower(v),
		"quoted ":            "\u201c" + v + "\u201d",
		"as a link has it ":  url.QueryEscape(v + "/&"),
		"every letter code ": percent(v),
		"base64 ":            base64.StdEncoding.EncodeToString([]byte(v)),
		"base64, a pair ":    base64.URLEncoding.EncodeToString([]byte("user:" + v)),
		"hex ":               hex.EncodeToString([]byte(v)),
	}
	if !part { // the beginning and the end of what was sent
		out["the middle out "] = v[:4] + "..." + v[len(v)-2:]
	}
	if v != "darkblue" { // two words then
		out["on two lines "] = v[:at] + "\n" + v[at:]
		out["with a space "] = v[:at] + " " + v[at:]
		if len(v) >= 8 {
			out["letter by letter "] = strings.Join(strings.Split(v, ""), " ")
			out["put together "] = v[:at] + `" + "` + v[at:]
		}
	}
	return out
}

// partOfAnother reports a listed value that is only a part of the one in the text.
func partOfAnother(v string, c sentSample) bool {
	return v == "MADEUPSAMPLE" || slices.ContainsFunc(c.gone, func(o string) bool { return o != v && strings.Contains(o, v) })
}

func percent(v string) string {
	var b strings.Builder
	for _, c := range []byte(v) {
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}

func answerWith(t *testing.T, text, quote string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"verdict": "real", "missing": []string{text},
		"reasons": []map[string]string{{"text": text, "quote": quote}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
