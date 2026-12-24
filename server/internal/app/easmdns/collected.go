package easmdns

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/pkg/dnsprobe"
)

// errNotCollected: the collection holds no answer to a question. It is not
// known what DNS would say; it is never "no record".
var errNotCollected = errors.New("dns: not in the collected answers")

// collectedAnswers answers the questions of the checks from a collection, so
// the same rules judge whatever way the answers came. It asks nothing.
type collectedAnswers struct {
	answers map[dnsposture.Question]dnsposture.Answer
	// missed: a question was not in the collection.
	missed bool
}

var (
	_ Querier     = (*collectedAnswers)(nil)
	_ AuthQuerier = (*collectedAnswers)(nil)
)

func newCollectedAnswers(out dnsposture.Output) *collectedAnswers {
	c := &collectedAnswers{answers: make(map[dnsposture.Question]dnsposture.Answer, len(out.Answers))}
	for _, a := range out.Answers {
		c.answers[a.Question] = a
	}
	return c
}

// Query implements Querier.
func (c *collectedAnswers) Query(_ context.Context, name string, t dnsprobe.Type) (dnsprobe.Answer, error) {
	q := dnsposture.Question{Name: strings.TrimSuffix(strings.ToLower(name), "."), Type: typeName(t)}
	if a, ok := c.answers[q]; ok {
		return answerOf(a)
	}
	// Nothing exists below a name that does not exist (RFC 8020): the
	// collector looks at the domains above a missing target from the top and
	// stops at the first one that is not there.
	for rest := q.Name; t == dnsprobe.TypeNS; {
		_, above, ok := strings.Cut(rest, ".")
		if !ok {
			break
		}
		rest = above
		if a, ok := c.answers[dnsposture.Question{Name: rest, Type: q.Type}]; ok && a.RCode == dnsposture.RCodeNXDomain {
			return dnsprobe.Answer{RCode: dnsprobe.RCodeNXDomain}, nil
		}
	}
	c.missed = true
	return dnsprobe.Answer{}, errNotCollected
}

// QueryServer implements AuthQuerier.
func (c *collectedAnswers) QueryServer(_ context.Context, ip, name string, t dnsprobe.Type) (dnsprobe.Answer, error) {
	q := dnsposture.Question{Name: strings.TrimSuffix(strings.ToLower(name), "."), Type: typeName(t), Server: ip}
	if a, ok := c.answers[q]; ok {
		return answerOf(a)
	}
	c.missed = true
	return dnsprobe.Answer{}, errNotCollected
}

// reached reports whether the collection got to name at all.
func (c *collectedAnswers) reached(name string) bool {
	for _, typ := range []string{"A", "MX"} { // the first question of each set
		if _, ok := c.answers[dnsposture.Question{Name: name, Type: typ}]; ok {
			return true
		}
	}
	return false
}

// typeName is the type's name in a question.
func typeName(t dnsprobe.Type) string { return strings.TrimPrefix(t.String(), "Type") }

var rcodes = map[string]dnsprobe.RCode{
	dnsposture.RCodeNoError:  dnsprobe.RCodeSuccess,
	dnsposture.RCodeNXDomain: dnsprobe.RCodeNXDomain,
	dnsposture.RCodeServFail: dnsprobe.RCodeServFail,
	dnsposture.RCodeRefused:  dnsprobe.RCodeRefused,
}

// answerOf is a collected answer as the checks read one.
func answerOf(a dnsposture.Answer) (dnsprobe.Answer, error) {
	switch {
	case a.State == dnsposture.StateAnswered:
	case a.Reason == dnsposture.ReasonPrivateAddress:
		return dnsprobe.Answer{}, dnsprobe.ErrServerNotAllowed
	case a.Reason == reasonNameExcluded:
		return dnsprobe.Answer{}, errNameExcluded
	case a.Reason == reasonServerExcluded:
		return dnsprobe.Answer{}, errServerExcluded
	case a.Reason == reasonExclusionsUnread:
		return dnsprobe.Answer{}, errExclusionsUnread
	case a.Reason == dnsposture.ReasonTimeout, a.Reason == dnsposture.ReasonServerSilent:
		return dnsprobe.Answer{}, dnsprobe.ErrTimeout
	default:
		return dnsprobe.Answer{}, fmt.Errorf("dns: %s %s", a.State, a.Reason)
	}
	rcode, ok := rcodes[a.RCode]
	if !ok {
		rcode = dnsmessage.RCodeNotImplemented // any code that is neither an answer nor "no such name"
	}
	return dnsprobe.Answer{RCode: rcode, Authoritative: a.Authoritative, Records: recordsOf(a.Records), Authority: recordsOf(a.Authority)}, nil
}

func recordsOf(in []dnsposture.Record) []dnsprobe.Record {
	out := make([]dnsprobe.Record, 0, len(in))
	for _, r := range in {
		rec := dnsprobe.Record{Name: r.Name, Value: r.Data}
		switch r.Type {
		case "A":
			rec.Type = dnsprobe.TypeA
		case "AAAA":
			rec.Type = dnsprobe.TypeAAAA
		case "CNAME":
			rec.Type = dnsprobe.TypeCNAME
		case "NS":
			rec.Type = dnsprobe.TypeNS
		case "MX": // "10 mx.example.com"; "0 ." accepts no mail and has no host
			_, host, _ := strings.Cut(r.Data, " ")
			rec.Type, rec.Value = dnsprobe.TypeMX, strings.TrimSuffix(host, ".")
		case "TXT":
			rec.Type, rec.Value, rec.TXT = dnsprobe.TypeTXT, "", []string{dnsposture.UnescapeText(r.Data)}
		default:
			continue
		}
		out = append(out, rec)
	}
	return out
}
