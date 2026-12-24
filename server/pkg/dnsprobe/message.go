package dnsprobe

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	contract "github.com/openctemio/contract/dnsposture"
)

// The wire format of the questions Ask sends, and the text form of the
// records it returns. The sensor's client writes the same text: both are
// tested against the zones the contract records.

// maxUDP is the datagram size the client accepts (EDNS0): what passes
// without fragments.
const maxUDP = 1232

// Record types without a constant in dnsmessage.
const (
	typeDS     dnsmessage.Type = 43
	typeRRSIG  dnsmessage.Type = 46
	typeDNSKEY dnsmessage.Type = 48
	typeCAA    dnsmessage.Type = 257
)

var typeNames = map[dnsmessage.Type]string{
	dnsmessage.TypeA: "A", dnsmessage.TypeAAAA: "AAAA", dnsmessage.TypeCNAME: "CNAME", dnsmessage.TypeNS: "NS",
	dnsmessage.TypeMX: "MX", dnsmessage.TypeTXT: "TXT", dnsmessage.TypeSOA: "SOA",
	typeDS: "DS", typeRRSIG: "RRSIG", typeDNSKEY: "DNSKEY", typeCAA: "CAA",
}

func typeOf(name string) (dnsmessage.Type, bool) {
	for t, n := range typeNames {
		if n == name {
			return t, true
		}
	}
	return 0, false
}

func rcodeName(c dnsmessage.RCode) string {
	switch c {
	case dnsmessage.RCodeSuccess:
		return contract.RCodeNoError
	case dnsmessage.RCodeNameError:
		return contract.RCodeNXDomain
	case dnsmessage.RCodeServerFailure:
		return contract.RCodeServFail
	case dnsmessage.RCodeRefused:
		return contract.RCodeRefused
	}
	return fmt.Sprintf("RCODE%d", c)
}

// question is one packed question.
type question struct {
	id     uint16
	asked  dnsmessage.Question
	packed []byte
}

func newQuestion(q contract.Question) (question, error) {
	t, ok := typeOf(q.Type)
	if !ok {
		return question{}, fmt.Errorf("dns: record type %q", clip(q.Type))
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(q.Name, ".") + ".")
	if err != nil {
		return question{}, fmt.Errorf("dns: name %q: %w", clip(q.Name), err)
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return question{}, err
	}
	out := question{id: binary.BigEndian.Uint16(id[:]), asked: dnsmessage.Question{Name: name, Type: t, Class: dnsmessage.ClassINET}}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(maxUDP, dnsmessage.RCodeSuccess, q.DNSSEC); err != nil {
		return question{}, err
	}
	m := dnsmessage.Message{
		// AD in a question asks for it in the answer (RFC 6840 section 5.7).
		Header:      dnsmessage.Header{ID: out.id, RecursionDesired: q.Server == "", CheckingDisabled: q.CheckingDisabled, AuthenticData: q.Server == ""},
		Questions:   []dnsmessage.Question{out.asked},
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}},
	}
	out.packed, err = m.Pack()
	return out, err
}

// answeredBy reports whether b is a response to this question: its id, and
// the question it repeats.
func (q question) answeredBy(b []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || h.ID != q.id {
		return false
	}
	got, err := p.Question()
	return err == nil && got.Type == q.asked.Type && got.Class == q.asked.Class &&
		strings.EqualFold(got.Name.String(), q.asked.Name.String())
}

// parse reads a response.
func (q question) parse(b []byte) (rep contract.Reply, truncated bool, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return rep, false, contract.ErrMalformed
	}
	if h.Truncated {
		return rep, true, nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return rep, false, contract.ErrMalformed
	}
	rep = contract.Reply{RCode: rcodeName(h.RCode), AuthenticatedData: h.AuthenticData, Authoritative: h.Authoritative}
	if rep.Records, err = section(p.Answer); err != nil {
		return contract.Reply{}, false, contract.ErrMalformed
	}
	if rep.Authority, err = section(p.Authority); err != nil {
		return contract.Reply{}, false, contract.ErrMalformed
	}
	return rep, false, nil
}

// section reads the records of one section. It stops one past the contract's
// bound, which is enough for the collector to refuse the answer.
func section(next func() (dnsmessage.Resource, error)) ([]contract.Record, error) {
	var out []contract.Record
	for len(out) <= contract.MaxRecords {
		r, err := next()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		typ, known := typeNames[r.Header.Type]
		if !known || r.Header.Class != dnsmessage.ClassINET {
			continue
		}
		data, err := presentation(r.Body)
		if err != nil {
			return nil, err
		}
		out = append(out, contract.Record{Name: hostName(r.Header.Name), Type: typ, Data: data})
	}
	return out, nil
}

// hostName is a name in lower case without its trailing dot; the root is ".".
func hostName(n dnsmessage.Name) string {
	if s := strings.TrimSuffix(strings.ToLower(n.String()), "."); s != "" {
		return s
	}
	return "."
}

var errShort = errors.New("dns: record data is too short")

// presentation is record data as text (RFC 1035 section 5.1), the form the
// contract describes.
func presentation(body dnsmessage.ResourceBody) (string, error) {
	switch b := body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A).String(), nil
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).String(), nil
	case *dnsmessage.CNAMEResource:
		return hostName(b.CNAME), nil
	case *dnsmessage.NSResource:
		return hostName(b.NS), nil
	case *dnsmessage.MXResource:
		return fmt.Sprintf("%d %s", b.Pref, hostName(b.MX)), nil
	case *dnsmessage.TXTResource:
		return contract.EscapeText(strings.Join(b.TXT, "")), nil
	case *dnsmessage.SOAResource:
		return fmt.Sprintf("%s %s %d %d %d %d %d", hostName(b.NS), hostName(b.MBox), b.Serial, b.Refresh, b.Retry, b.Expire, b.MinTTL), nil
	case *dnsmessage.UnknownResource:
		return rawPresentation(b.Type, b.Data)
	}
	return "", errShort
}

func rawPresentation(t dnsmessage.Type, d []byte) (string, error) {
	switch {
	case t == typeDS && len(d) > 4:
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), d[2], d[3], hex.EncodeToString(d[4:])), nil
	case t == typeDNSKEY && len(d) > 4:
		return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), d[2], d[3], base64.StdEncoding.EncodeToString(d[4:])), nil
	case t == typeCAA && len(d) > 2 && len(d) >= 2+int(d[1]):
		tag, value := d[2:2+int(d[1])], d[2+int(d[1]):]
		text := strings.ReplaceAll(contract.EscapeText(string(value)), `"`, `\"`)
		return fmt.Sprintf("%d %s ", d[0], contract.EscapeText(strings.ToLower(string(tag)))) + `"` + text + `"`, nil
	case t == typeRRSIG && len(d) > 18:
		signer, rest, err := wireName(d[18:])
		if err != nil {
			return "", err
		}
		covered, ok := typeNames[dnsmessage.Type(binary.BigEndian.Uint16(d))]
		if !ok {
			covered = fmt.Sprintf("TYPE%d", binary.BigEndian.Uint16(d))
		}
		at := func(i int) string {
			return time.Unix(int64(binary.BigEndian.Uint32(d[i:])), 0).UTC().Format("20060102150405")
		}
		return fmt.Sprintf("%s %d %d %d %s %s %d %s %s", covered, d[2], d[3], binary.BigEndian.Uint32(d[4:]),
			at(8), at(12), binary.BigEndian.Uint16(d[16:]), signer, base64.StdEncoding.EncodeToString(rest)), nil
	}
	return "", errShort
}

// wireName reads an uncompressed name: RFC 4034 section 3.1.7 forbids
// compression of the signer.
func wireName(d []byte) (string, []byte, error) {
	var labels []string
	for len(d) > 0 {
		n := int(d[0])
		if n == 0 {
			return contract.EscapeText(strings.ToLower(strings.Join(labels, "."))), d[1:], nil
		}
		if n > 63 || len(d) < 1+n || len(labels) > 127 {
			break
		}
		labels, d = append(labels, string(d[1:1+n])), d[1+n:]
	}
	return "", nil, errShort
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}
