package dnsprobe

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	contract "github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"
)

const testResolver = "192.0.2.253:53"

// wire serves a recorded zone as real DNS messages over in-memory
// connections: the resolver and every name server of the zone.
type wire struct {
	t    *testing.T
	zone zones.Zone
	// dialed are the addresses the client dialed, "network address".
	dialed []string
}

func (w *wire) dial(_ context.Context, network, address string) (net.Conn, error) {
	w.dialed = append(w.dialed, network+" "+address)
	server := ""
	if address != testResolver {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Port() != 53 {
			w.t.Errorf("dialed %s", address)
			return nil, errors.New("no such server")
		}
		server = ap.Addr().String()
	}
	client, srv := net.Pipe()
	go w.serve(srv, network, server)
	return client, nil
}

func (w *wire) serve(c net.Conn, network, server string) {
	defer func() { _ = c.Close() }()
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		msg := buf[:n]
		if network == "tcp" {
			if n < 2 {
				return
			}
			msg = make([]byte, binary.BigEndian.Uint16(buf[:2]))
			copy(msg, buf[2:n])
			if _, err := io.ReadFull(c, msg[n-2:]); err != nil {
				return
			}
		}
		resp := w.answer(msg, server, network)
		if resp == nil {
			continue
		}
		if network == "tcp" {
			resp = append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

// answer builds the response to a query; nil: none.
func (w *wire) answer(msg []byte, server, network string) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil || len(m.Questions) != 1 {
		w.t.Errorf("query: %v", err)
		return nil
	}
	if m.RecursionDesired != (server == "") {
		w.t.Errorf("recursion desired %v at server %q", m.RecursionDesired, server)
	}
	q := contract.Question{Name: strings.TrimSuffix(m.Questions[0].Name.String(), "."), Type: typeName(m.Questions[0].Type), Server: server, CheckingDisabled: m.CheckingDisabled}
	if q.Name == "" {
		q.Name = "."
	}
	if len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT {
		w.t.Errorf("%s: no EDNS0", q)
	} else {
		q.DNSSEC = m.Additionals[0].Header.DNSSECAllowed()
	}
	i := slices.IndexFunc(w.zone.Replies, func(r zones.Reply) bool { return r.Ask == q.String() })
	if i < 0 {
		w.t.Errorf("zone %s has no reply for %s", w.zone.Name, q)
		return nil
	}
	r := w.zone.Replies[i]
	out := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, AuthenticData: r.AD, Authoritative: r.AA}, Questions: m.Questions}
	switch r.Fail {
	case "timeout", "network":
		return nil
	case "malformed":
		b, _ := out.Pack()
		b[7] = 9 // nine answers that are not there
		return b
	}
	for code, name := range map[dnsmessage.RCode]string{dnsmessage.RCodeNameError: "NXDOMAIN", dnsmessage.RCodeServerFailure: "SERVFAIL", dnsmessage.RCodeRefused: "REFUSED"} {
		if name == r.RCode {
			out.RCode = code
		}
	}
	out.Answers, out.Authorities = w.records(r.Records), w.records(r.Authority)
	b, err := out.Pack()
	if err != nil {
		w.t.Errorf("%s: %v", q, err)
		return nil
	}
	if network == "udp" && len(b) > maxUDP {
		out.Answers, out.Authorities, out.Truncated = nil, nil, true
		b, _ = out.Pack()
	}
	return b
}

func typeName(t dnsmessage.Type) string {
	names := map[dnsmessage.Type]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 257: "CAA"}
	return names[t]
}

func typeCode(s string) dnsmessage.Type {
	for c := range dnsmessage.Type(300) {
		if typeName(c) == s {
			return c
		}
	}
	return 0
}

func (w *wire) records(lines []string) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	name := func(s string) dnsmessage.Name { return dnsmessage.MustNewName(strings.TrimSuffix(s, ".") + ".") }
	num := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil {
			w.t.Errorf("number %q", s)
		}
		return n
	}
	b64 := func(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }
	for _, l := range lines {
		p := strings.SplitN(l, " ", 3)
		f := strings.Fields(p[2])
		h := dnsmessage.ResourceHeader{Name: name(p[0]), Type: typeCode(p[1]), Class: dnsmessage.ClassINET, TTL: 60}
		var body dnsmessage.ResourceBody
		raw := func(b []byte) { body = &dnsmessage.UnknownResource{Type: h.Type, Data: b} }
		switch p[1] {
		case "A":
			body = &dnsmessage.AResource{A: netip.MustParseAddr(f[0]).As4()}
		case "AAAA":
			body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(f[0]).As16()}
		case "CNAME":
			body = &dnsmessage.CNAMEResource{CNAME: name(f[0])}
		case "NS":
			body = &dnsmessage.NSResource{NS: name(strings.ToUpper(f[0]))} // case is not kept
		case "MX":
			body = &dnsmessage.MXResource{Pref: uint16(num(f[0])), MX: name(f[1])}
		case "SOA":
			body = &dnsmessage.SOAResource{NS: name(f[0]), MBox: name(f[1]), Serial: uint32(num(f[2])), Refresh: uint32(num(f[3])), Retry: uint32(num(f[4])), Expire: uint32(num(f[5])), MinTTL: uint32(num(f[6]))}
		case "TXT":
			text := contract.UnescapeText(p[2])
			var parts []string
			for len(text) > 200 {
				parts, text = append(parts, text[:200]), text[200:]
			}
			body = &dnsmessage.TXTResource{TXT: append(parts, text)}
		case "DS":
			d, _ := hex.DecodeString(f[3])
			raw(append(append(binary.BigEndian.AppendUint16(nil, uint16(num(f[0]))), byte(num(f[1])), byte(num(f[2]))), d...))
		case "DNSKEY":
			raw(append(append(binary.BigEndian.AppendUint16(nil, uint16(num(f[0]))), byte(num(f[1])), byte(num(f[2]))), b64(f[3])...))
		case "CAA":
			raw(append(append([]byte{byte(num(f[0])), byte(len(f[1]))}, f[1]...), strings.Trim(f[2], `"`)...))
		case "RRSIG":
			at := func(s string) uint32 { x, _ := time.Parse("20060102150405", s); return uint32(x.Unix()) }
			b := append(binary.BigEndian.AppendUint16(nil, uint16(typeCode(f[0]))), byte(num(f[1])), byte(num(f[2])))
			for _, v := range []uint32{uint32(num(f[3])), at(f[4]), at(f[5])} {
				b = binary.BigEndian.AppendUint32(b, v)
			}
			b = binary.BigEndian.AppendUint16(b, uint16(num(f[6])))
			for _, label := range strings.Split(f[7], ".") {
				b = append(append(b, byte(len(label))), label...)
			}
			raw(append(append(b, 0), b64(f[8])...))
		default:
			w.t.Errorf("record %q", l)
		}
		out = append(out, dnsmessage.Resource{Header: h, Body: body})
	}
	return out
}
