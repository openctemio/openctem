package exposure

// The addresses an exposure names. A takeover exposure of the platform's DNS
// checks holds the addresses a name answers from. It names public ones; a
// private or reserved one is described as "a private address". New rows are
// written that way. Rows written earlier keep their values and are read that
// way: Details, GetDetail and Description are the only way to an exposure's
// text, and SearchDescriptionSQL is what a search compares with.

import (
	"net/netip"
	"strings"

	"github.com/openctemio/contract/addrscope"
)

const (
	dnsCheckSource  = "easm_dns"
	addressesDetail = "ip_addresses"
	answersFrom     = " now answers from "
	answersFromEnd  = ", which"
)

// SearchDescriptionSQL is the description a search compares with: the
// addresses of the takeover exposures above are left out.
const SearchDescriptionSQL = `(CASE WHEN source = 'easm_dns' AND event_type = 'subdomain_takeover'
	THEN regexp_replace(description, ' now answers from [0-9a-fA-F:., ]+, which', ' now answers from an address, which')
	ELSE description END)`

// PublicAddresses returns the public addresses among addrs. What is private
// or reserved is contract/addrscope's rule, for IPv4 and IPv6. A text that is
// no address is left out.
func PublicAddresses(addrs []string) []string {
	out := make([]string, 0, len(addrs))
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil && !addrscope.IsInternal(a) {
			out = append(out, s)
		}
	}
	return out
}

// AddressText lists the public addresses of addrs and says when there are
// others.
func AddressText(addrs []string) string {
	public := PublicAddresses(addrs)
	text := strings.Join(public, ", ")
	switch {
	case len(public) == len(addrs):
		return text
	case text == "":
		return "a private address"
	}
	return text + " and a private address"
}

func (e *ExposureEvent) holdsAnswers() bool {
	return e.source == dnsCheckSource && e.eventType == EventTypeSubdomainTakeover
}

// StoredDetails are the details as stored, for saving the row only.
func (e *ExposureEvent) StoredDetails() map[string]any {
	out := make(map[string]any, len(e.details))
	for k, v := range e.details {
		out[k] = v
	}
	return out
}

// StoredDescription is the description as stored, for saving the row only.
func (e *ExposureEvent) StoredDescription() string { return e.description }

// shownDetail is a detail's value as it is read.
func (e *ExposureEvent) shownDetail(key string, v any) any {
	if key != addressesDetail || !e.holdsAnswers() {
		return v
	}
	switch list := v.(type) {
	case []string:
		return PublicAddresses(list)
	case []any: // from storage
		out := make([]any, 0, len(list))
		for _, x := range list {
			if s, ok := x.(string); ok && len(PublicAddresses([]string{s})) == 1 {
				out = append(out, s)
			}
		}
		return out
	}
	return v
}

// shownDescription is the description as it is read. Only a list of addresses
// is replaced: a name the text gives instead stays.
func (e *ExposureEvent) shownDescription() string {
	if !e.holdsAnswers() {
		return e.description
	}
	before, rest, ok := strings.Cut(e.description, answersFrom)
	if !ok {
		return e.description
	}
	list, after, ok := strings.Cut(rest, answersFromEnd)
	if !ok {
		return e.description
	}
	addrs := strings.Split(list, ", ")
	for _, a := range addrs {
		if _, err := netip.ParseAddr(a); err != nil {
			return e.description
		}
	}
	return before + answersFrom + AddressText(addrs) + answersFromEnd + after
}
