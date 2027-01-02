package command

import (
	"regexp"
	"slices"
	"strings"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
)

// A connector's failure text is shown to the organization, on the job and
// on the integration. Written by the connector it can hold the address a
// name resolved to, the transport error of a dial (open, closed and filtered
// ports read differently) or the words of whatever answered. The platform
// therefore keeps a fixed code and sentence; the detail stays with the
// connector.

// connectorFailure is one fixed answer and the words that select it.
type connectorFailure struct {
	code, sentence string
	marks          []string
}

// connectorNetworkFailures are the ones that describe the network. The
// first match wins.
var connectorNetworkFailures = []connectorFailure{
	{"address_refused", "the connector does not connect to this address", []string{"address is loopback"}},
	{"name_not_found", "the Tenable.sc name does not resolve", []string{"no such host", "did not resolve", "server misbehaving"}},
	{"certificate", "the certificate of Tenable.sc was not accepted", []string{"TLS verification failed", "certificate matches no pin"}},
	{"timeout", "Tenable.sc did not answer in time", []string{"i/o timeout", "deadline exceeded", "Client.Timeout", "handshake timeout", "timeout awaiting"}},
	{"unreachable", "the connector could not reach Tenable.sc", []string{"tenable.sc request failed", "tenable.sc read", "dial tcp", "read tcp", "write tcp"}},
}

// connectorFailures are the other known failures of a sync, checked before
// the network ones.
var connectorFailures = []connectorFailure{
	// The platform reads "refused the job" with "unknown include" or
	// "unknown field" to stop asking an old connector for a feature.
	{"connector_outdated", "the connector refused the job (unknown include or unknown field)", []string{"unknown include", "unknown field"}},
	{"keys_missing", "the connector did not receive the API keys, enter them again", []string{"did not deliver this integration"}},
	{"keys_refused", "Tenable.sc refused the API keys or their permissions", []string{"rejected the API keys", "refused the request for this user"}},
	{"refused", "the connector refused the job", []string{"connector refused the job"}},
	{"too_many_records", "the sync holds more records than the connector allows", []string{"more records than", "response is larger than"}},
	{"report_refused", "the platform did not accept a report of the sync", []string{"push report"}},
}

var connectorNotTenable = connectorFailure{"not_tenable_sc", "the answer is not the one Tenable.sc gives",
	[]string{"redirect", "malformed JSON", "envelope without", "unexpected response", "unreadable", "answered http", "older than 5.13"}}

// connectorScanParts are the parts of a scan failure that coverage acts on
// (license, blocked import, purge, refusal before launch). They stay beside
// the fixed text that replaces the rest.
var connectorScanParts = regexp.MustCompile(`LICENCE_CAPACITY|IMPORT_BLOCKED|purge_unverified|` + //nolint:misspell // the connector's published wire code
	`tenable\.sc connector refused the job|scan_result_id=\d{1,12}\b|` +
	`after purging \d{1,6} address\(es\) of the previous batch from "[^"]{1,128}"`)

func (f connectorFailure) matches(msg string) bool {
	return slices.ContainsFunc(f.marks, func(m string) bool { return strings.Contains(msg, m) })
}

func (f connectorFailure) text() string { return f.code + ": " + f.sentence }

// connectorFailureText is what the platform keeps of the failure text of a
// connector job. A sync keeps a fixed answer for every text; a scan keeps
// its own texts except those that describe the network, of which only the
// parts coverage acts on stay.
func connectorFailureText(t commanddom.CommandType, msg string) string {
	var known []connectorFailure
	switch t {
	case commanddom.CommandTypeConnectorSync:
		known = slices.Concat(connectorFailures, connectorNetworkFailures, []connectorFailure{connectorNotTenable})
	case commanddom.CommandTypeConnectorScan:
		known = connectorNetworkFailures
	default:
		return msg
	}
	for _, f := range known {
		if !f.matches(msg) {
			continue
		}
		if t == commanddom.CommandTypeConnectorScan {
			return strings.Join(append(connectorScanParts.FindAllString(msg, -1), f.text()), "; ")
		}
		return f.text()
	}
	if t == commanddom.CommandTypeConnectorScan {
		return msg
	}
	return "sync_failed: the sync failed, the connector's log has the detail"
}
