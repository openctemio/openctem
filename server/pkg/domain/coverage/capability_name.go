package coverage

import (
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// platformCapabilityNames name the capabilities that are not a stage of
// their own.
var platformCapabilityNames = map[string]string{
	CapabilityDNSDangling:        "Dangling DNS check",
	CapabilityDNSEmail:           "Email security check",
	CapabilityNetworkVAConnector: "Vulnerability assessment connector",
	CapabilityVulnTemplatesInfo:  "Vulnerability templates (info level)",
}

// CapabilityName is a capability in plain words for server-written text
// ("Network ownership lookup" for lookup.asn): the stage catalog's name, the
// platform check's name, or as a last resort the code's words.
func CapabilityName(capability string) string {
	if n, ok := platformCapabilityNames[capability]; ok {
		return n
	}
	if st, ok := stage.Lookup(stage.Key(capability)); ok && st.Name != "" {
		return st.Name
	}
	return notifymsg.Words(capability)
}
