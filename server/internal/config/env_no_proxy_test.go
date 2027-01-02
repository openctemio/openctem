package config

import (
	"strings"
	"testing"
)

// The values other tools accept in the standard proxy variables do not stop
// the start.
func TestValidate_StandardProxyVariables(t *testing.T) {
	for _, tc := range []struct{ proxy, noProxy string }{
		{"http://proxy.example.com:3128", "localhost,192.168.*"},
		{"http://proxy.example.com:3128", "git.corp.test:8443"},
		{"http://proxy.example.com:3128", "<local>"},
		{"http://proxy.example.com:3128", "my_host"},
		{"http://proxy.example.com:3128", "*"},
		{"10.20.0.1:3128", ".corp.test"},
	} {
		t.Run(tc.proxy+" "+tc.noProxy, func(t *testing.T) {
			for _, k := range []string{"OPENCTEM_HTTPSEC_FEED_PROXY", "OPENCTEM_HTTPSEC_FEED_NO_PROXY", "OPENCTEM_EGRESS_PROXY",
				"OPENCTEM_EGRESS_NO_PROXY", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
				t.Setenv(k, "")
			}
			t.Setenv("HTTPS_PROXY", tc.proxy)
			t.Setenv("NO_PROXY", tc.noProxy)
			c := minimalValidConfig()
			c.App.Env = EnvProduction
			c.Encryption.Key = "ab00112233445566778899aabbccddeeff00112233445566778899aabbccddee"
			c.Encryption.FingerprintKey = c.Encryption.Key
			if err := c.validateBasic(); err != nil && strings.Contains(err.Error(), "PROXY") {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}
