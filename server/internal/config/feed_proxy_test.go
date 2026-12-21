package config

import (
	"strings"
	"testing"
)

// A proxy setting the clients would ignore stops the start, and the refusal
// never quotes the proxy password.
func TestValidate_FeedProxy(t *testing.T) {
	for name, tc := range map[string]struct{ key, proxy, wantErr string }{
		"unset":                {},
		"http proxy":           {proxy: "http://proxy.example.com:3128"},
		"https with creds":     {proxy: "https://feed:s3cr3t@10.20.0.5:8443"},
		"socks5":               {proxy: "socks5://feed:s3cr3t@proxy.example.com:1080"},
		"socks4 refused":       {proxy: "socks4://feed:s3cr3t@p:1080", wantErr: "http://, https:// or socks5://"},
		"no scheme refused":    {proxy: "proxy.example.com:3128", wantErr: "OPENCTEM_HTTPSEC_FEED_PROXY"},
		"path refused":         {proxy: "http://feed:s3cr3t@p:3128/x", wantErr: "no path"},
		"egress proxy":         {key: "OPENCTEM_EGRESS_PROXY", proxy: "http://u:s3cr3t@proxy.example.com:3128"},
		"egress proxy refused": {key: "OPENCTEM_EGRESS_PROXY", proxy: "ftp://u:s3cr3t@proxy.example.com", wantErr: "OPENCTEM_EGRESS_PROXY"},
		"https_proxy refused":  {key: "HTTPS_PROXY", proxy: "http://u:s3cr3t@169.254.169.254:80", wantErr: "HTTPS_PROXY"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"OPENCTEM_HTTPSEC_FEED_PROXY", "OPENCTEM_HTTPSEC_FEED_NO_PROXY", "OPENCTEM_EGRESS_PROXY",
				"OPENCTEM_EGRESS_NO_PROXY", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
				t.Setenv(k, "")
			}
			key := tc.key
			if key == "" {
				key = "OPENCTEM_HTTPSEC_FEED_PROXY"
			}
			t.Setenv(key, tc.proxy)
			c := minimalValidConfig()
			c.App.Env = EnvProduction
			c.Encryption.Key = "ab00112233445566778899aabbccddeeff00112233445566778899aabbccddee"
			c.Encryption.FingerprintKey = c.Encryption.Key
			err := c.validateBasic()
			if tc.wantErr == "" {
				if err != nil && strings.Contains(err.Error(), "PROXY") {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want %q, got %v", tc.wantErr, err)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("refusal quotes the password: %v", err)
			}
		})
	}
}
