package llm

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Authority is a certificate authority of a connection as people see it.
type Authority struct {
	Name string `json:"name"`
	// ExpiresOn is a day, YYYY-MM-DD.
	ExpiresOn string `json:"expires_on"`
	Expired   bool   `json:"expired"`
}

// ParseAuthorities reads the certificate authorities (PEM) of one connection: what
// it trusts, beside the system's, and how to show them. Nothing for no text.
// SECURITY: a private key pasted by mistake is named and never repeated.
func ParseAuthorities(text string) (*x509.CertPool, []Authority, error) {
	if text = strings.TrimSpace(text); text == "" {
		return nil, nil, nil
	}
	if strings.Contains(text, "PRIVATE KEY") {
		return nil, nil, fmt.Errorf("%w: this text holds a private key, which does not belong here and was not saved; paste only the certificate of the authority", ErrInvalidProvider)
	}
	roots, infos, err := httpsec.ParseCABundle([]byte(text))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: the certificate authority must be PEM text with at most %d certificates of authorities and %d KB, and nothing else",
			ErrInvalidProvider, httpsec.MaxCABundleCerts, httpsec.MaxCABundleBytes>>10)
	}
	today := time.Now().UTC().Format(time.DateOnly)
	list := make([]Authority, 0, len(infos))
	for _, c := range infos {
		list = append(list, Authority{Name: c.Subject, ExpiresOn: c.NotAfter, Expired: c.NotAfter < today})
	}
	return roots, list, nil
}

// Authorities are those of a stored text, none when it does not read.
func Authorities(text string) []Authority {
	_, list, _ := ParseAuthorities(text)
	return list
}
