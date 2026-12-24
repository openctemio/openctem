package ticketmap

import (
	"testing"

	ticketmapdom "github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestMapping_LinkBesideASecret(t *testing.T) {
	linksample.Check(t, renderOptions(true).Redact)
	linksample.Check(t, func(s string) string {
		return wikiTable(ticketmapdom.Table{Header: []string{"a"}, Rows: [][]string{{s}}})
	})
}
