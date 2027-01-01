package postgres

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// shownText is a scan destination for what a scanner said about a finding, in a
// row that goes to a reader as it is read (a list, a figure, a notice): the
// values it quotes from code are hidden, as everywhere the text is shown. NULL
// gives the empty string.
//
// SECURITY: use shown(&row.Title) for a title or a message of a finding in such
// a row. A read that fills the finding itself, or compares the text, takes it as
// it is stored.
type shownText string

func shown(s *string) *shownText { return (*shownText)(s) }

// Scan implements sql.Scanner.
func (t *shownText) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*t = ""
	case string:
		*t = shownText(safetext.RedactSecrets(v))
	case []byte:
		*t = shownText(safetext.RedactSecrets(string(v)))
	default:
		return fmt.Errorf("scan text: unexpected %T", src)
	}
	return nil
}
