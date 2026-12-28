package dashboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrChanged: the dashboard was saved by another tab or person after the
// caller read it, so the caller's copy would replace work it never showed
// (docs/specs/dashboard-two-editors.md).
var ErrChanged = fmt.Errorf("%w: this dashboard was changed after you opened it", shared.ErrConflict)

// Revision names what a save replaces: name, description, columns and
// widgets. Two dashboards with the same content have the same revision. A new
// default, order, schedule or audience does not change it, so none of them
// makes a save look out of date.
func (d *Dashboard) Revision() string {
	raw, err := json.Marshal(struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Columns     int      `json:"columns"`
		Widgets     []Widget `json:"widgets"`
	}{d.name, d.description, d.columns, d.widgets})
	if err != nil {
		// Widgets come from JSON and marshal back; an empty revision matches
		// nothing, so a save is refused rather than let through.
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}
