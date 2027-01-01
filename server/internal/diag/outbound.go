package diag

import (
	"context"
	"database/sql"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/outboundproxy"
)

// checkOutboundConnections says whether this server, with its key, can use
// the outbound connections saved in the console. It reports no address, user
// name or password.
func (d Deps) checkOutboundConnections(ctx context.Context) Check {
	c := Check{ID: "outbound.connections", Name: "Outbound connections", Status: StatusPass,
		Summary: "No saved outbound connection is unusable."}
	err := d.readOnly(ctx, func(q Querier) error {
		var raw []byte
		err := q.QueryRowContext(ctx, `SELECT value FROM platform_settings WHERE key = $1`,
			outboundproxy.SettingKey).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if state := outboundproxy.CheckStored(raw, d.Encryptor); state != outboundproxy.StateOK {
			c.Status = StatusWarn
			c.Summary = "Outbound connections are saved but cannot be used; enter the proxy password again before or right after the upgrade."
			c.Fix = "Enter the password again and save in the console (System > Outbound connections), or choose the server settings there. Until then the server holds the connections that go through that proxy."
		}
		return nil
	})
	if err != nil {
		c.Status, c.Detail = StatusInfo, err.Error()
		c.Summary = "The saved outbound connections were not checked (the read failed)."
	}
	return c
}
