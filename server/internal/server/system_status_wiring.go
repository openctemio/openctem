package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	contentpackapp "github.com/openctemio/openctem/server/internal/app/contentpack"
	"github.com/openctemio/openctem/server/internal/app/outboundproxy"
	"github.com/openctemio/openctem/server/internal/app/platformalert"
	"github.com/openctemio/openctem/server/internal/app/platformemail"
	"github.com/openctemio/openctem/server/internal/app/systemstatus"
	"github.com/openctemio/openctem/server/internal/app/versioncheck"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/version"
)

// systemCollectorConfig is what the System page and the doctor command check
// on this host: the data paths, the backup status file, the certificate files
// and the two health URLs, all from the operator's settings.
func systemCollectorConfig(cfg *config.Config) systemstatus.Config {
	paths := systemstatus.ParseNamed(cfg.System.StoragePaths)
	if cfg.System.StoragePaths == "" {
		if cfg.Storage.Provider == "local" && cfg.Storage.LocalPath != "" {
			paths = append(paths, systemstatus.NamedPath{Name: "attachments", Value: cfg.Storage.LocalPath})
		}
		if d := cfg.SensorConfig.TransportV3.CADir; d != "" {
			paths = append(paths, systemstatus.NamedPath{Name: "sensor-ca", Value: d})
		}
	}
	caFile := cfg.SensorConfig.TransportV3.CACertFile
	if caFile == "" && cfg.SensorConfig.TransportV3.CADir != "" {
		caFile = filepath.Join(cfg.SensorConfig.TransportV3.CADir, "sensor-ca.pem")
	}
	return systemstatus.Config{
		StoragePaths: paths, BackupStatusFile: cfg.System.BackupStatusFile,
		TLSCertFiles: systemstatus.ParseNamed(cfg.System.TLSCertFiles), SensorCAFile: caFile,
		WebHealthURL: cfg.System.WebHealthURL, GatewayHealthURL: cfg.System.GatewayHealthURL,
	}
}

// newSystemCollector wires the System page (RFC-114) to the API's own reads.
// pingRedis, ob and packs may be nil.
func newSystemCollector(cfg *config.Config, db *sql.DB, pingRedis func(ctx context.Context) error, vc *versioncheck.Service, ob *outboundproxy.Service, packs *contentpackapp.PlatformService) *systemstatus.Collector {
	d := systemstatus.Deps{
		PingDB: db.PingContext,
		DatabaseSize: func(ctx context.Context) (int64, error) {
			var n int64
			err := db.QueryRowContext(ctx, `SELECT pg_database_size(current_database())`).Scan(&n)
			return n, err
		},
		PingRedis: pingRedis,
		Sensors: func(ctx context.Context) (int64, int64, error) {
			ops, err := postgres.ReadOpsSnapshot(ctx, db)
			if err != nil {
				return 0, 0, err
			}
			var total, online int64
			for _, s := range ops.Sensors {
				total += s.Count
				if s.Health == "online" {
					online += s.Count
				}
			}
			return total, online, nil
		},
		RunningVer: func() (string, string) {
			v := version.Get()
			return v.Version, v.Channel
		},
	}
	if ob != nil {
		d.Outbound = func() *systemstatus.Outbound { return outboundHold(ob.Hold()) }
	}
	if packs != nil {
		d.MissingContentFiles = packs.MissingFiles
	}
	if vc != nil {
		d.VersionCheck = func(ctx context.Context) (systemstatus.VersionCheck, error) {
			v, err := vc.View(ctx)
			if err != nil {
				return systemstatus.VersionCheck{}, err
			}
			return systemstatus.VersionCheck{
				Enabled: v.Enabled, Configured: v.Configured, LastAttemptAt: v.LastAttemptAt, LastError: v.LastError,
				AppliedAt: v.AppliedAt,
				Latest:    v.Latest, UpdateAvailable: v.UpdateAvailable, Advisories: len(v.Advisories),
				Severity: v.Severity, Stale: v.Stale,
			}, nil
		}
	}
	return systemstatus.New(systemCollectorConfig(cfg), d)
}

// systemMailer is the e-mail to the active platform administrators through the
// system SMTP sender.
type systemMailer struct {
	admins admin.Repository
	email  interface {
		SendReport(ctx context.Context, tenantID string, to []string, subject, htmlBody string) error
	}
	settings interface {
		Get(ctx context.Context) (platformemail.Settings, error)
	}
	appName string
}

// mailTimeout bounds one message to the mail server.
const mailTimeout = 30 * time.Second

// ID implements platformalert.Channel.
func (m systemMailer) ID() string { return platformalert.DestinationEmail }

// Status implements platformalert.Channel. The messages go somewhere else when
// the mail server or the sender changes; who is an administrator does not
// count.
func (m systemMailer) Status(ctx context.Context) (platformalert.ChannelStatus, error) {
	st, err := m.settings.Get(ctx)
	if err != nil {
		return platformalert.ChannelStatus{}, fmt.Errorf("read e-mail settings: %w", err)
	}
	if !st.Enabled || st.Host == "" {
		return platformalert.ChannelStatus{}, nil
	}
	to, err := m.recipients(ctx)
	if err != nil {
		return platformalert.ChannelStatus{}, err
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%s|%d|%s|%s", st.Host, st.Port, st.Username, st.From))
	return platformalert.ChannelStatus{On: len(to) > 0, Address: hex.EncodeToString(sum[:8]), Recipients: len(to)}, nil
}

func (m systemMailer) recipients(ctx context.Context) ([]string, error) {
	list, err := m.admins.ListActive(ctx)
	if err != nil {
		return nil, fmt.Errorf("list administrators: %w", err)
	}
	to := make([]string, 0, len(list))
	for _, a := range list {
		to = append(to, a.Email())
	}
	return to, nil
}

// Send implements platformalert.Channel.
func (m systemMailer) Send(ctx context.Context, subject, body string) error {
	to, err := m.recipients(ctx)
	if err != nil {
		return err
	}
	if len(to) == 0 {
		return adminnotice.ErrNoChannel
	}
	name := m.appName
	if name == "" {
		name = defaultAppName
	}
	subject = strings.NewReplacer("\r", "", "\n", "").Replace(fmt.Sprintf("[%s] %s", name, subject))
	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	if err := m.email.SendReport(ctx, "", to, subject, body); err != nil {
		// The mail server's own text can hold an address: only a fixed word
		// leaves.
		return &adminnotice.DeliveryError{Code: mailCode(err)}
	}
	return nil
}

// mailCode names why the mail server did not take a message.
func mailCode(err error) string {
	switch email.ClassifySendError(err) {
	case email.ReasonUnknownAuthority, email.ReasonHostnameMismatch, email.ReasonCertInvalid, email.ReasonTLSFailed:
		return adminnotice.CodeCertificate
	case email.ReasonAuthFailed, email.ReasonAuthRequired, email.ReasonAuthNeedsTLS, email.ReasonAuthNotOffered, email.ReasonAuthMethod:
		return adminnotice.CodeSignIn
	case email.ReasonSenderRejected, email.ReasonRelayDenied:
		return adminnotice.CodeAddressRefused
	case email.ReasonTimeout:
		return adminnotice.CodeTooSlow
	case email.ReasonHostRejected:
		if errors.Is(err, httpsec.ErrUnresolvable) {
			return adminnotice.CodeNameNotFound
		}
		return adminnotice.CodeNotAllowed
	}
	return adminnotice.ConnectionCode(err)
}

// outboundHold is nil while the setting in force can be used.
func outboundHold(state string, version int, held []httpsec.Class) *systemstatus.Outbound {
	if state == outboundproxy.StateOK {
		return nil
	}
	o := &systemstatus.Outbound{State: state, Version: version, HeldClasses: make([]string, 0, len(held))}
	for _, c := range held {
		o.HeldClasses = append(o.HeldClasses, string(c))
	}
	return o
}
