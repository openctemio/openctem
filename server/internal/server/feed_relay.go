package server

// Feed relay (docs/rfcs/RFC-142-feed-relay.md): a platform with no outbound
// access receives its signed feeds through a designated platform sensor.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedrelay"
	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	signerclient "github.com/openctemio/openctem/server/internal/infra/signer"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// newFeedRelayService builds the relay. Relay mode is locked off while a
// feed bundle directory is configured (that directory is the only origin)
// or when no job signer signs the rounds.
func newFeedRelayService(cfg *config.Config, db *sql.DB, repos *Repositories, s *Services, log *logger.Logger) *feedrelay.Service {
	if db == nil || repos.PlatformSetting == nil || repos.Sensor == nil {
		return nil
	}
	fc := feedrelay.Config{WorkDir: filepath.Join(cfg.Scope.FeedCacheDir, "relay")}
	if len(cfg.Scope.ProgramFeedURLs) > 0 {
		fc.NotRelayed = []string{"program_feed"}
	}
	if cfg.Worker.VulnFeedBundleDir != "" {
		fc.Locked = "bundle_dir"
	}
	if sock := cfg.SensorConfig.SignerSocket; sock != "" {
		fc.Signer = signerclient.NewClient(sock, cfg.SensorConfig.SignerTimeout)
	}
	// Read at use: the limits service may be built after the relay.
	fc.AgeLimit = func(ctx context.Context) time.Duration {
		if s.FeedLimits == nil {
			return feedstatus.StaleAfterVulnfeed
		}
		return s.FeedLimits.Limits(ctx).Bundle()
	}
	repo := postgres.NewFeedRelayRoundRepository(&postgres.DB{DB: db})
	return feedrelay.NewService(fc, repo, repo, repos.Sensor, repos.PlatformSetting, s.SettingRecorder, log)
}

// registerRelayFeeds adds the feeds the relay serves: the vulnerability
// feed (with its side files) and the version check's release feed. The
// relay fetches the vulnerability feed from the release base URL in force
// only (the console setting, else VULNFEED_BASE_URL): the mirrors of direct
// mode would need to be in the job signer's allowlist too.
func registerRelayFeeds(cfg *config.Config, svc *Services, im *vulnfeed.Importer) {
	r := svc.FeedRelay
	if r == nil {
		return
	}
	if im != nil {
		vf := &feedrelay.VulnFeed{Importer: im, URLs: []string{strings.TrimRight(cfg.Worker.VulnFeedBaseURL, "/") + "/latest/download"}}
		// The release base URL in force (console or environment) at every
		// round.
		if svc.VulnFeedSources != nil {
			vf.Origin = svc.VulnFeedSources.RelayOrigin
		}
		r.AddFeed(vf)
		svc.FeedRelay.SetDirectDelivery(im)
	}
	if svc.VersionCheck != nil && svc.VersionCheck.Configured() {
		r.AddFeed(&feedrelay.VersionCheck{Service: svc.VersionCheck, URL: cfg.Worker.VersionCheckURL})
	}
}

// relayMode is the gate of the feed fetchers (nil service: never).
func relayMode(svc *Services) func(ctx context.Context) bool {
	if svc == nil || svc.FeedRelay == nil {
		return func(context.Context) bool { return false }
	}
	return svc.FeedRelay.RelayMode
}

// feedrelayVulnFeed is the relay feed name of the vulnerability feed.
const feedrelayVulnFeed = "vulnfeed"

// newFeedRelayHandler serves the relay routes (nil without the service).
func newFeedRelayHandler(svc *Services, log *logger.Logger) *handler.FeedRelayHandler {
	if svc == nil || svc.FeedRelay == nil {
		return nil
	}
	h := handler.NewFeedRelayHandler(svc.FeedRelay, log)
	h.SetInstallKind(os.Getenv("OPENCTEM_INSTALL_KIND"))
	return h
}
