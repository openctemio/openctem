package systemstatus

import (
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var errNoDestination = adminnotice.ErrNoChannel

func newTestWatcher(c *Collector, n *fakeNotifier, repo *consolesettingtest.Repo, log *logger.Logger) *Watcher {
	var r platformsetting.Repository
	if repo != nil {
		r = repo
	}
	return NewWatcher(c, n, r, time.Minute, log)
}
