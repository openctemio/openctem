package systemstatus

import (
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var errNoDestination = errors.New("no destination")

func newTestWatcher(c *Collector, n *fakeNotifier, _ *consolesettingtest.Repo, log *logger.Logger) *Watcher {
	return NewWatcher(c, n, time.Minute, log)
}
