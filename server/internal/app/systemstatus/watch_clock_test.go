package systemstatus

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// The server clock ran this far ahead and was set back: what the watcher
// stored meanwhile lies in the future.
const clockLead = 60 * 24 * time.Hour

func newDownBench(t *testing.T) (b *bench, up *bool) {
	b, up = newBench(t), new(bool)
	b.deps.PingRedis = func(context.Context) error {
		if *up {
			return nil
		}
		return errors.New("refused")
	}
	return b, up
}

func TestWatcherTellsAfterTheClockWasSetBack(t *testing.T) {
	t.Run("the fault began while the clock was ahead", func(t *testing.T) {
		b, _ := newDownBench(t)
		b.start()
		b.after(clockLead)
		b.told(0, "the first look")
		b.start()
		b.after(-clockLead)
		b.told(0, "the wait starts now")
		b.after(serviceHold)
		b.told(1, "down for as long as the hold")
	})
	t.Run("it was told while the clock was ahead", func(t *testing.T) {
		b, _ := newDownBench(t)
		b.start()
		b.after(clockLead)
		b.after(serviceHold)
		b.told(1, "told with the clock ahead")
		b.start()
		b.after(-clockLead)
		b.after(serviceHold)
		b.told(2, "the stored message does not count")
		b.after(5 * time.Minute)
		b.told(2, "told once, not at every check")
		b.after(RenotifyAfter)
		b.told(3, "the daily reminder works again")
	})
	t.Run("a small difference between two servers is no jump", func(t *testing.T) {
		b, _ := newDownBench(t)
		b.start()
		b.after(0)
		b.after(serviceHold)
		b.told(1, "down")
		b.start()
		b.after(-time.Minute)
		b.told(1, "nothing is told twice")
	})
}

func TestWatcherLogsAgainAfterTheClockWasSetBack(t *testing.T) {
	b, _ := newDownBench(t)
	var buf bytes.Buffer
	b.log = &logger.Logger{Logger: slog.New(slog.NewJSONHandler(&buf, nil))}
	b.start()
	b.after(clockLead)
	b.after(serviceHold)
	b.after(-clockLead)
	b.after(serviceHold)
	b.after(5 * time.Minute)
	if n := strings.Count(buf.String(), "system check degraded"); n != 2 {
		t.Fatalf("want one line with the clock ahead and one after it, got %d:\n%s", n, buf.String())
	}
}

// A success time in the future says nothing about the age of the backup.
func TestWatcherTellsAboutABackupTimeInTheFuture(t *testing.T) {
	b := newBench(t)
	b.cfg.BackupStatusFile = b.goodBackup(time.Hour, 0)
	b.start()
	b.after(0)
	b.goodBackup(-clockLead, 0)
	b.after(5 * time.Minute)
	b.told(0, "one miss is not a fault yet")
	b.after(unreadableHold)
	b.told(1, "a stopped backup would stay unnoticed until that time")
}
