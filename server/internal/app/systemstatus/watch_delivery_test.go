package systemstatus

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// bench is a watcher on a controlled clock.
type bench struct {
	t    *testing.T
	dir  string
	now  time.Time
	cfg  Config
	deps Deps
	n    *fakeNotifier
	repo *consolesettingtest.Repo
	log  *logger.Logger
	w    *Watcher
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, dir: t.TempDir(), now: t0, n: &fakeNotifier{}, repo: consolesettingtest.NewRepo(), log: logger.NewNop()}
	b.deps.Now = func() time.Time { return b.now }
	return b
}

// start builds the watcher; calling it again is a restart of the API.
func (b *bench) start() {
	b.w = newTestWatcher(New(b.cfg, b.deps), b.n, b.repo, b.log)
	b.w.now = b.deps.Now
}

// after moves the clock and runs the watcher once.
func (b *bench) after(d time.Duration) {
	b.t.Helper()
	b.now = b.now.Add(d)
	if _, err := b.w.Reconcile(context.Background()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) told(want int, why string) {
	b.t.Helper()
	if len(b.n.subjects) != want {
		b.t.Fatalf("%s: want %d messages, got %d: %q", why, want, len(b.n.subjects), b.n.subjects)
	}
}

func (b *bench) backup(lines string) string {
	return write(b.t, b.dir, "backup.prom", lines)
}

func (b *bench) goodBackup(age time.Duration, exit int) string {
	return b.backup("openctem_backup_last_exit_code " + itoa(exit) + "\nopenctem_backup_last_success_timestamp_seconds " +
		itoa(int(b.now.Add(-age).Unix())) + "\n")
}

func TestWatcherTellsAboutAStoppedService(t *testing.T) {
	b := newBench(t)
	up := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	b.cfg.WebHealthURL = srv.URL
	b.start()

	b.after(0)
	b.told(0, "one failed probe can be a restart")
	b.after(5 * time.Minute)
	b.told(1, "the service is still down")
	if s := b.n.subjects[0]; !strings.Contains(s, "CRITICAL") || !strings.Contains(s, "web") || strings.Contains(s, srv.URL) {
		t.Fatalf("subject = %q", s)
	}
	b.after(5 * time.Minute)
	b.told(1, "nothing changed")
	up = true
	b.after(5 * time.Minute)
	up = false
	b.after(5 * time.Minute)
	b.told(1, "a new fault starts its own wait")
	b.after(5 * time.Minute)
	b.told(2, "down again after a recovery")
}

func TestWatcherIgnoresOneFailedProbe(t *testing.T) {
	b := newBench(t)
	fail := true
	b.deps.PingRedis = func(context.Context) error {
		if fail {
			return errors.New("refused")
		}
		return nil
	}
	b.start()
	b.after(0)
	fail = false
	b.after(5 * time.Minute)
	b.told(0, "a restart is not a fault")
}

func TestWatcherTellsWhenEverySensorIsOffline(t *testing.T) {
	b := newBench(t)
	online := int64(0)
	b.deps.Sensors = func(context.Context) (int64, int64, error) { return 3, online, nil }
	b.start()
	b.after(0)
	b.after(5 * time.Minute)
	b.told(1, "every sensor is offline")
	if !strings.Contains(strings.ToLower(b.n.subjects[0]), "sensors") {
		t.Fatalf("subject = %q", b.n.subjects[0])
	}
}

func TestWatcherTellsAboutContentPacksWithoutFiles(t *testing.T) {
	b := newBench(t)
	missing := int64(2)
	b.deps.MissingContentFiles = func(context.Context) (int64, error) { return missing, nil }
	b.start()
	b.after(0)
	b.after(5 * time.Minute)
	b.told(1, "two packs lost their files")
	if s := b.n.subjects[0]; !strings.Contains(s, "WARNING") || !strings.Contains(s, "Content packs") || !strings.Contains(s, "2 packs") {
		t.Fatalf("subject = %q", s)
	}
	missing = 0
	b.after(5 * time.Minute)
	b.told(1, "the files are back")
}

func TestWatcherTellsAboutAFailedBackupRun(t *testing.T) {
	b := newBench(t)
	b.cfg.BackupStatusFile = b.goodBackup(2*time.Hour, 1)
	b.start()
	b.after(0)
	b.told(1, "the last run failed although the newest backup is young")
	if s := b.n.subjects[0]; !strings.Contains(s, "failed") {
		t.Fatalf("subject = %q", s)
	}

	never := newBench(t)
	never.cfg.BackupStatusFile = never.backup("openctem_backup_last_exit_code 1\n")
	never.start()
	never.after(0)
	never.told(1, "the first run failed: there is no success time at all")
}

func TestWatcherTriesAgainWhenNothingWasDelivered(t *testing.T) {
	for name, cause := range map[string]error{"refused": errors.New("mail server refused"), "no destination": errNoDestination} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.cfg.BackupStatusFile = b.goodBackup(30*time.Hour, 0)
			b.n.err = cause
			b.start()
			b.after(0)
			b.told(0, "nothing accepted the message")
			b.n.err = nil
			b.after(5 * time.Minute)
			b.told(1, "the next run sends what was not delivered")
			b.after(5 * time.Minute)
			b.told(1, "delivered once")
		})
	}
}

func TestWatcherStopsAfterAFailedDelivery(t *testing.T) {
	b := newBench(t)
	b.cfg.BackupStatusFile = b.goodBackup(30*time.Hour, 1)
	b.n.err = errors.New("timeout")
	b.start()
	b.after(0)
	if b.n.tries != 1 {
		t.Fatalf("a destination that does not answer is asked once a run, got %d", b.n.tries)
	}
}

func TestWatcherRemembersAcrossARestart(t *testing.T) {
	b := newBench(t)
	b.cfg.BackupStatusFile = b.goodBackup(30*time.Hour, 0)
	b.start()
	b.after(0)
	b.told(1, "stale backup")
	b.start()
	b.after(5 * time.Minute)
	b.told(1, "a restart repeats nothing")
	b.start()
	b.after(RenotifyAfter)
	b.told(2, "the daily reminder survives a restart")
}

func TestWatcherWorksWhileItsMemoryCannotBeStored(t *testing.T) {
	b := newBench(t)
	b.repo = nil
	b.cfg.BackupStatusFile = b.goodBackup(30*time.Hour, 0)
	b.start()
	b.after(0)
	b.after(5 * time.Minute)
	b.told(1, "told once, remembered in memory")
}

func TestWatcherTellsWhenACheckStopsBeingReadable(t *testing.T) {
	cases := map[string]func(b *bench) (breakIt func()){
		"backup": func(b *bench) func() {
			p := b.goodBackup(time.Hour, 0)
			b.cfg.BackupStatusFile = p
			return func() { _ = os.Remove(p) }
		},
		"backup without a time": func(b *bench) func() {
			b.cfg.BackupStatusFile = b.goodBackup(time.Hour, 0)
			return func() { b.backup("") }
		},
		"certificate": func(b *bench) func() {
			p := write(b.t, b.dir, "c.pem", string(certPEM(b.t, t0.Add(100*24*time.Hour), false)))
			b.cfg.TLSCertFiles = []NamedPath{{"edge", p}}
			return func() { _ = os.Remove(p) }
		},
		"volume": func(b *bench) func() {
			d := filepath.Join(b.dir, "vol")
			if err := os.Mkdir(d, 0o700); err != nil {
				b.t.Fatal(err)
			}
			b.cfg.StoragePaths = []NamedPath{{"data", d}}
			return func() { _ = os.Remove(d) }
		},
		"content packs": func(b *bench) func() {
			var err error
			b.deps.MissingContentFiles = func(context.Context) (int64, error) { return 0, err }
			return func() { err = errors.New("no answer") }
		},
		"sensors": func(b *bench) func() {
			var err error
			b.deps.Sensors = func(context.Context) (int64, int64, error) { return 1, 1, err }
			return func() { err = errors.New("no answer") }
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			breakIt := setup(b)
			b.start()
			b.after(0)
			before := len(b.n.subjects) // a nearly full test disk warns by itself
			breakIt()
			b.after(5 * time.Minute)
			b.told(before, "one miss is not a fault yet")
			b.start() // the wait survives a restart
			b.after(10 * time.Minute)
			b.told(before+1, "the check gives no value any more")
			if s := b.n.subjects[before]; !strings.Contains(s, "could not check") {
				t.Fatalf("subject = %q", s)
			}
		})
	}
}

func TestWatcherLogsACheckThatNeverWorked(t *testing.T) {
	b := newBench(t)
	var buf bytes.Buffer
	b.log = &logger.Logger{Logger: slog.New(slog.NewJSONHandler(&buf, nil))}
	b.cfg.TLSCertFiles = []NamedPath{{"edge", filepath.Join(b.dir, "none.pem")}}
	b.start()
	b.after(0)
	b.after(15 * time.Minute)
	b.told(0, "a file that was never there is a setting, not a fault")
	if n := strings.Count(buf.String(), "system_unreadable"); n != 1 {
		t.Fatalf("want one log line about it, got %d:\n%s", n, buf.String())
	}
	if strings.Contains(buf.String(), b.dir) {
		t.Fatal("the log line shows a file path")
	}
}
