package systemstatus

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// WatchName is the controller's name.
const WatchName = "system-watch"

// StateKey is the platform_settings key of what was already told (written by
// the watcher).
const StateKey = "system_watch.state"

// RenotifyAfter is how long a standing warning waits before it is sent
// again; a worse level is sent at once.
const RenotifyAfter = 24 * time.Hour

// sensorsName is the row that stands for all sensors together.
const sensorsName = "sensors"

// contentPacksName is the row of the content packs' stored files.
const contentPacksName = "content_packs"

const (
	// serviceHold is how long a service must stay down before it is told: one
	// failed probe can be a restart.
	serviceHold = 2 * time.Minute
	// unreadableHold is how long a check may give no value before it is told.
	unreadableHold = 10 * time.Minute
)

var (
	metricsOnce    sync.Once
	storageFree    = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "openctem_system_storage_free_ratio", Help: "Free fraction of a configured data volume."}, []string{"volume"})
	storageLevelG  = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "openctem_system_storage_level", Help: "0 ok, 1 warning, 2 critical."}, []string{"volume"})
	backupAge      = prometheus.NewGauge(prometheus.GaugeOpts{Name: "openctem_system_backup_age_seconds", Help: "Age of the last successful backup; absent until one is reported."})
	backupLevelG   = prometheus.NewGauge(prometheus.GaugeOpts{Name: "openctem_system_backup_level", Help: "0 ok, 1 warning."})
	certExpiry     = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "openctem_system_certificate_expiry_seconds", Help: "Seconds until a certificate expires."}, []string{"name"})
	certLevelG     = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "openctem_system_certificate_level", Help: "0 ok, 1 warning, 2 critical."}, []string{"name"})
	databaseBytesG = prometheus.NewGauge(prometheus.GaugeOpts{Name: "openctem_system_database_bytes", Help: "Size of the connected database."})
)

func registerMetrics() {
	metricsOnce.Do(func() {
		prometheus.MustRegister(storageFree, storageLevelG, backupAge, backupLevelG, certExpiry, certLevelG, databaseBytesG)
	})
}

// check is one evaluated item.
type check struct {
	key, subject string
	level        int
	detail       string
	// hold is how long the level must last before it is told.
	hold time.Duration
	// unreadable: the check is configured and gave no value this time.
	unreadable bool
}

// unreadableKey is the memory key of "this check gives no value".
func unreadableKey(key string) string { return "unreadable:" + key }

// told is what the watcher remembers of one check.
type told struct {
	// Read is true once the check gave a value: only then its silence is a
	// fault and not a setting that never worked.
	Read bool `json:"read,omitempty"`
	// Since is when the check left ok; zero while it is ok.
	Since time.Time `json:"since,omitzero"`
	// SentLevel and SentAt are the last message that a channel accepted.
	SentLevel int       `json:"sent_level,omitempty"`
	SentAt    time.Time `json:"sent_at,omitzero"`
}

// at is t as it counts at now. A time stored while the server clock ran ahead
// says nothing: the fault then began now, and no message counts as sent. Without
// this the watcher would be silent until the clock reaches that time.
func (t told) at(now time.Time) told {
	if shared.StampedInFuture(t.Since, now) {
		t.Since = now
	}
	if shared.StampedInFuture(t.SentAt, now) {
		t.SentLevel, t.SentAt = LevelOK, time.Time{}
	}
	return t
}

type watchState struct {
	Checks map[string]told `json:"checks,omitempty"`
	// OutboundTold is the stored outbound setting whose hold was told.
	OutboundTold int `json:"outbound_told,omitempty"`
}

// logged is the last log line of a check; each process writes its own.
type logged struct {
	level int
	at    time.Time
}

// Watcher evaluates the snapshot on an interval, sets the metrics and tells
// the administrators when a check gets worse. It implements the controller
// interface (Name, Interval, Reconcile).
type Watcher struct {
	c        *Collector
	n        adminnotice.Deliverer
	memory   *adminnotice.Memory[watchState]
	log      *logger.Logger
	interval time.Duration
	now      func() time.Time
	// silent is nil until SetSilentSensors.
	silent *silentWatch

	mu     sync.Mutex
	logged map[string]logged
}

// NewWatcher creates the watcher. n may be nil (metrics and log only); repo
// may be nil (what was told is then forgotten at a restart).
func NewWatcher(c *Collector, n adminnotice.Deliverer, repo platformsetting.Repository, interval time.Duration, log *logger.Logger) *Watcher {
	registerMetrics()
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	log = log.With("controller", WatchName)
	return &Watcher{c: c, n: n, memory: adminnotice.NewMemory[watchState](repo, StateKey, log), log: log,
		interval: interval, now: time.Now, logged: map[string]logged{}}
}

// Name implements controller.Controller.
func (w *Watcher) Name() string { return WatchName }

// Exclusive makes the controller manager run the watcher on one replica only,
// so administrators are not told once per replica.
func (w *Watcher) Exclusive() bool { return true }

// Interval implements controller.Controller.
func (w *Watcher) Interval() time.Duration { return w.interval }

// Reconcile implements controller.Controller. It returns the number of
// checks above ok or without a value.
func (w *Watcher) Reconcile(ctx context.Context) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	snap := w.c.Collect(ctx)
	checks := w.publish(snap)
	mem := w.memory.Load(ctx)
	r := run{w: w, now: w.now().UTC(), prev: mem.Checks, next: map[string]told{}}
	n := 0
	for _, ck := range checks {
		if ck.level > LevelOK || ck.unreadable {
			n++
		}
		r.handle(ctx, ck)
	}
	told := r.tellHold(ctx, snap.Outbound, mem.OutboundTold)
	if snap.Outbound != nil {
		n++
	}
	w.memory.Save(ctx, watchState{Checks: r.next, OutboundTold: told})
	return n, w.tellSilent(ctx)
}

// publish sets the gauges and lists the checks.
func (w *Watcher) publish(s Snapshot) []check {
	out := make([]check, 0, len(s.Services)+len(s.Storage.Volumes)+len(s.Certificates)+2)
	for _, sv := range s.Services {
		if sv.Configured {
			out = append(out, serviceCheck(sv))
		}
	}
	for _, v := range s.Storage.Volumes {
		ck := check{key: "storage:" + v.Name, subject: "Free space on " + v.Name, unreadable: !v.OK}
		if v.OK {
			storageFree.WithLabelValues(v.Name).Set(v.FreeRatio)
			storageLevelG.WithLabelValues(v.Name).Set(float64(v.Level))
			ck.level = v.Level
			ck.detail = fmt.Sprintf("%.0f%% free (%s of %s)", v.FreeRatio*100, humanBytes(v.FreeB), humanBytes(v.TotalB))
		}
		out = append(out, ck)
	}
	if s.Storage.DatabaseOK {
		databaseBytesG.Set(float64(s.Storage.DatabaseB))
	}
	out = append(out, backupChecks(s.Backup)...)
	if s.Backup.Reported {
		backupAge.Set(float64(s.Backup.AgeSeconds))
	}
	backupLevelG.Set(float64(s.Backup.Level))
	for _, ce := range s.Certificates {
		ck := check{key: "cert:" + ce.Name, subject: "Certificate " + ce.Name, unreadable: !ce.OK}
		if ce.OK {
			certExpiry.WithLabelValues(ce.Name).Set(float64(ce.ExpiresInSecs))
			certLevelG.WithLabelValues(ce.Name).Set(float64(ce.Level))
			ck.level, ck.detail = ce.Level, fmt.Sprintf("expires in %d days", ce.ExpiresInSecs/86400)
		}
		out = append(out, ck)
	}
	return out
}

func serviceCheck(sv Service) check {
	ck := check{key: "service:" + sv.Name, subject: "Service " + sv.Name, hold: serviceHold}
	switch sv.Name {
	case sensorsName:
		ck.subject = "Sensors"
	case contentPacksName:
		ck.subject = "Content packs"
	}
	switch {
	case sv.OK:
	case sv.Code == CodeUnreadable:
		ck.unreadable = true
	case sv.Code == CodeMissingFiles:
		ck.level, ck.detail = sv.level(), fmt.Sprintf("the stored files of %d packs in use are missing", sv.Detail)
	case sv.Name == sensorsName:
		ck.level, ck.detail = LevelCritical, "every sensor is offline"
	case sv.Code == CodeUnhealthy:
		ck.level, ck.detail = LevelCritical, "answers with an error"
	default:
		ck.level, ck.detail = LevelCritical, "does not answer"
	}
	return ck
}

// backupChecks are the age of the newest backup and the outcome of the last
// run: a run can fail while the newest backup is still young.
func backupChecks(b Backup) []check {
	if !b.Configured {
		return nil
	}
	age := check{key: "backup", subject: "Database backup", unreadable: !b.Reported}
	if b.Reported {
		age.level, age.detail = b.Level, fmt.Sprintf("last success %d hours ago", b.AgeSeconds/3600)
	}
	lastRun := check{key: "backup_run", subject: "Database backup"}
	if b.LastFailed {
		lastRun.level, lastRun.detail = LevelWarning, "the last run failed"
	}
	return []check{age, lastRun}
}

// run is one pass over the checks.
type run struct {
	w          *Watcher
	now        time.Time
	prev, next map[string]told
	// stop: a delivery failed, so the rest waits for the next run instead of
	// waiting for the same destination again.
	stop bool
}

func (r *run) handle(ctx context.Context, ck check) {
	silent := unreadableKey(ck.key)
	if !ck.unreadable {
		delete(r.w.logged, silent)
		r.evaluate(ctx, ck, true)
		return
	}
	last, had := r.prev[ck.key]
	if had {
		r.next[ck.key] = last
	}
	r.evaluate(ctx, check{key: silent, subject: ck.subject, level: LevelWarning, hold: unreadableHold,
		detail: "could not check it, the check gives no value"}, last.Read)
}

// evaluate remembers the check's level and tells about it when it is due.
// tell false only logs.
func (r *run) evaluate(ctx context.Context, ck check, tell bool) {
	m := r.prev[ck.key].at(r.now)
	if ck.level == LevelOK {
		delete(r.w.logged, ck.key)
		r.next[ck.key] = told{Read: true}
		return
	}
	m.Read = true
	if m.Since.IsZero() {
		m.Since = r.now
	}
	defer func() { r.next[ck.key] = m }()
	if r.now.Sub(m.Since) < ck.hold {
		return
	}
	r.w.logDegraded(ck, r.now)
	if !tell || r.w.n == nil || r.stop {
		return
	}
	if ck.level <= m.SentLevel && r.now.Sub(m.SentAt) < RenotifyAfter {
		return
	}
	if err := r.w.deliver(ctx, ck); err != nil {
		r.stop = true
		if !errors.Is(err, adminnotice.ErrNoChannel) {
			r.w.log.Warn("system check message not delivered; it is tried again", "alert", "system_mail", "check", ck.key, "error", err)
		}
		return
	}
	m.SentLevel, m.SentAt = ck.level, r.now
}

// tellHold tells once per stored version that outbound connections are on
// hold, and returns the version told. A setting that is not read yet has no
// version and is not told.
func (r *run) tellHold(ctx context.Context, o *Outbound, last int) int {
	if o == nil || o.Version == 0 || o.Version == last || r.w.n == nil || r.stop {
		return last
	}
	const subject = "[WARNING] Outbound connections are on hold"
	const body = "<p>The saved outbound connections cannot be used, so connections that go through the proxy are on hold.</p>" +
		"<p>Open Outbound connections in the platform console to repair the setting.</p>"
	if err := r.w.n.DeliverAdmins(ctx, subject, body); err != nil {
		if !errors.Is(err, adminnotice.ErrNoChannel) {
			r.w.log.Warn("system check message not delivered; it is tried again", "alert", "system_mail", "check", "outbound", "error", err)
		}
		return last
	}
	return o.Version
}

func levelWord(level int) string {
	if level == LevelCritical {
		return "critical"
	}
	return "warning"
}

// logDegraded writes the WARN line when the check gets worse, and once a day
// while it lasts.
func (w *Watcher) logDegraded(ck check, now time.Time) {
	last, had := w.logged[ck.key]
	if had && !shared.StampedInFuture(last.at, now) && ck.level <= last.level && now.Sub(last.at) < RenotifyAfter {
		return
	}
	w.logged[ck.key] = logged{level: ck.level, at: now}
	w.log.Warn("system check degraded", "alert", "system_"+strings.SplitN(ck.key, ":", 2)[0], "check", ck.key,
		"level", levelWord(ck.level), "detail", ck.detail)
}

func (w *Watcher) deliver(ctx context.Context, ck check) error {
	word := levelWord(ck.level)
	subject := fmt.Sprintf("[%s] %s: %s", strings.ToUpper(word), ck.subject, ck.detail)
	body := fmt.Sprintf("<p>%s is at <strong>%s</strong>: %s.</p><p>Open the Health page in the platform console for the full picture.</p>",
		htmlEscape(ck.subject), word, htmlEscape(ck.detail))
	return w.n.DeliverAdmins(ctx, subject, body)
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

func humanBytes(b uint64) string {
	const u = 1024
	if b < u {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(u), 0
	for n := b / u; n >= u; n /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
