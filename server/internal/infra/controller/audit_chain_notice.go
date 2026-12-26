package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
)

// AuditChainStateKey is the platform_settings key of the breaks the
// administrators were told about (written by the controller).
const AuditChainStateKey = "audit_chain.told"

// adminChainID stands for the administrators' own audit log among the chains.
const adminChainID = "administrators"

const (
	// maxToldBreaks keeps the stored list under the 8 KB of one setting.
	maxToldBreaks = 300
	// chainNoticeTimeout bounds the delivery, which also happens when the
	// walk itself ran out of time.
	chainNoticeTimeout = time.Minute
)

// toldBreaks is what the administrators know: short hashes of the breaks, and
// how many more there were than fit.
type toldBreaks struct {
	Breaks []string `json:"breaks,omitempty"`
	More   int      `json:"more,omitempty"`
}

func (t toldBreaks) total() int { return len(t.Breaks) + t.More }

func shortHash(s string, n int) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:n]
}

// chainTag marks a chain inside a stored break.
func chainTag(chain string) string { return shortHash(chain, 6) }

// chainWalk is what one run saw.
type chainWalk struct {
	breaks map[string][]audit.ChainBreak // by chain
	// verified are the chains walked to their end, listed all that exist.
	verified map[string]bool
	listed   []string
}

// tell sends one message about the breaks nobody was told about. What was
// told is stored only after a channel accepted the message, so a failed one
// is sent by the next run.
func (c *AuditChainVerifyController) tell(ctx context.Context, w chainWalk) {
	if c.config.Notifier == nil || c.told == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), chainNoticeTimeout)
	defer cancel()

	prev := c.told.Load(ctx)
	known := make(map[string]bool, len(prev.Breaks))
	for _, b := range prev.Breaks {
		known[b] = true
	}
	var now, kept []string
	fresh := map[string]int{} // chain -> breaks not told yet
	for chain, breaks := range w.breaks {
		for _, b := range breaks {
			id := chainTag(chain) + ":" + shortHash(breakKey(chain, b), 12)
			now = append(now, id)
			if known[id] {
				kept = append(kept, id)
			} else {
				fresh[chain]++
			}
		}
	}
	// A chain that was not verified this time keeps its known breaks.
	unverified := map[string]bool{}
	for _, chain := range w.listed {
		if !w.verified[chain] {
			unverified[chainTag(chain)] = true
		}
	}
	for _, b := range prev.Breaks {
		if tag, _, _ := strings.Cut(b, ":"); unverified[tag] {
			now, kept = append(now, b), append(kept, b)
		}
	}

	due := len(fresh) > 0
	if prev.More > 0 {
		// Not every break fits the memory: more of them than before is news.
		due = len(now) > prev.total()
	}
	if !due {
		switch {
		case prev.More == 0:
			c.told.Save(ctx, packBreaks(kept))
		case len(unverified) == 0:
			c.told.Save(ctx, packBreaks(now)) // fewer than before: some were repaired
		}
		return
	}
	if err := c.config.Notifier.DeliverAdmins(ctx, "[CRITICAL] Audit log: entries were changed or are missing", chainMessage(fresh)); err != nil {
		if !errors.Is(err, adminnotice.ErrNoChannel) {
			c.logger.Error("audit chain message not delivered; the next run sends it", "error", err)
		}
		if prev.More == 0 {
			c.told.Save(ctx, packBreaks(kept))
		}
		return
	}
	c.told.Save(ctx, packBreaks(now))
}

func packBreaks(ids []string) toldBreaks {
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) <= maxToldBreaks {
		return toldBreaks{Breaks: ids}
	}
	return toldBreaks{Breaks: ids[:maxToldBreaks:maxToldBreaks], More: len(ids) - maxToldBreaks}
}

// chainMessage says which kind of log and how many entries. It names no
// organization, person or row: the webhook can end in a chat with guests.
func chainMessage(fresh map[string]int) string {
	var parts []string
	total, orgs := 0, 0
	for chain, n := range fresh {
		total += n
		if chain != adminChainID && chain != auditdom.SystemChainTenantID.String() {
			orgs++
		}
	}
	if fresh[adminChainID] > 0 {
		parts = append(parts, "the log of the platform's administrators")
	}
	if fresh[auditdom.SystemChainTenantID.String()] > 0 {
		parts = append(parts, "the sign-in log")
	}
	switch {
	case orgs == 1:
		parts = append(parts, "the log of one organization")
	case orgs > 1:
		parts = append(parts, fmt.Sprintf("the logs of %d organizations", orgs))
	}
	entries := fmt.Sprintf("%d entries do", total)
	if total == 1 {
		entries = "1 entry does"
	}
	where := ""
	if orgs > 0 {
		where = "In the platform console, open the organization's page, tab Audit chain: it shows what is wrong with each entry. "
	}
	return fmt.Sprintf("<p>%s not match the audit log's hash chain: <strong>%s</strong>.</p>"+
		"<p>Somebody changed or removed entries in the database, or an older copy was restored, "+
		"or they come from an old version of the platform.</p>"+
		"<p>%sThe server log names each organization and entry (alert=audit_chain_break).</p>",
		entries, strings.Join(parts, ", "), where)
}
