package handler

// Idempotency-Key on the requests that start scan runs (see server/docs/architecture/scan-lifecycle.md):
// "Run now" (POST /scans/{id}/trigger) and quick scan (POST /scans/quick).
// A double click or a client retry after a slow answer used to start a
// second (and third) run. With a key, the first request starts the run and
// every repeat within the key's lifetime gets the same answer back
// (Idempotent-Replayed: true); nothing new starts.
//
// The key store is the durable one of the finding import and CI uploads
// (pkg/domain/idempotency): a key is scoped by organization, principal
// (user or API key), route and the key's hash, so one member's key never
// replays another member's answer. A key reused with another body is 422,
// a key whose first request still runs is 409, and a store that cannot be
// read fails closed (503, nothing started). A refused or failed request
// releases its key, so a retry runs again. A repeat is answered only while
// the caller may still start the run: the route's permission gate runs
// before this handler, and the data scope is checked again before the stored
// answer is sent (recheck). The stored answer is the complete one; what the
// caller may see of it is decided each time it is given out, for the person
// asking then (give).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// startKeyPending is how long the first request of a key holds it while it
// runs; a trigger answers within seconds.
const startKeyPending = 2 * time.Minute

// idempotentStart answers a request that starts a run, once per
// Idempotency-Key. Without the header it just runs start. body is the
// request body as read (its digest tells a repeat from a reuse of the key
// with another request). start returns the status and the answer to write,
// or an error that fail writes. A request with an invalid key, a key store
// that is down, a key in flight or reused is answered here and start does
// not run. recheck (nil for none) runs before a stored answer is replayed
// and decides whether the caller may still have it: the route's permission
// gate has already run for this request, and recheck covers what changed
// since in the caller's data scope. Its refusal goes to fail, and the
// stored answer is not sent. give writes an answer, a first or a stored one,
// as the caller of this request may see it.
func idempotentStart(w http.ResponseWriter, r *http.Request, store idempotency.Store, log *logger.Logger,
	route string, body []byte, start func() (int, any, error), recheck func(stored []byte) error,
	give func(status int, answer []byte), fail func(error),
) {
	key := r.Header.Get(idempotency.Header)
	if key == "" {
		status, out, err := start()
		if err != nil {
			fail(err)
			return
		}
		answer, err := json.Marshal(out)
		if err != nil {
			log.Warn("run start: answer not encodable", "route", route)
			answer = []byte("{}")
		}
		give(status, answer)
		return
	}
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("tenant_id is required").WriteJSON(w)
		return
	}
	scope, err := idempotency.NewScope(tid, importPrincipal(r), route, key)
	if err != nil {
		apierror.BadRequest("Idempotency-Key must be 1 to 128 printable ASCII characters").WriteJSON(w)
		return
	}
	if store == nil {
		log.Error("run start: Idempotency-Key sent but no key store is wired", "route", route)
		startStoreUnavailable(w)
		return
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	claim, existing, err := store.Claim(r.Context(), scope, startKeyPending)
	if err != nil {
		log.Error("run start: idempotency store", "route", route, "error", logger.SanitizeError(err))
		startStoreUnavailable(w)
		return
	}
	if existing != nil {
		switch {
		case existing.State != idempotency.StateDone:
			writeIdempotencyRefusal(w, true)
		case existing.RequestSHA256 != digest:
			writeIdempotencyRefusal(w, false)
		default:
			if recheck != nil {
				if err := recheck(existing.Response); err != nil {
					fail(err)
					return
				}
			}
			w.Header().Set("Idempotent-Replayed", "true")
			give(existing.Status, existing.Response)
		}
		return
	}
	status, out, err := start()
	// Not the request's context: a client that hangs up must not leave the
	// key pending, nor lose the answer of a run that did start.
	ctx := context.WithoutCancel(r.Context())
	if err != nil {
		if rerr := store.Release(ctx, claim); rerr != nil {
			log.Warn("run start: idempotency key not released; it expires on its own",
				"route", route, "error", logger.SanitizeError(rerr))
		}
		fail(err)
		return
	}
	// The answers of these routes are a few hundred bytes; a run that
	// started keeps its key either way, so a repeat never starts another.
	resp, err := json.Marshal(out)
	if err != nil || len(resp) > idempotency.MaxResponse {
		log.Warn("run start: answer too large or not encodable for its Idempotency-Key", "route", route)
		resp = []byte("{}")
	}
	if cerr := store.Complete(ctx, claim, digest, status, resp, nil); cerr != nil {
		log.Warn("run start: answer not stored for its Idempotency-Key", "route", route, "error", logger.SanitizeError(cerr))
	}
	// The stored bytes are what a repeat is given too: the first answer is
	// the same while the caller may see the same.
	give(status, resp)
}

// giveAsIs writes an answer that names nothing a data scope hides.
func giveAsIs(w http.ResponseWriter) func(int, []byte) {
	return func(status int, answer []byte) { writeJSON(w, status, json.RawMessage(answer)) }
}

// startStoreUnavailable is the fail-closed answer when the key store is
// down: nothing was started.
func startStoreUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(30))
	apierror.New(http.StatusServiceUnavailable, "IDEMPOTENCY_STORE_UNAVAILABLE",
		"The Idempotency-Key could not be checked; nothing was started. Retry later.").WriteJSON(w)
}
