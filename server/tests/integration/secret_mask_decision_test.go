package integration

// A decision on a secret known by its mask only
// (docs/architecture/deduplication.md, "Decisions and results without code"):
// two secrets can have one mask, so the decision never moves to a result with
// the keyed hash.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func newSecretScans(t *testing.T) *lineScans {
	r := newV2RigWith(t, ingest.DefaultBlindingGuard(), func(svc *ingest.Service, _ *postgres.DB) {
		svc.SetSecretFingerprinter(vulnerability.NewSecretFingerprinter([]byte("secret-mask-server-secret-0123456789")))
	})
	return &lineScans{v2Rig: r, tn: r.newTenant("betterleaks")}
}

// masked is a secret of one rule and one mask; value "" is a sender that
// gives the mask only.
func masked(value string, line int) ctis.Finding {
	f := ctis.Finding{Type: ctis.FindingTypeSecret, Title: "Access key", RuleID: "access-key", Severity: ctis.SeverityHigh, AssetRef: "repo",
		Secret:   &ctis.SecretDetails{Type: "api_key", MaskedValue: "AKIA1234****"},
		Location: &ctis.FindingLocation{Path: "app/run.env", StartLine: line, EndLine: line}}
	if value != "" {
		sum := sha256.Sum256([]byte("sender-key:" + value))
		f.PartialFingerprints = map[string]string{"secretHMAC/v1": hex.EncodeToString(sum[:])}
	}
	return f
}

func TestSecretMask_DecisionNeverMovesToAHash(t *testing.T) {
	part := func(m *ctis.ReportMetadata) { m.CoverageType = ctis.CoverageIncremental }
	for name, c := range map[string]struct {
		send []ctis.Finding
		edit func(*ctis.ReportMetadata)
		all  int
	}{
		"one result, whole files":           {send: []ctis.Finding{masked("K1", 10)}, all: 2},
		"one result that moved":             {send: []ctis.Finding{masked("K1", 60)}, all: 2},
		"two secrets, the old line first":   {send: []ctis.Finding{masked("K1", 10), masked("K2", 90)}, all: 3},
		"two secrets, the other line first": {send: []ctis.Finding{masked("K2", 90), masked("K1", 10)}, all: 3},
		"a report of a change only":         {send: []ctis.Finding{masked("K1", 10)}, edit: part, all: 2},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSecretScans(t)
			s.ingest(s.whole(masked("", 10)))
			s.decide()
			before := s.decision()
			for _, when := range []string{"first report", "second report"} {
				r := s.whole(c.send...)
				if c.edit != nil {
					c.edit(&r.Metadata)
				}
				s.ingest(r)
				s.want(when, c.all, "10")
				if after := s.decision(); after != before {
					t.Fatalf("%s: the decided finding changed: %s, was %s", when, after, before)
				}
				s.linkedPairs(c.all - 1)
			}
		})
	}
}

// Whatever the mask shows: a placeholder, only the fixed start of its kind, or
// enough to tell most secrets apart.
func TestSecretMask_NoMaskMovesADecision(t *testing.T) {
	for _, mask := range []string{"****", "REDACTED", "AKIA****", "eyJhbGciOiJI****", "AKIA1234****"} {
		t.Run(mask, func(t *testing.T) {
			with := func(value string) ctis.Finding {
				f := masked(value, 10)
				f.Secret.MaskedValue = mask
				return f
			}
			s := newSecretScans(t)
			s.ingest(s.whole(with("")))
			s.decide()
			s.ingest(s.whole(with("K1")))
			s.want("the hash arrived", 2, "10")
			if got := s.status(10); got != "false_positive,new" {
				t.Fatalf("line 10 holds %s, want the decided finding and an open one", got)
			}
			s.linked(1)
		})
	}
}

// It is asked once: a decision on the finding with the hash holds for that
// secret, wherever it moves in the file.
func TestSecretMask_DecidedAgainWithTheHashStaysDecided(t *testing.T) {
	s := newSecretScans(t)
	s.ingest(s.whole(masked("", 10)))
	s.decide()
	s.ingest(s.whole(masked("K1", 10)))
	s.decide()
	for _, line := range []int{10, 60} {
		s.ingest(s.whole(masked("K1", line)))
		s.want(fmt.Sprintf("the secret at line %d", line), 2, "10,10")
	}
	s.linked(1)
}

// A sender that gives the mask only may mean another secret than the decided
// one: one open finding more, once. The check before sending does not call the
// mask known until then.
func TestSecretMask_ResultWithoutHashDoesNotTakeADecision(t *testing.T) {
	s := newSecretScans(t)
	s.ingest(s.whole(masked("", 10)))
	mask := s.text(`SELECT fingerprint FROM findings WHERE tenant_id = $1`)
	known := func(when string, want int) {
		t.Helper()
		res, err := s.svc.CheckFingerprints(context.Background(), s.collector(), ingest.CheckFingerprintsInput{Fingerprints: []string{mask}})
		if err != nil || len(res.Existing) != want {
			t.Fatalf("%s: known %+v, %v; want %d", when, res, err, want)
		}
	}
	s.ingest(s.whole(masked("K1", 10)))
	s.want("the hash arrived", 1, "none")
	known("not decided", 1)
	s.decide()
	known("decided on the hash", 0)
	for i := range 2 {
		s.ingest(s.whole(masked("", 90)))
		s.want(fmt.Sprintf("round %d, mask only", i), 2, "10")
		known("stored under the mask", 1)
	}
	if got := s.status(90); got != "new" {
		t.Fatalf("line 90 holds %s, want an open finding", got)
	}
	s.linked(1)
}

// An open finding has no decision to protect: it takes the hash as before.
func TestSecretMask_OpenFindingTakesTheHash(t *testing.T) {
	s := newSecretScans(t)
	s.ingest(s.whole(masked("", 10)))
	s.ingest(s.whole(masked("K1", 10)))
	s.want("the hash arrived", 1, "none")
}
