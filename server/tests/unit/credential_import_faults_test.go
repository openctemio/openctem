package unit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const plantedSecret = "Planted-Secret-42!"

func faultsKey() []byte { return []byte(strings.Repeat("k", 32)) }

// faultsService is the import service with a real encryption key.
func faultsService(t *testing.T) (*integration.CredentialImportService, *credImportMockExposureRepo, *credImportMockStateHistoryRepo) {
	t.Helper()
	svc, repo, history := newCredImportTestService()
	enc, err := crypto.NewCipher(faultsKey())
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecretProtector(credential.NewSecretProtector(enc, faultsKey()))
	return svc, repo, history
}

// asJSON is what a caller of the API sees.
func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// closeAll resolves every stored credential as a person does.
func closeAll(t *testing.T, repo *credImportMockExposureRepo) {
	t.Helper()
	for _, e := range repo.events {
		if e.State() == exposure.StateResolved {
			continue
		}
		if err := e.Resolve(shared.NewID(), "password changed"); err != nil {
			t.Fatal(err)
		}
	}
}

func day(offset int) string { return time.Now().UTC().AddDate(0, 0, offset).Format("2006-01-02") }

// A closed leak comes back only for new evidence. A source that is read every
// day repeats its old records every day; none of them reopens closed work.
func TestCredentialImport_ClosedLeakReopensOnlyForNewEvidence(t *testing.T) {
	stealer := func(date, secret string) credential.CredentialImport {
		c := validCredentialImport()
		c.Source = credential.CredentialSource{Type: credential.SourceTypeMalware, Name: "Feed", URL: "https://vpn.example.com/login"}
		c.DedupKey = credential.DedupKey{BreachDate: date}
		c.SecretValue = secret
		return c
	}
	tests := []struct {
		name          string
		first, second credential.CredentialImport
		reopens       bool
	}{
		{"same breach record", validCredentialImport(), validCredentialImport(), false},
		{"same record with its password", stealer(day(-30), "one"), stealer(day(-30), "one"), false},
		{"same undated record", stealer("", "one"), stealer("", "one"), false},
		{"other password, leaked before the closing", stealer(day(-30), "one"), stealer(day(-10), "two"), false},
		{"leaked after the closing", stealer(day(-30), "one"), stealer(day(1), "one"), true},
		{"other password, leaked on the day of the closing", stealer(day(-30), "one"), stealer(day(0), "two"), true},
		{"other password, no date", stealer("", "one"), stealer("", "two"), true},
		{"a date far in the future proves nothing", stealer(day(-30), "one"), stealer(day(400), "one"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, repo, history := faultsService(t)
			tenantID := shared.NewID()
			importOnce(t, svc, tenantID, tt.first)
			closeAll(t, repo)
			before := time.Now().UTC()
			time.Sleep(2 * time.Millisecond)

			res := importOnce(t, svc, tenantID, tt.second)
			if len(repo.events) != 1 {
				t.Fatalf("rows = %d, want the one stored leak", len(repo.events))
			}
			for _, e := range repo.events {
				if got := e.State() == exposure.StateActive; got != tt.reopens {
					t.Fatalf("reopened = %v, want %v (%s)", got, tt.reopens, asJSON(t, res))
				}
				if !e.LastSeenAt().After(before) {
					t.Fatal("last seen must move even when the leak stays closed")
				}
			}
			if tt.reopens != (res.Reactivated == 1) || tt.reopens == (res.Skipped == 1) {
				t.Fatalf("reactivated=%d skipped=%d", res.Reactivated, res.Skipped)
			}
			if tt.reopens && history.createCalls != 1 {
				t.Fatalf("history rows = %d, want 1", history.createCalls)
			}

			// Closed again, the same evidence is old news.
			closeAll(t, repo)
			if again := importOnce(t, svc, tenantID, tt.second); again.Reactivated != 0 {
				t.Fatal("the same evidence reopened the leak twice")
			}
		})
	}
}

// Two passwords of one account come in every run. Neither is new after it was
// seen once, whichever was stored last.
func TestCredentialImport_AlternatingPasswordsDoNotReopen(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	a, b := validCredentialImport(), validCredentialImport()
	a.SecretValue, b.SecretValue = "one", "two"
	importOnce(t, svc, tenantID, a)
	importOnce(t, svc, tenantID, b)
	closeAll(t, repo)
	for range 3 {
		if importOnce(t, svc, tenantID, a).Reactivated != 0 || importOnce(t, svc, tenantID, b).Reactivated != 0 {
			t.Fatal("a password seen before the closing reopened the leak")
		}
	}
}

func TestCredentialImport_ReopeningKeepsTheNewFacts(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	c := validCredentialImport()
	c.Source.Type = credential.SourceTypeMalware
	c.SecretValue = "old one"
	first := importOnce(t, svc, tenantID, c)
	closeAll(t, repo)
	c.SecretValue, c.DedupKey.BreachDate = plantedSecret, day(1)
	importOnce(t, svc, tenantID, c)

	id := first.Details[0].ID
	got, err := svc.RevealSecret(context.Background(), tenantID.String(), id, "")
	if err != nil || got != plantedSecret {
		t.Fatalf("stored password is not the one that reopened the leak (err %v)", err)
	}
	if d := repo.events[id].Details()["breach_date"]; d != day(1) {
		t.Fatalf("leak date = %v, want the new one", d)
	}
}

func TestCredentialImport_ReopeningCanBeTurnedOff(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	c := validCredentialImport()
	c.SecretValue = "one"
	importOnce(t, svc, tenantID, c)
	closeAll(t, repo)
	c.SecretValue = "two"
	req := validImportRequest(c)
	req.Options.ReactivateResolved = false
	res, err := svc.Import(context.Background(), tenantID.String(), req)
	if err != nil || res.Reactivated != 0 || res.Skipped != 1 {
		t.Fatalf("res=%s err=%v", asJSON(t, res), err)
	}
}

// Nothing sends an alert from the import, so the answer must not say one went out.
func TestCredentialImport_DoesNotClaimAnAlert(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	c := validCredentialImport()
	c.SecretValue = "one"
	importOnce(t, svc, tenantID, c)
	closeAll(t, repo)
	c.SecretValue = "two"
	res := importOnce(t, svc, tenantID, c)
	if res.Reactivated != 1 {
		t.Fatalf("setup: %s", asJSON(t, res))
	}
	if strings.Contains(asJSON(t, res), `"reactivated_alert_sent":true`) {
		t.Fatal("the result claims an alert that nothing sent")
	}
}

func TestCredentialImport_LogsHoldNoAccountOrSecret(t *testing.T) {
	var buf bytes.Buffer
	log := &logger.Logger{Logger: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	repo := newCredImportMockExposureRepo()
	svc := integration.NewCredentialImportService(repo, newCredImportMockStateHistoryRepo(), log)
	tenantID := shared.NewID()
	c := validCredentialImport()
	c.SecretValue = "one"
	importOnce(t, svc, tenantID, c)
	closeAll(t, repo)
	c.SecretValue = plantedSecret
	if importOnce(t, svc, tenantID, c).Reactivated != 1 {
		t.Fatal("setup: the leak did not reopen")
	}
	// The columns of this row are shifted: the password sits in the type.
	records := [][]string{
		{"identifier", "credential_type", "source_type"},
		{"an.vo@example.com", plantedSecret, "data_breach"},
		{"an.vo@example.com", "password", "data_breach"},
	}
	res, err := svc.ImportCSV(context.Background(), tenantID.String(), records, credential.DefaultImportOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "reactivated") {
		t.Fatal("no log of the reopening was captured")
	}
	for _, s := range []string{"user@example.com", "an.vo@example.com", plantedSecret} {
		if strings.Contains(buf.String(), s) {
			t.Fatalf("the log holds %q", s)
		}
	}
	if strings.Contains(asJSON(t, res), plantedSecret) {
		t.Fatal("the answer repeats a value from the refused row")
	}
}

func TestCredentialImportCSV_NamesEveryRefusedRow(t *testing.T) {
	svc, repo, _ := faultsService(t)
	records := [][]string{
		{"identifier", "credential_type", "source_type", "discovered_at", "breach_date"},
		{"a@example.com", "password", "data_breach", "2024-01-15", "2024"},
		{"b@example.com", "bogus", "data_breach", "", ""},
		{"c@example.com", "password", "bogus", "", ""},
		{"d@example.com", "password", "data_breach", "15/01/2024", ""},
		{"e@example.com", "password", "data_breach", "", "last summer"},
		{" ", "password", "data_breach", "", ""},
		{"f@example.com", "password", "data_breach", "", "2024-07-01"},
	}
	res, err := svc.ImportCSV(context.Background(), shared.NewID().String(), records, credential.DefaultImportOptions())
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 2 || len(repo.events) != 2 || res.Summary.ErrorCount != 5 || res.Summary.TotalProcessed != 7 {
		t.Fatalf("result: %s", asJSON(t, res))
	}
	var got struct {
		Errors []struct {
			Row   int
			Error string
		}
	}
	if err := json.Unmarshal([]byte(asJSON(t, res)), &got); err != nil {
		t.Fatal(err)
	}
	// The header is row 1, as a spreadsheet shows it.
	want := map[int]string{3: "credential_type", 4: "source_type", 5: "discovered_at", 6: "breach_date", 7: "identifier"}
	for _, e := range got.Errors {
		if want[e.Row] == "" || !strings.Contains(e.Error, want[e.Row]) {
			t.Fatalf("row %d: %q, want it to name %q", e.Row, e.Error, want[e.Row])
		}
		delete(want, e.Row)
	}
	if len(want) != 0 {
		t.Fatalf("rows not reported: %v", want)
	}
}

// The template and the documentation offer a secret_value column.
func TestCredentialImportCSV_KeepsThePasswordColumn(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	records := [][]string{
		{"identifier", "credential_type", "source_type", "secret_value"},
		{"a@example.com", "password", "data_breach", plantedSecret},
	}
	res, err := svc.ImportCSV(context.Background(), tenantID.String(), records, credential.DefaultImportOptions())
	if err != nil || res.Imported != 1 {
		t.Fatalf("%s %v", asJSON(t, res), err)
	}
	id := res.Details[0].ID
	if strings.Contains(asJSON(t, repo.events[id].Details()), plantedSecret) {
		t.Fatal("the password is stored in clear")
	}
	if got, err := svc.RevealSecret(context.Background(), tenantID.String(), id, ""); err != nil || got != plantedSecret {
		t.Fatalf("the password column was lost (err %v)", err)
	}
}

func TestCredentialImport_StealerLogAndCombolistAreKnownSources(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	mk := func(kind, site, list string) credential.CredentialImport {
		c := validCredentialImport()
		c.Source = credential.CredentialSource{Type: credential.SourceType(kind), URL: site}
		c.DedupKey = credential.DedupKey{BreachName: list}
		return c
	}
	importOnce(t, svc, tenantID, mk("stealer_log", "https://vpn.example.com", ""))
	importOnce(t, svc, tenantID, mk("stealer_log", "https://mail.example.com", ""))
	importOnce(t, svc, tenantID, mk("combolist", "", "list one"))
	importOnce(t, svc, tenantID, mk("combolist", "", "list two"))
	if len(repo.events) != 4 {
		t.Fatalf("rows = %d, want one per site and one per list", len(repo.events))
	}
	if again := importOnce(t, svc, tenantID, mk("combolist", "", "List One")); again.Updated != 1 {
		t.Fatalf("the same list again: %s", asJSON(t, again))
	}
}

func TestCredentialList_KindAndNameAreApart(t *testing.T) {
	svc, _, _ := faultsService(t)
	tenantID := shared.NewID()
	importOnce(t, svc, tenantID, validCredentialImport())
	res, err := svc.List(context.Background(), tenantID.String(), integration.CredentialListOptions{}, 1, 20)
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("%v", err)
	}
	got := asJSON(t, res.Items[0])
	if !strings.Contains(got, `"source_type":"data_breach"`) || !strings.Contains(got, `"source_name":"TestBreach"`) {
		t.Fatalf("item: %s", got)
	}
}

// A feed calls its password field whatever it likes. Only fields known to
// carry no secret are stored readable; every other one is sealed.
func TestCredentialImport_ExtraFieldsAreNeverStoredInClear(t *testing.T) {
	extra := map[string]any{
		"password": plantedSecret, "pass": plantedSecret, "pw 2": plantedSecret, "enc": plantedSecret,
		"score":        87,
		"country":      "VN",
		"computer":     map[string]any{"user": map[string]any{"pin": plantedSecret}},
		"infected_at":  []any{plantedSecret},
		"Password_Old": plantedSecret,
	}
	for _, store := range []bool{true, false} {
		svc, repo, _ := faultsService(t)
		svc.SetStoragePolicy(fixedStorage(store))
		tenantID := shared.NewID()
		c := validCredentialImport()
		c.Context.Extra = extra
		res := importOnce(t, svc, tenantID, c)
		id := res.Details[0].ID
		stored := asJSON(t, repo.events[id].Details())
		if strings.Contains(stored, plantedSecret) {
			t.Fatalf("store=%v: a password is stored in clear: %s", store, stored)
		}
		if !strings.Contains(stored, `"extra_score":87`) || !strings.Contains(stored, `"extra_country":"VN"`) {
			t.Fatalf("store=%v: harmless fields must stay readable: %s", store, stored)
		}
		if has := strings.Contains(stored, `"extra_enc":`); has != store {
			t.Fatalf("store=%v: sealed copy kept = %v", store, has)
		}
		item, err := svc.GetByID(context.Background(), tenantID.String(), id)
		if err != nil {
			t.Fatal(err)
		}
		view := asJSON(t, item)
		if strings.Contains(view, plantedSecret) || strings.Contains(view, `"extra_enc"`) {
			t.Fatalf("store=%v: the read shows the sealed fields: %s", store, view)
		}
		if !strings.Contains(view, `"pass"`) {
			t.Fatalf("store=%v: the read must name the fields that exist: %s", store, view)
		}
		if told := strings.Contains(asJSON(t, res), `"not_kept"`); told == store {
			t.Fatalf("store=%v: result must say what was not kept: %s", store, asJSON(t, res))
		}
	}
}

func TestCredentialImport_UpdateAllKeepsOlderSealedFields(t *testing.T) {
	svc, repo, _ := faultsService(t)
	tenantID := shared.NewID()
	c := validCredentialImport()
	c.Context.Extra = map[string]any{"pass": "one", "pin": plantedSecret}
	id := importOnce(t, svc, tenantID, c).Details[0].ID
	c.Context.Extra = map[string]any{"pass": "two"}
	req := validImportRequest(c)
	req.Options.DedupStrategy = credential.DedupStrategyUpdateAll
	if res, err := svc.Import(context.Background(), tenantID.String(), req); err != nil || res.Updated != 1 {
		t.Fatalf("%s %v", asJSON(t, res), err)
	}
	enc, err := crypto.NewCipher(faultsKey())
	if err != nil {
		t.Fatal(err)
	}
	got, err := credential.NewSecretProtector(enc, faultsKey()).OpenExtra(repo.events[id].Details())
	if err != nil || got["pass"] != "two" || got["pin"] != plantedSecret {
		t.Fatalf("sealed fields were lost (err %v)", err)
	}
}

// A password that is reported but neither reopens the leak nor replaces the
// stored one must not vanish without a word: the result says so, and the
// leak keeps an entry, once, without the password.
func TestCredentialImport_SaysWhenAPasswordIsNotStored(t *testing.T) {
	leak := func(date, secret string) credential.CredentialImport {
		c := validCredentialImport()
		c.Source = credential.CredentialSource{Type: credential.SourceTypeMalware, Name: "Feed"}
		c.DedupKey = credential.DedupKey{BreachDate: date}
		c.SecretValue = secret
		return c
	}
	tests := []struct {
		name     string
		closed   bool
		reopen   bool
		date     string
		wantText string
	}{
		{"older password on a closed leak", true, true, day(-10), "older password, leak stays closed"},
		{"reopening turned off", true, false, "", "new password, reopening is turned off, leak stays closed"},
		{"another password on an open leak", false, true, day(-10), "another password reported, not stored"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, repo, history := faultsService(t)
			tenantID := shared.NewID()
			id := importOnce(t, svc, tenantID, leak(day(-30), "one")).Details[0].ID
			if tt.closed {
				closeAll(t, repo)
			}
			state := repo.events[id].State()
			run := func() *credential.ImportResult {
				req := validImportRequest(leak(tt.date, plantedSecret))
				req.Options.ReactivateResolved = tt.reopen
				res, err := svc.Import(context.Background(), tenantID.String(), req)
				if err != nil || len(res.Errors) != 0 {
					t.Fatalf("%s %v", asJSON(t, res), err)
				}
				return res
			}

			// Without the entry the password would be lost: nothing is marked
			// as seen, and the next import tries again.
			history.createErr = errors.New("history store down")
			req := validImportRequest(leak(tt.date, plantedSecret))
			req.Options.ReactivateResolved = tt.reopen
			if res, err := svc.Import(context.Background(), tenantID.String(), req); err != nil || len(res.Errors) != 1 {
				t.Fatalf("a failed entry must fail the record: %s %v", asJSON(t, res), err)
			}
			history.createErr = nil

			if got := run().Details[0].Reason; got != tt.wantText {
				t.Fatalf("reason = %q, want %q", got, tt.wantText)
			}
			if repo.events[id].State() != state {
				t.Fatal("the state changed")
			}
			entries := history.histories[id]
			if len(entries) != 1 || !strings.Contains(entries[0].Reason(), tt.wantText) ||
				entries[0].PreviousState() != state || entries[0].NewState() != state {
				t.Fatalf("history entries = %d, want one that says why", len(entries))
			}
			if strings.Contains(entries[0].Reason(), plantedSecret) {
				t.Fatal("the history holds the password")
			}
			if got := run().Details[0].Reason; got == tt.wantText || len(history.histories[id]) != 1 {
				t.Fatalf("the same report was told twice (%q)", got)
			}
		})
	}
}

// Sealed fields written under another key cannot be kept next to new ones.
// The log says that they were replaced, with the id and nothing else.
func TestCredentialImport_LogsUnreadableSealedFields(t *testing.T) {
	var buf bytes.Buffer
	log := &logger.Logger{Logger: slog.New(slog.NewJSONHandler(&buf, nil))}
	repo := newCredImportMockExposureRepo()
	svc := integration.NewCredentialImportService(repo, newCredImportMockStateHistoryRepo(), log)
	protector := func(k string) *credential.SecretProtector {
		key := []byte(strings.Repeat(k, 32))
		enc, err := crypto.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		return credential.NewSecretProtector(enc, key)
	}
	tenantID := shared.NewID()
	c := validCredentialImport()
	c.Context.Extra = map[string]any{"oldfield": plantedSecret}
	svc.SetSecretProtector(protector("a"))
	id := importOnce(t, svc, tenantID, c).Details[0].ID

	svc.SetSecretProtector(protector("b"))
	c.Context.Extra = map[string]any{"newfield": plantedSecret}
	req := validImportRequest(c)
	req.Options.DedupStrategy = credential.DedupStrategyUpdateAll
	if res, err := svc.Import(context.Background(), tenantID.String(), req); err != nil || res.Updated != 1 {
		t.Fatalf("%s %v", asJSON(t, res), err)
	}
	var line string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "cannot be opened") {
			line = l
		}
	}
	if !strings.Contains(line, id) {
		t.Fatalf("no log line names the leak: %s", buf.String())
	}
	for _, s := range []string{plantedSecret, "oldfield", "newfield", "user@example.com"} {
		if strings.Contains(buf.String(), s) {
			t.Fatalf("the log holds %q", s)
		}
	}
}

type fixedStorage bool

func (f fixedStorage) StoresSecretValues(context.Context, shared.ID) bool { return bool(f) }

// Rows stored before the change still hold such fields in clear: no read
// shows them, whatever they are called.
func TestCredentialRead_MasksExtraFieldsStoredInClear(t *testing.T) {
	safe := credential.RedactDetails(map[string]any{
		"credential_type": "password", "extra_pass": plantedSecret, "extra_score": 87,
		"extra_box": map[string]any{"a": plantedSecret},
	})
	if got := asJSON(t, safe); strings.Contains(got, plantedSecret) || !strings.Contains(got, `"extra_score":87`) {
		t.Fatalf("read: %s", got)
	}
}
