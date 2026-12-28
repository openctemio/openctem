package postgres

// One lookup of names for a page, names of people who left, and an erasure
// that fails halfway (docs/specs/via-person-and-names.md, R7 and R8).

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// nameCounter opens connections that count the queries on former names.
type nameCounter struct {
	driver.Connector
	n atomic.Int32
}

type nameCountingConn struct {
	driver.Conn
	c *nameCounter
}

func (c *nameCounter) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return nameCountingConn{Conn: conn, c: c}, nil
}

func (c nameCountingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "user_former_names") {
		c.c.n.Add(1)
	}
	inner, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return inner.QueryContext(ctx, q, args)
}

func TestNameOfTheTime_OneLookupForAPage(t *testing.T) {
	const entries, people = 200, 50
	f := newLabelFixture(t)
	ctx := context.Background()
	ids := make([]shared.ID, people)
	for i := range ids {
		ids[i] = shared.NewID()
		f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, ids[i].String(), "names-"+ids[i].String()+"@it.test", fmt.Sprintf("Before %d", i))
		t.Cleanup(func() { _, _ = f.db.DB.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, ids[i].String()) })
	}
	want := map[shared.ID]string{}
	rows := make([]shared.ID, 0, entries)
	for n := range entries {
		i := n % people
		if n == entries/2 { // everybody is renamed halfway
			f.exec(`UPDATE users SET name = replace(name, 'Before', 'After') WHERE id = ANY($1::uuid[])`, pq.Array(idStrings(ids)))
		}
		id := shared.NewID()
		c := vialabel.With(ctx, vialabel.Connected(f.tenant, ids[i], "https://assistant.example/client.json", "Desk Assistant"))
		if _, err := f.db.ExecContext(c, insertActivitySQL, id.String(), f.tenant.String(), f.finding.String(), ids[i].String()); err != nil {
			t.Fatal(err)
		}
		want[id] = fmt.Sprintf("Before %d", i)
		if n >= entries/2 {
			want[id] = fmt.Sprintf("After %d", i)
		}
		rows = append(rows, id)
	}

	conn, err := pq.NewConnector(testdb.URL())
	if err != nil {
		t.Fatal(err)
	}
	counter := &nameCounter{Connector: conn}
	raw := sql.OpenDB(counter)
	defer func() { _ = raw.Close() }()
	db := &DB{DB: raw}

	start := time.Now()
	shown := map[shared.ID]string{}
	for no := 1; no <= 2; no++ {
		page, err := NewFindingActivityRepository(db).ListByFinding(ctx, f.finding, f.tenant, vulnerability.NewFindingActivityFilter(), pagination.New(no, entries/2))
		if err != nil {
			t.Fatal(err)
		}
		if n := counter.n.Swap(0); n != 1 {
			t.Errorf("%d lookups of names for page %d of the history, want 1", n, no)
		}
		for _, a := range page.Data {
			shown[a.ID()] = a.ActorName()
		}
	}
	t.Logf("two history pages, %d entries: %s", len(shown), time.Since(start))
	wrong := 0
	for id, name := range want {
		if shown[id] != name {
			wrong++
		}
	}
	if wrong > 0 {
		t.Errorf("%d of %d entries show another name than that of the time", wrong, entries)
	}

	start = time.Now()
	labels, err := NewViaLabelRepository(db).LabelsOf(ctx, f.tenant, shared.FindingViewer{Admin: true}, vialabel.RecordFindingActivity, rows)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("labels of %d entries, %d people: %s", len(rows), people, time.Since(start))
	if n := counter.n.Load(); n != 1 {
		t.Errorf("%d lookups of names for %d labels, want 1", n, len(rows))
	}
	wrong = 0
	for id, name := range want {
		if v := labels[id]; v.Person == nil || v.Person.Name != name {
			wrong++
		}
	}
	if wrong > 0 {
		t.Errorf("%d of %d labels show another name than that of the time", wrong, entries)
	}
}

// Leaving an organization is not erasure: its history keeps the names.
func TestNameOfTheTime_MemberLeft(t *testing.T) {
	f := newLabelFixture(t)
	id := f.write(f.assistant())
	f.rename("Second Name")
	f.offboard()
	if got := f.shownName(id); got != "Example Person" {
		t.Errorf("entry shows %q", got)
	}
	if v := f.read(id); v.Person == nil || v.Person.Name != "Example Person" {
		t.Errorf("label shows %+v", v.Person)
	}
}

// The real erasures, stopped by a lock after they changed the account: the
// account and the former names are both as before.
func TestNameOfTheTime_ErasureFails(t *testing.T) {
	for way, erase := range erasures {
		t.Run(way, func(t *testing.T) {
			f := newLabelFixture(t)
			ctx := context.Background()
			id := f.write(f.assistant())
			f.rename("Second Name")
			f.exec(`INSERT INTO user_identities (user_id, issuer, subject) VALUES ($1, 'https://idp.example.com', $2)`, f.person.String(), f.person.String())
			f.prepareErasure()
			lock, err := f.db.DB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback() }()
			if _, err := lock.ExecContext(ctx, `SELECT 1 FROM user_identities WHERE user_id = $1 FOR UPDATE`, f.person.String()); err != nil {
				t.Fatal(err)
			}
			short, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := erase(short, f); err == nil {
				t.Fatal("erased although a step could not finish")
			} else if !errors.Is(short.Err(), context.DeadlineExceeded) {
				t.Fatalf("failed before the locked step: %v", err)
			}
			if got := f.shownName(id); got != "Example Person" {
				t.Errorf("entry shows %q", got)
			}
			var name string
			if err := f.db.DB.QueryRowContext(ctx, `SELECT name FROM users WHERE id = $1 AND erased_at IS NULL`, f.person.String()).Scan(&name); err != nil || name != "Second Name" {
				t.Errorf("account %q, %v", name, err)
			}
			if n := f.keptNames(); n != 1 {
				t.Errorf("%d former names, want 1", n)
			}
		})
	}
}
