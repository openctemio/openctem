package postgres

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// fakeRow hands each destination its source value the way database/sql
// does for a Scanner destination, and refuses NULL into anything else.
type fakeRow []any

func (r fakeRow) Scan(dest ...any) error {
	for i, d := range dest {
		if s, ok := d.(sql.Scanner); ok {
			if err := s.Scan(r[i]); err != nil {
				return err
			}
			continue
		}
		switch d.(type) {
		case *[]byte, **string: // database/sql stores NULL in these
			continue
		}
		if r[i] == nil {
			return errors.New("converting NULL is unsupported")
		}
	}
	return nil
}

type nsStatus string
type nsLevel int16

func TestScanNullAsZero(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var (
		s   = "keep"
		b   = true
		i   = 7
		i64 int64
		f   float64
		tm  = now
		st  = nsStatus("pending")
		lv  nsLevel
		ns  sql.NullString
		ptr *string
		raw []byte
	)
	// NULL everywhere: zero values; the NULL-able destinations stay NULL.
	if err := scanNullAsZero(fakeRow{nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil},
		&s, &b, &i, &i64, &f, &tm, &st, &lv, &ns, &ptr, &raw); err != nil {
		t.Fatal(err)
	}
	if s != "" || b || i != 0 || i64 != 0 || f != 0 || !tm.IsZero() || st != "" || lv != 0 || ns.Valid || ptr != nil || raw != nil {
		t.Fatalf("NULL did not leave zero values: %q %v %d %d %v %v %q %d %v %v %v", s, b, i, i64, f, tm, st, lv, ns, ptr, raw)
	}
	// Values come through with database/sql's conversions.
	if err := scanNullAsZero(fakeRow{[]byte("txt"), true, int64(42), int64(-3), []byte("1.5"), now, "open", int64(9)},
		&s, &b, &i, &i64, &f, &tm, &st, &lv); err != nil {
		t.Fatal(err)
	}
	if s != "txt" || !b || i != 42 || i64 != -3 || f != 1.5 || !tm.Equal(now) || st != "open" || lv != 9 {
		t.Fatalf("values: %q %v %d %d %v %v %q %d", s, b, i, i64, f, tm, st, lv)
	}
	// A value that does not fit is an error, not a silent truncation.
	if err := scanNullAsZero(fakeRow{int64(1 << 20)}, &lv); err == nil {
		t.Fatal("overflow into int16 was accepted")
	}
	// A scan helper handed rows.Scan as a function value.
	var got string
	if err := scanNullAsZero(scanFunc(fakeRow{nil}.Scan), &got); err != nil || got != "" {
		t.Fatalf("scanFunc: %q %v", got, err)
	}
}
