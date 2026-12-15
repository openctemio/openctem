// Package sqlnull scans database rows into Go values that cannot hold NULL
// (string, bool, numbers, time.Time and named types over them): a NULL
// leaves the zero value instead of failing the whole read. The repository
// layer (internal/infra/postgres) and every other package that scans rows
// use it; tools/lint/nullscan fails CI on a new read that would fail on NULL.
package sqlnull

import (
	"database/sql"
	"fmt"
	"reflect"
	"strconv"
	"time"
)

// ScanAsZero scans like s.Scan(dest...), except that a NULL leaves a
// destination of a type that cannot hold NULL (string, bool, a number,
// time.Time, or a named type over one of them) at its zero value, the way
// a COALESCE to the empty string, 0 or false would.
//
// database/sql refuses such a scan ("converting NULL to string is
// unsupported"), so one row with a NULL in a nullable column failed the whole
// list with a 500 for the tenant, or stopped a background job for every
// tenant. Rows like that come from older releases, restores, imports and
// other writers than the API. tools/lint/nullscan finds every read that scans
// a nullable column into such a type and fails CI on a new one.
//
// Destinations that can hold NULL (pointers, sql.Null*, sql.Scanner
// implementations, []byte) are passed through unchanged.
func ScanAsZero(s interface{ Scan(dest ...any) error }, dest ...any) error {
	wrapped := make([]any, len(dest))
	for i, d := range dest {
		wrapped[i] = nullAsZero(d)
	}
	return s.Scan(wrapped...)
}

// Func lets a scan helper that receives rows.Scan as a function value use
// ScanAsZero.
type Func func(dest ...any) error

// Scan implements the row scanner interface.
func (f Func) Scan(dest ...any) error { return f(dest...) }

func nullAsZero(d any) any {
	switch p := d.(type) {
	case *string:
		return nullDest[string]{p}
	case *bool:
		return nullDest[bool]{p}
	case *int:
		return nullDest[int]{p}
	case *int32:
		return nullDest[int32]{p}
	case *int64:
		return nullDest[int64]{p}
	case *float64:
		return nullDest[float64]{p}
	case *time.Time:
		return nullDest[time.Time]{p}
	case sql.Scanner, *[]byte, nil:
		return d
	}
	v := reflect.ValueOf(d)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return d
	}
	switch v.Elem().Kind() {
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return reflectNullDest{v.Elem()}
	}
	return d
}

// nullDest scans into *T through sql.Null[T] (database/sql's own
// conversions), leaving the zero value on NULL.
type nullDest[T any] struct{ p *T }

func (n nullDest[T]) Scan(src any) error {
	var v sql.Null[T]
	if err := v.Scan(src); err != nil {
		return err
	}
	*n.p = v.V // the zero value when NULL
	return nil
}

// reflectNullDest handles named types over a basic kind (type Status
// string): it scans into the basic kind and converts.
type reflectNullDest struct{ v reflect.Value }

func (n reflectNullDest) Scan(src any) error {
	if src == nil {
		n.v.Set(reflect.Zero(n.v.Type()))
		return nil
	}
	switch n.v.Kind() {
	case reflect.String:
		var s sql.Null[string]
		if err := s.Scan(src); err != nil {
			return err
		}
		n.v.SetString(s.V)
	case reflect.Bool:
		var b sql.NullBool
		if err := b.Scan(src); err != nil {
			return err
		}
		n.v.SetBool(b.Bool)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		var i sql.NullInt64
		if err := i.Scan(src); err != nil {
			return err
		}
		if n.v.OverflowInt(i.Int64) {
			return fmt.Errorf("value %d overflows %s", i.Int64, n.v.Type())
		}
		n.v.SetInt(i.Int64)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		var s sql.Null[string]
		if err := s.Scan(src); err != nil {
			return err
		}
		u, err := strconv.ParseUint(s.V, 10, 64)
		if err != nil {
			return err
		}
		if n.v.OverflowUint(u) {
			return fmt.Errorf("value %d overflows %s", u, n.v.Type())
		}
		n.v.SetUint(u)
	case reflect.Float32, reflect.Float64:
		var f sql.NullFloat64
		if err := f.Scan(src); err != nil {
			return err
		}
		n.v.SetFloat(f.Float64)
	default:
		return fmt.Errorf("unsupported destination %s", n.v.Type())
	}
	return nil
}
