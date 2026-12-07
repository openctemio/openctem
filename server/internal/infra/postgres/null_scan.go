package postgres

import "github.com/openctemio/openctem/server/pkg/sqlnull"

// scanNullAsZero is sqlnull.ScanAsZero: it scans like s.Scan(dest...), but a
// NULL leaves a string, bool, number or time.Time destination at its zero
// value instead of failing the whole read (tools/lint/nullscan).
func scanNullAsZero(s interface{ Scan(dest ...any) error }, dest ...any) error {
	return sqlnull.ScanAsZero(s, dest...)
}

// scanFunc lets a scan helper that receives rows.Scan as a function value
// use scanNullAsZero.
type scanFunc = sqlnull.Func
