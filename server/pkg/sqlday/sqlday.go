// Package sqlday writes the days of SQL statements: a day of the platform is
// a UTC day.
//
// CURRENT_DATE, a timestamp cast to a date and date_trunc without a zone all
// follow the time zone of the database session. A statement that stores or
// compares such a day is right only while the session, the process and the
// reader happen to share a zone. Use this package instead; TestNoSessionDay
// refuses the others.
//
// A day a person sees in their own zone (an organization's digest hour) is
// not a UTC day: compute it in Go with that zone and pass it.
package sqlday

// Today is the current UTC day, a date.
const Today = `(now() AT TIME ZONE 'UTC')::date`

// Now is the current UTC wall clock, a timestamp without time zone. Use it
// to build a series of days, weeks or months.
const Now = `(now() AT TIME ZONE 'UTC')`

// Of is the UTC day, a date, of a timestamptz expression.
func Of(timestamptz string) string { return Clock(timestamptz) + `::date` }

// Clock is the UTC wall clock, a timestamp without time zone, of a
// timestamptz expression: date_trunc of it gives UTC days, weeks and months.
func Clock(timestamptz string) string { return `((` + timestamptz + `) AT TIME ZONE 'UTC')` }

// Start is the instant, a timestamptz, at which a UTC day starts. day is a
// date, or a timestamp of the UTC wall clock. Compare a timestamptz column
// with it: the column stays bare, so its index is used.
func Start(day string) string { return `((` + day + `)::timestamp AT TIME ZONE 'UTC')` }
