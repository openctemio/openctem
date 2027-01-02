package postgres

import "github.com/openctemio/openctem/server/pkg/domain/vulnerability"

// findingMessageSQL is the message of findings f for a list. In old rows of
// the sources people write by hand it is a copy of the description, which can
// hold a pasted secret, and SQL cannot mask it (pkg/pentesttext does): those
// show their title.
const findingMessageSQL = `CASE WHEN f.source IN ` + vulnerability.HandwrittenSourcesSQL + ` THEN COALESCE(NULLIF(f.title, ''), 'Finding') ELSE f.message END`
