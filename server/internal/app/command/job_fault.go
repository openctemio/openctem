package command

// jobFaultError marks an error caused by one job's own content (its payload
// cannot be read or written), as opposed to a failure of the platform (a
// policy or settings read, the database): only the first counts towards the
// bound on free take-backs.
type jobFaultError struct{ err error }

func (e *jobFaultError) Error() string { return e.err.Error() }
func (e *jobFaultError) Unwrap() error { return e.err }

func jobFault(err error) error {
	if err == nil {
		return nil
	}
	return &jobFaultError{err: err}
}
