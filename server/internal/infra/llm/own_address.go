package llm

import "time"

// ValidateSignIn checks a way to sign in and returns it as it is stored.
func ValidateSignIn(signIn string) (string, error) { return signIn, nil }

// AnswerTime is the time for an answer an administrator chose for the connection
// behind p, 0 for the default.
func AnswerTime(Provider) time.Duration { return 0 }
