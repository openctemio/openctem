package handler

// FindingSecretFacts is what is known about a leaked secret without giving
// any of it away (docs/specs/secret-finding-lines.md).
type FindingSecretFacts struct {
	// Length in characters, for a secret of 16 or more.
	Length int `json:"length,omitempty"`
	// ShortLength: the secret has fewer than 16 characters.
	ShortLength bool `json:"short_length,omitempty"`
	// KeyLines is the number of lines of a private key.
	KeyLines int `json:"key_lines,omitempty"`
	// Passphrase: whether the private key is protected by one.
	Passphrase *bool `json:"passphrase,omitempty"`
	// Placeholder: the value looks like an example.
	Placeholder *bool `json:"placeholder,omitempty"`
	// Lines is how the lines around the secret were read: around, whole_file,
	// off, not_in_files or unreadable.
	Lines string `json:"lines,omitempty" enums:"around,whole_file,off,not_in_files,unreadable"`
	// LinesCommit is the commit the lines were read at.
	LinesCommit string `json:"lines_commit,omitempty"`
}
