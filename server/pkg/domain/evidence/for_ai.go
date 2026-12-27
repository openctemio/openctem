package evidence

// ForAI is what is stored about one finding that an AI model may read, always
// the masked copy: the separately stored secret values are never part of it.
type ForAI struct {
	// Output is the scanner's own text (findings.scanner_output).
	Output string
	// Items are the newest stored records without those of a retest: proof
	// first, then the reader's order. At most MaxForAI.
	Items []*Record
	// Exchanges is how many requests and answers are stored in all.
	Exchanges int
	// Package is what a version check compared; nil when nothing is known.
	Package *PackageFacts
}

// MaxForAI bounds the records read for one finding.
const MaxForAI = 6

// PackageFacts is the installed package or product of a finding and the
// versions its advisory names.
type PackageFacts struct {
	Ecosystem string
	Name      string
	Installed string
	Fixed     []string
	// Affected are version ranges, as text.
	Affected []string
}
