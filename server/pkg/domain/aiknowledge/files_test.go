package aiknowledge

import "testing"

func TestCleanTextKeepsWhatIsSeen(t *testing.T) {
	got := CleanText("a  b\r\n\r\n\r\n\r\n\tc\u200b\u202e\x00é\rd\n")
	if want := "a  b\n\n\n\n\tcé\nd\n"; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}

func TestJoinRebuildsHeadings(t *testing.T) {
	text := "Intro.\n\n# A\n\none\n\n## B\n\ntwo\n\nthree\n\n# C\n\nfour"
	chunks, ok := Split(text)
	if !ok {
		t.Fatal("split")
	}
	if got := Join(chunks); got != text {
		t.Fatalf("%q, want %q", got, text)
	}
	// A level that was skipped stays skipped.
	if got := Join([]Chunk{{Title: " > Deep", Body: "x"}}); got != "## Deep\n\nx" {
		t.Fatalf("%q", got)
	}
}
