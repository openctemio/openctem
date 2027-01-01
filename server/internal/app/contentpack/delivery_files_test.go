package contentpack

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	dom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
)

// A file is found by its hash without reading the files before it: an update
// asks for many files of one pack, and hashing the pack for each of them costs
// the square of its size.
func TestServedArchive_FindsAFileByItsHash(t *testing.T) {
	a := &dom.Archive{Digest: "sha256:x"}
	for i := range 300 {
		a.Files = append(a.Files, dom.File{Path: fmt.Sprintf("lists/%03d.txt", i), Data: []byte(fmt.Sprintf("entry %d", i%299))})
	}
	s := serve(a)
	if len(s.index) != len(a.Files) {
		t.Fatalf("index of %d files, want %d", len(s.index), len(a.Files))
	}
	for i, f := range a.Files {
		sum := sha256.Sum256(f.Data)
		sha := hex.EncodeToString(sum[:])
		if e := s.index[i]; e.Path != f.Path || e.SHA256 != sha || e.Size != int64(len(f.Data)) {
			t.Fatalf("index entry %d = %+v", i, e)
		}
		if data, ok := s.file(sha); !ok || string(data) != string(f.Data) {
			t.Fatalf("file %s = %q, %v", f.Path, data, ok)
		}
	}
	if _, ok := s.file(hex.EncodeToString(make([]byte, 32))); ok {
		t.Fatal("found a file the pack does not have")
	}
	sha := s.index[299].SHA256
	if n := testing.AllocsPerRun(100, func() { s.file(sha) }); n != 0 {
		t.Fatalf("finding the last file allocates %v times", n)
	}
}
