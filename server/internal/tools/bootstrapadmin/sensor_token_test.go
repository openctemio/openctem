package bootstrapadmin

import "testing"

// The sensor the install ships runs next to the platform: inside. Any other
// token leaves the position to a person, and an explicit one wins.
func TestTokenPosition(t *testing.T) {
	for _, c := range []struct {
		asked   string
		bundled bool
		want    string
	}{{"", true, "inside"}, {"", false, ""}, {"outside", true, "outside"}, {"inside", false, "inside"}} {
		if got := tokenPosition(c.asked, c.bundled); string(got) != c.want {
			t.Errorf("tokenPosition(%q, %v) = %q, want %q", c.asked, c.bundled, got, c.want)
		}
	}
}
