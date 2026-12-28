package aicheck

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// What was said about one asset says nothing of its name at another one.
func TestForAnother(t *testing.T) {
	names := []string{"hr-db01.example.com", ""}
	for in, want := range map[string]string{
		"Host: hr-db01.example.com":                     "Host: [this asset]",
		"HR-DB01.Example.com, and hr-db01.example.com.": "[this asset], and [this asset].",
		"https://hr-db01.example.com/a?b=1":             "https://[this asset]/a?b=1",
		"old.hr-db01.example.com answers":               "",
		"the server hr-db01 answers":                    "",
		"hr-db01.example.community":                     "",
		"HTTP/1.1 200 OK":                               "HTTP/1.1 200 OK",
	} {
		require.Equal(t, want, ForAnother(in, names), in)
	}
	require.Equal(t, "www answers on [this asset]", ForAnother("www answers on www.example.com", []string{"www.example.com"}))
	require.Empty(t, ForAnother("at 192.0.2.1 and 192.0.2.11", []string{"192.0.2.1"}))
	require.Equal(t, "at [this asset], not 198.51.100.7", ForAnother("at 192.0.2.1, not 198.51.100.7", []string{"192.0.2.1"}))
	require.Equal(t, []Reason{{Text: "It is safe", Quote: "Host: [this asset]", Field: "f"}}, ForAnotherReasons([]Reason{
		{Text: "It is safe", Quote: "Host: hr-db01.example.com", Field: "f", From: 3, To: 28}, {Text: "hr-db01 is old", Quote: "sub.hr-db01.example.com"},
	}, names))
}
