package postgres

import "testing"

func TestParsePackageSearch(t *testing.T) {
	for q, want := range map[string]packageSearch{
		"log4j-core":             {name: "log4j-core"},
		" log4j-core  2.14.1 ":   {name: "log4j-core", version: "2.14.1"},
		"lodash@4.17.15":         {name: "lodash", version: "4.17.15"},
		"lodash@":                {name: "lodash"},
		"@babel/core":            {name: "@babel/core"},
		"@babel/core@7.0.0":      {name: "@babel/core", version: "7.0.0"},
		"@babel/core 7":          {name: "@babel/core", version: "7"},
		"golang.org/x/net v0.17": {name: "golang.org/x/net", version: "0.17"},
		"org.example:lib":        {group: "org.example", name: "lib"},
		"org.example:lib:1.0":    {group: "org.example", name: "lib", version: "1.0"},
		"org.example:lib 1.0":    {group: "org.example", name: "lib", version: "1.0"},
		"org.example:":           {group: "org.example"},
		":lib":                   {name: "lib"},
		"openssl 1:1.1.1":        {name: "openssl", version: "1:1.1.1"},
		"spring web":             {name: "spring web"},
		"CVE-2021-44228":         {name: "CVE-2021-44228"},
	} {
		if got := parsePackageSearch(q); got != want {
			t.Errorf("parsePackageSearch(%q) = %+v, want %+v", q, got, want)
		}
	}
}
