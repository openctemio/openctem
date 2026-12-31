package asset

import (
	"testing"
	"time"
)

func TestParseSBOM_StatedTime(t *testing.T) {
	at := time.Date(2026, 3, 4, 3, 6, 7, 0, time.UTC)
	cases := map[string]struct {
		doc  string
		want time.Time
	}{
		"CycloneDX with a zone":      {`{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-03-04T05:06:07+02:00"}}`, at},
		"SPDX":                       {`{"spdxVersion":"SPDX-2.3","creationInfo":{"created":"2026-03-04T03:06:07Z"}}`, at},
		"no metadata":                {`{"bomFormat":"CycloneDX"}`, time.Time{}},
		"no creation info":           {`{"spdxVersion":"SPDX-2.3"}`, time.Time{}},
		"without a zone, not a time": {`{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-03-04T05:06:07"}}`, time.Time{}},
		"not a time":                 {`{"bomFormat":"CycloneDX","metadata":{"timestamp":"yesterday"}}`, time.Time{}},
		"not even text":              {`{"spdxVersion":"SPDX-2.3","creationInfo":{"created":20260304}}`, time.Time{}},
	}
	for name, c := range cases {
		out, err := ParseSBOM([]byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !out.StatedAt.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, out.StatedAt, c.want)
		}
	}
}

// Only a document that says so itself is complete, and only while every entry
// could be read.
func TestParseSBOM_Complete(t *testing.T) {
	const head = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"root","type":"application","name":"app"}},`
	const good, bad = `"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]`, `"components":[{"type":"library","name":"a","version":"1","purl":"nonsense"}]`
	cases := map[string]struct {
		doc  string
		want bool
	}{
		"the root is complete":          {head + `"compositions":[{"aggregate":"complete","assemblies":["root"]}],` + good + `}`, true},
		"no statement":                  {head + good + `}`, false},
		"incomplete":                    {head + `"compositions":[{"aggregate":"incomplete","assemblies":["root"]}],` + good + `}`, false},
		"one part is unknown":           {head + `"compositions":[{"aggregate":"complete","assemblies":["root"]},{"aggregate":"unknown","assemblies":["x"]}],` + good + `}`, false},
		"another part is complete":      {head + `"compositions":[{"aggregate":"complete","assemblies":["x",{"odd":1}]}],` + good + `}`, false},
		"an entry could not be read":    {head + `"compositions":[{"aggregate":"complete","assemblies":["root"]}],` + bad + `}`, false},
		"no root component to refer to": {`{"bomFormat":"CycloneDX","compositions":[{"aggregate":"complete","assemblies":[""]}],` + good + `}`, false},
		"SPDX cannot say it":            {`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"a","name":"a","versionInfo":"1"}]}`, false},
	}
	for name, c := range cases {
		out, err := ParseSBOM([]byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out.Complete != c.want {
			t.Errorf("%s: complete = %v, want %v", name, out.Complete, c.want)
		}
	}
}
