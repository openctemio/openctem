package ticketmap

import "testing"

func dedupCodes(s Spec) []string {
	var codes []string
	for _, i := range Validate(ObjectFinding, s, nil) {
		if i.Code == "dedup_by_text" || i.Code == "dedup_none" {
			codes = append(codes, i.Code)
		}
	}
	return codes
}

// The Check says how a retried create finds its issue: by the marker label
// when labels are sent, by a reference line in the description otherwise
// (weaker), and not at all with neither.
func TestValidate_DedupDependsOnLabels(t *testing.T) {
	row := func(id, field string) Row {
		return Row{ID: id, Source: Source{Kind: SourceConst, Value: "x"}, Target: Target{FieldID: field, Name: field, Schema: FieldSchema{Type: "string"}}, Direction: DirOut, Sync: SyncCreate}
	}
	labels := Row{ID: "l", Source: Source{Kind: SourceConst, Value: "security"}, Target: Target{FieldID: "labels", Name: "Labels", Schema: FieldSchema{Type: "array", Items: "string", System: "labels"}}, Direction: DirOut, Sync: SyncCreate}
	cases := map[string]struct {
		rows []Row
		want string
	}{
		"labels sent":      {[]Row{labels, row("d", "description")}, ""},
		"description only": {[]Row{row("d", "description")}, "dedup_by_text"},
		"neither":          {[]Row{row("s", "summary")}, "dedup_none"},
	}
	for name, tc := range cases {
		got := dedupCodes(Spec{Minimization: MinSummary, Fields: tc.rows})
		if (tc.want == "" && len(got) != 0) || (tc.want != "" && (len(got) != 1 || got[0] != tc.want)) {
			t.Errorf("%s: codes %v, want %q", name, got, tc.want)
		}
	}
}
