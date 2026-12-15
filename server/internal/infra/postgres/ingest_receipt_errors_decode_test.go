package postgres

import (
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
)

func TestDecodeReceiptErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		raw  string
		want []ingestreceipt.ErrorEntry
	}{
		"readable": {`[{"index": 3, "code": "invalid_severity"}]`,
			[]ingestreceipt.ErrorEntry{{Index: 3, Code: "invalid_severity"}}},
		"one entry of another shape": {`[{"index": 1, "code": "a"}, "free text", {"index": 4, "code": "b"}]`,
			[]ingestreceipt.ErrorEntry{{Index: 1, Code: "a"}, {Index: 1, Code: receiptDetailUnreadable}, {Index: 4, Code: "b"}}},
		"not a list": {`{"x": 1}`,
			[]ingestreceipt.ErrorEntry{{Index: -1, Code: receiptDetailUnreadable}}},
		"empty": {`[]`, []ingestreceipt.ErrorEntry{}},
	} {
		if got := decodeReceiptErrors([]byte(tc.raw)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v want %+v", name, got, tc.want)
		}
	}
}
