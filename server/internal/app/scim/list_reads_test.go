package scim

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A page of users reads its users with one query, whatever its size.
func TestProvision_List_UserReadsIndependentOfPageSize(t *testing.T) {
	for _, n := range []int{1, 50} {
		svc, users, members := newProvisioning()
		tenantID := shared.NewID()
		for i := 0; i < n; i++ {
			seedActiveMember(t, users, members, tenantID, fmt.Sprintf("user%d@example.com", i))
		}
		users.singleReads, users.batchReads = 0, 0
		list, total, err := svc.List(context.Background(), tenantID, "", 1, 100)
		if err != nil {
			t.Fatal(err)
		}
		if total != n || len(list) != n {
			t.Fatalf("n=%d: total %d, %d resources", n, total, len(list))
		}
		if users.singleReads != 0 || users.batchReads != 1 {
			t.Fatalf("n=%d: %d single reads and %d batches, want 0 and 1", n, users.singleReads, users.batchReads)
		}
	}
}
