package posture

import (
	"slices"
	"testing"
)

func TestDomainExpiryCountsInTheGrade(t *testing.T) {
	for typ, want := range map[string]Category{"domain_expiring": CatMisconfiguration, "domain_expired": CatHijackable} {
		if c, ok := ExposureCategory(typ); !ok || c != want {
			t.Errorf("%s: %v %v", typ, c, ok)
		}
		if !slices.Contains(ExposureTypes()[want], typ) {
			t.Errorf("%s is not among the types the posture query reads", typ)
		}
	}
}
