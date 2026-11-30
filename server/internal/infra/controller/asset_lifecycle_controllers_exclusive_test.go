package controller

import "testing"

// The asset lifecycle and liveness passes write history, audit rows and
// administrator notices; with several API replicas exactly one runs each tick.
func TestAssetLifecycleControllers_AreExclusive(t *testing.T) {
	for _, c := range []Controller{
		&AssetLifecycleController{},
		&AssetLivenessController{},
	} {
		ex, ok := c.(Exclusive)
		if !ok || !ex.Exclusive() {
			t.Errorf("%s must be Exclusive", c.Name())
		}
	}
}
