package scangov

import "testing"

// Groups without a rule add nothing to the definition, so the digests of
// approvals made before rule digests existed keep matching.
func TestDefinition_NoGroupRulesKeepsDigest(t *testing.T) {
	d := Definition{Targets: []string{"a.example.com"}, AssetGroupIDs: []string{"g"}, ScanType: "single", Intensity: "active"}
	withEmpty := d
	withEmpty.AssetGroupRules = map[string]string{}
	if d.Digest() != withEmpty.Digest() {
		t.Fatal("an empty rule map changed the digest")
	}
	withRule := d
	withRule.AssetGroupRules = map[string]string{"g": "sha256:x"}
	if d.Digest() == withRule.Digest() {
		t.Fatal("a group rule did not change the digest")
	}
}
