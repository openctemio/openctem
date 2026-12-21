package campaign

import "testing"

func TestCatalog_BuiltInTypes(t *testing.T) {
	for _, key := range []string{TypePentest, TypeRedTeam, TypeBugBounty, TypeVulnAssessment, TypeCloudReview, TypeThirdParty, TypeDueDiligence, TypeAutomated} {
		if !ValidFor(KindTest, key) {
			t.Errorf("%s should be a test type", key)
		}
		if ValidFor(KindFix, key) {
			t.Errorf("%s must not be a fix type", key)
		}
	}
	for _, key := range []string{TypeFix, TypeEmergency} {
		if !ValidFor(KindFix, key) {
			t.Errorf("%s should be a fix type", key)
		}
	}
	if ValidFor(KindTest, "phishing") || ValidFor(KindTest, "") {
		t.Error("unknown keys must be refused")
	}
	if Default(KindTest) != TypePentest || Default(KindFix) != TypeFix {
		t.Error("defaults changed: stored defaults of the type columns depend on them")
	}
	pt, _ := Lookup(TypePentest)
	if pt.LabelKey != "campaigns.type.pentest" || len(pt.Stages) != 5 {
		t.Errorf("pentest type: %+v", pt)
	}
	if n := len(Types(KindFix)); n != 2 {
		t.Errorf("fix types = %d, want 2", n)
	}
}

func TestRegister_RefusesBadTypes(t *testing.T) {
	bad := []Type{
		{Key: "", Kind: KindTest, Stages: []Stage{StagePlan}},
		{Key: "Bad-Key", Kind: KindTest, Stages: []Stage{StagePlan}},
		{Key: "_x", Kind: KindTest, Stages: []Stage{StagePlan}},
		{Key: "abcdefghijabcdefghijabcdefghijabc", Kind: KindTest, Stages: []Stage{StagePlan}},
		{Key: "ok_key", Kind: "check", Stages: []Stage{StagePlan}},
		{Key: "ok_key", Kind: KindTest},
		{Key: TypePentest, Kind: KindTest, Stages: []Stage{StagePlan}},
	}
	for _, b := range bad {
		if err := Register(b); err == nil {
			t.Errorf("Register(%+v) accepted", b)
		}
	}
}

func TestTypes_ReturnsCopies(t *testing.T) {
	ts := Types(KindTest)
	ts[0].Stages[0] = StageClosed
	if pt, _ := Lookup(ts[0].Key); pt.Stages[0] != StagePlan {
		t.Fatal("Types leaked the catalog's slice")
	}
}

func TestStages(t *testing.T) {
	cases := map[string]Stage{"planning": StagePlan, "in_progress": StageWork, "reporting": StageReport,
		"completed": StageFollowUp, "archived": StageClosed, "on_hold": StageOnHold, "canceled": StageCanceled}
	for in, want := range cases {
		if got := TestStage(in); got != want {
			t.Errorf("TestStage(%s) = %s, want %s", in, got, want)
		}
	}
	fix := map[string]Stage{"draft": StagePlan, "active": StageWork, "completed": StageClosed, "canceled": StageCanceled}
	for in, want := range fix {
		if got := FixStage(in); got != want {
			t.Errorf("FixStage(%s) = %s, want %s", in, got, want)
		}
	}
	if StageClosed.Open() || StageCanceled.Open() || !StageOnHold.Open() {
		t.Error("Open() wrong")
	}
}
