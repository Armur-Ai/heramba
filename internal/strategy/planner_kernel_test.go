package strategy

import "testing"

// End-to-end: planner proposals are inert Recommendations; passing them through
// the kernel in shadow posture authorises nothing (OBSERVE-safe default), while
// enforce posture mints authorisations only for the policy-permitted ones. This
// exercises the full recommendation -> kernel -> authorised-action path.
func TestPlannerRecommendationsFlowThroughKernel(t *testing.T) {
	p := DefaultPlanner()
	s := Situation{SourceKey: "2.2.2.2", SessionID: "sess1", AgenticScore: 0.9, DeceptionHit: true, HighSeverityCount: 4, Evidence: ev()}
	recs := p.Recommend(s)
	if len(recs) == 0 {
		t.Fatal("planner recommended nothing for a hot situation")
	}

	// Shadow posture: nothing is authorised, every decision is reasoned.
	shadow := NewKernel(DefaultPolicy(), ModeShadow, nil)
	for _, r := range recs {
		res := shadow.Authorize(r)
		if res.Authorized != nil {
			t.Fatalf("shadow posture authorised a %q action", r.Type())
		}
		if len(res.Decision.Reasons) == 0 {
			t.Fatalf("un-reasoned decision for %q", r.Type())
		}
	}

	// Enforce posture: policy-permitted actions mint; the medium-impact session
	// restriction needs approval and mints nothing until approved.
	enforce := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	var minted, needApproval int
	for _, r := range recs {
		res := enforce.Authorize(r)
		switch res.Decision.Verdict {
		case VerdictAllow:
			if res.Authorized == nil {
				t.Fatalf("allow without authorisation for %q", r.Type())
			}
			minted++
		case VerdictNeedApproval:
			needApproval++
		}
	}
	if minted == 0 {
		t.Fatal("enforce posture minted nothing for a hot situation")
	}
	if needApproval == 0 {
		t.Fatal("expected the medium-impact session restriction to need approval")
	}
}

func TestPlannerRecommendationsAreInert(t *testing.T) {
	recs := DefaultPlanner().Recommend(Situation{SourceKey: "x", AgenticScore: 0.9, Evidence: ev()})
	// A Recommendation exposes no enforcement surface; the only way to act on one
	// is via the kernel. Confirm the proposed actions are well-formed but inert.
	for _, r := range recs {
		if r.Proposed().Type == "" {
			t.Fatal("empty proposed action type")
		}
	}
}
