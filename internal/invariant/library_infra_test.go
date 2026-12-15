package invariant

import "testing"

func TestWorkloadApprovedImage(t *testing.T) {
	inv := WorkloadApprovedImage("registry/app:1.2.3", "registry/sidecar:4.5")
	if inv.Category() != CategoryWorkload || inv.TargetKind() != KindWorkload {
		t.Fatalf("metadata mismatch: %+v", inv)
	}
	assertHolds(t, inv, Subject{Kind: KindWorkload, ID: "api", Attrs: map[string]Attr{
		AttrImages: {"registry/app:1.2.3", "registry/sidecar:4.5"}}})
	// an unapproved image violates
	assertViolates(t, inv, Subject{Kind: KindWorkload, ID: "api", Attrs: map[string]Attr{
		AttrImages: {"registry/app:1.2.3", "docker.io/library/malware:latest"}}})
	// no declared image fails closed
	assertViolates(t, inv, Subject{Kind: KindWorkload, ID: "unknown"})
}

func TestServiceInApprovedNetwork(t *testing.T) {
	inv := ServiceInApprovedNetwork("vpc-core/private", "vpc-core/data")
	if inv.Category() != CategoryNetwork || inv.TargetKind() != KindService {
		t.Fatalf("metadata mismatch: %+v", inv)
	}
	assertHolds(t, inv, Subject{Kind: KindService, ID: "payments", Attrs: map[string]Attr{
		AttrNetworks: {"vpc-core/private"}}})
	// leaked into an unapproved boundary
	assertViolates(t, inv, Subject{Kind: KindService, ID: "payments", Attrs: map[string]Attr{
		AttrNetworks: {"vpc-core/private", "public-dmz"}}})
	// no declared network fails closed
	assertViolates(t, inv, Subject{Kind: KindService, ID: "payments"})
}
