package invariant

import "github.com/Armur-Ai/heramba/internal/event"

// WorkloadApprovedImage asserts that a workload runs only approved images: it
// must declare at least one image, and every image it declares must be in the
// approved set. The presence requirement is deliberate and fail-closed — a
// workload whose image cannot be observed is not assumed safe (invariant 6).
//
// Holds: a workload all of whose images are approved.
// Violates: a workload running an unapproved image, or declaring none.
func WorkloadApprovedImage(approvedImages ...string) Invariant {
	return MustNew(
		"lib.workload_approved_image",
		"workload runs only approved images",
		CategoryWorkload, KindWorkload, event.SeverityMedium,
		And(Present(AttrImages), In(AttrImages, approvedImages...)),
	).WithDescription("a workload must run only images from the approved set")
}

// ServiceInApprovedNetwork asserts that a sensitive service stays within an
// approved network boundary: it must declare its networks, and every network it
// sits in must be approved. A service that leaks into an unapproved boundary — a
// lateral-movement or exposure risk — violates it.
//
// Holds: a service all of whose networks are approved boundaries.
// Violates: a service in an unapproved network, or declaring none.
func ServiceInApprovedNetwork(approvedBoundaries ...string) Invariant {
	return MustNew(
		"lib.service_approved_network",
		"sensitive service stays in an approved network boundary",
		CategoryNetwork, KindService, event.SeverityMedium,
		And(Present(AttrNetworks), In(AttrNetworks, approvedBoundaries...)),
	).WithDescription("a sensitive service must stay within an approved network boundary")
}
