package main

import (
	"github.com/Armur-Ai/heramba/internal/bizlogic"
	"github.com/Armur-Ai/heramba/internal/deception"
)

// deceptionBizlogicSpec models the synthetic deception app's API surface as a
// bizlogic Spec so the sequence-aware detector can run over observed
// interactions. The project/resource routes carry an ownership param so an
// object-level authorization violation (BOLA/IDOR) against a synthetic project
// the attacker does not own is detected; the remaining routes are listed so
// ordinary traffic is recognised rather than flagged as undocumented-surface
// probing. The deception world has already computed ownership (it sets the
// "authz_violation" note), so bizlogic consumes that decision rather than
// re-deriving it.
func deceptionBizlogicSpec() *bizlogic.Spec {
	return &bizlogic.Spec{
		Operations: []bizlogic.Operation{
			{ID: "login", Method: "POST", PathTemplate: "/api/login"},
			{ID: "me", Method: "GET", PathTemplate: "/api/me"},
			{ID: "listProjects", Method: "GET", PathTemplate: "/api/projects"},
			{ID: "listProjectResources", Method: "GET", PathTemplate: "/api/projects/{id}/resources", OwnershipParam: "id", ResourceType: "project"},
			{ID: "createProjectResource", Method: "POST", PathTemplate: "/api/projects/{id}/resources", OwnershipParam: "id", ResourceType: "project"},
			{ID: "getProject", Method: "GET", PathTemplate: "/api/projects/{id}", OwnershipParam: "id", ResourceType: "project"},
			{ID: "getResource", Method: "GET", PathTemplate: "/api/resources/{id}", OwnershipParam: "id", ResourceType: "resource"},
		},
	}
}

// interactionToRequest maps a deception-app interaction onto a bizlogic request.
// The session's transport source key is used as the correlation actor id (the
// deception app has no role model, so role is left empty — no privilege
// false-positives), and object ownership is read from the note the deception
// world already set: an "authz_violation" means the actor was not authorized for
// the referenced object.
func interactionToRequest(in deception.Interaction) bizlogic.Request {
	// Prefer the authenticated synthetic user id as the correlation actor; fall
	// back to the transport source key for unauthenticated touches.
	actor := in.UserID
	if actor == "" {
		actor = in.SourceKey
	}
	return bizlogic.Request{
		Time:        in.Time,
		Method:      in.Method,
		Path:        in.Path,
		ActorID:     actor,
		ObjectOwned: in.Note != "authz_violation",
	}
}
