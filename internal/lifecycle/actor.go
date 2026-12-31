// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package lifecycle

// ActorType identifies the authenticated subject class of a deletion request.
//
// A group role is deliberately not an actor class: being a group owner or
// group administrator never makes an actor an IM administrator or a system
// principal, and no policy may derive one identity from the other (ADR 0021
// §12.3.4). The two concepts must stay strictly separate.
type ActorType int

const (
	// ActorUnknown is the zero value. It must always be refused.
	ActorUnknown ActorType = iota
	// ActorUser is an authenticated user acting on their own view or on a
	// conversation they actually participate in.
	ActorUser
	// ActorIMAdmin is an authenticated IM system administrator that holds the
	// corresponding administrative permission. It is never derived from a
	// group role.
	ActorIMAdmin
	// ActorSystem is the dedicated service principal used by scheduled expiry.
	// It is not an IM administrator account and must not reuse one.
	ActorSystem
	// ActorGCExecutor is a restricted background executor. It may only carry
	// out deletion tasks that an authorized operation already generated; it
	// must never generate a deletion range itself.
	ActorGCExecutor
)

// actorProof is the unforgeable marker carried by every Actor built by this
// package. The pointer identity is checked, so a struct literal decoded from a
// request payload cannot pass as a system or administrator identity: its proof
// is nil.
type actorProof struct {
	kind ActorType
}

var (
	userActorProof       = &actorProof{kind: ActorUser}
	imAdminActorProof    = &actorProof{kind: ActorIMAdmin}
	systemActorProof     = &actorProof{kind: ActorSystem}
	gcExecutorActorProof = &actorProof{kind: ActorGCExecutor}
)

// Actor is the authenticated subject of a deletion request.
//
// The fields are unexported on purpose: a client request parameter cannot
// become a system or IM administrator identity by decoding into this type.
// Server code builds an Actor with one of the constructors after it has
// authenticated the caller and resolved its permissions. A bare string such as
// "system" is never accepted as a system identity.
type Actor struct {
	kind   ActorType
	userID string
	proof  *actorProof
}

// Kind reports the actor class. The zero Actor reports ActorUnknown.
func (a Actor) Kind() ActorType { return a.kind }

// UserID reports the account of a user or IM administrator actor. A system or
// GC executor actor has no user account and reports the empty string.
func (a Actor) UserID() string {
	switch a.kind {
	case ActorUser, ActorIMAdmin:
		return a.userID
	default:
		return ""
	}
}

// actorVerified reports whether the actor was built by one of the constructors
// for its own kind. A struct literal with a matching kind but no proof is not
// a verified identity.
func actorVerified(a Actor) bool {
	switch a.kind {
	case ActorUser:
		return a.proof == userActorProof
	case ActorIMAdmin:
		return a.proof == imAdminActorProof
	case ActorSystem:
		return a.proof == systemActorProof
	case ActorGCExecutor:
		return a.proof == gcExecutorActorProof
	default:
		return false
	}
}

// UserActor builds an actor for an authenticated user. An empty userID still
// produces a user actor so the policy can refuse it as a missing caller rather
// than confusing it with an unknown actor.
func UserActor(userID string) Actor {
	return Actor{kind: ActorUser, userID: userID, proof: userActorProof}
}

// IMAdminActor builds an actor for an authenticated IM administrator that
// holds the corresponding administrative permission. Only the server-side
// admin authentication path may call it; it must never be derived from a
// group role or from a client supplied field.
func IMAdminActor(userID string) Actor {
	return Actor{kind: ActorIMAdmin, userID: userID, proof: imAdminActorProof}
}

// SystemActor builds the dedicated system principal used by scheduled expiry.
// It is not an IM administrator account; the two identities remain
// distinguishable everywhere.
func SystemActor() Actor {
	return Actor{kind: ActorSystem, proof: systemActorProof}
}

// GCExecutorActor builds the restricted background GC executor identity.
func GCExecutorActor() Actor {
	return Actor{kind: ActorGCExecutor, proof: gcExecutorActorProof}
}

// VerifySystemActor reports whether a is a genuine system principal produced
// by SystemActor. The check is proof based, not string based: a zero Actor, a
// struct literal with kind ActorSystem, a user actor whose user ID happens to
// be "system", an IM administrator or a GC executor all fail.
func VerifySystemActor(a Actor) bool {
	return a.kind == ActorSystem && a.proof == systemActorProof
}

// VerifyGCExecutorActor reports whether a is a genuine GC executor principal
// produced by GCExecutorActor.
func VerifyGCExecutorActor(a Actor) bool {
	return a.kind == ActorGCExecutor && a.proof == gcExecutorActorProof
}
