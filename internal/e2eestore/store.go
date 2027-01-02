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

// Package e2eestore is the persistence surface of the native E2EE server
// module (AGENTS.md section 14, ADR 0004).
//
// It stores only what a server may hold: device identity public material,
// trust state, authorization challenges, the public key directory, token
// bindings and login records. It never stores a message body, a user private
// key, a group secret, an attachment key or a recovery key.
//
// The security rules the implementations must enforce are stated on the
// interface methods below; they are not advisory. Both implementations in this
// package (Mongo and in-memory) must behave identically, because the tests
// assert the rules against the in-memory one and deployments run the other.
package e2eestore

import (
	"context"
	"errors"
)

// Errors returned by every implementation. Callers must distinguish them:
// collapsing ErrConflict into ErrNotFound would let a stale write look like a
// missing record.
var (
	// ErrNotFound means the record does not exist.
	ErrNotFound = errors.New("e2eestore: record not found")
	// ErrConflict means the write was refused because the stored version is
	// newer than, or equal to, the version being written.
	ErrConflict = errors.New("e2eestore: version conflict")
	// ErrTerminal means the device is REVOKED or EXPIRED. Those states are
	// terminal: a credential in them must never be reactivated.
	ErrTerminal = errors.New("e2eestore: device is in a terminal state")
	// ErrChallengeUsed means the single-use challenge was already consumed.
	ErrChallengeUsed = errors.New("e2eestore: challenge already consumed")
	// ErrChallengeExpired means the challenge is past its expiry.
	ErrChallengeExpired = errors.New("e2eestore: challenge expired")
	// ErrAlreadyBootstrapped means the account already has a device history, so
	// the first-registration path is closed for it.
	ErrAlreadyBootstrapped = errors.New("e2eestore: account already bootstrapped")
	// ErrDuplicate means a record with the same identity already exists.
	ErrDuplicate = errors.New("e2eestore: duplicate record")
)

// TrustState mirrors openim.device.DeviceTrustState. The numeric values are the
// protocol enum values and must not be renumbered.
type TrustState int32

const (
	TrustStateUnspecified TrustState = 0
	TrustStatePending     TrustState = 1
	TrustStateTrusted     TrustState = 2
	// TrustStateActive and TrustStateInactive express activity only, never
	// authorization.
	TrustStateActive    TrustState = 3
	TrustStateInactive  TrustState = 4
	TrustStateSuspended TrustState = 5
	TrustStateRevoked   TrustState = 6
	TrustStateExpired   TrustState = 7
)

// IsTerminal reports whether the state can never be left.
func (s TrustState) IsTerminal() bool {
	return s == TrustStateRevoked || s == TrustStateExpired
}

// CanAct reports whether a device in this state may take part in sessions and
// may authorize other devices. PENDING, SUSPENDED and the terminal states
// cannot.
func (s TrustState) CanAct() bool {
	return s == TrustStateTrusted || s == TrustStateActive || s == TrustStateInactive
}

// Device is one registered device.
//
// KeyVersion and TrustVersion are both monotonic and independent: key rotation
// must not look like a trust change, and a trust change must not look like a
// key rotation.
type Device struct {
	UserID   string
	DeviceID string
	Platform int32

	// Signal identity public key. Never a signing key.
	IdentityPublicKey []byte
	// Device Signing Key public half (Ed25519). This is the only key that may
	// sign application-layer device trust material (ADR 0004 section 2.2).
	SigningPublicKey []byte
	// MLS signature public key bound by the signing key.
	MLSSignaturePublicKey []byte

	KeyVersion         int64
	SignatureAlgorithm int32

	DeviceName   string
	RegisteredAt int64

	TrustState TrustState
	// 1 = FULL, 2 = TEMPORARY_GUEST. A temporary guest never restores history
	// and never authorizes another device.
	TrustLevel int32

	LastActiveAt  int64
	IdleExpiresAt int64

	// Monotonic per device. A write carrying a lower version must be refused.
	TrustVersion   int64
	TrustChangedAt int64
	// Empty when the change came from a recovery flow rather than a device.
	TrustChangedBy string
	TrustReason    string

	EvidenceSignature    []byte
	EvidenceAlgorithm    int32
	EvidenceInputVersion string
}

// TrustRecord is the append-only trust history of one device.
type TrustRecord struct {
	UserID                string
	DeviceID              string
	TrustState            TrustState
	StateChangedAt        int64
	ChangedByDeviceID     string
	Reason                string
	Version               int64
	EvidenceSignature     []byte
	SignatureAlgorithm    int32
	SignatureInputVersion string
}

// RevocationTarget is one device a revocation operation actually changed.
type RevocationTarget struct {
	DeviceID     string
	TrustVersion int64
}

// Revocation is the signed evidence of one revocation operation.
//
// It is stored per operation, not per device: one operation reserves one
// directory version and writes one record, so a reader never observes half of
// an operation. Everything a verifier needs to rebuild the signed bytes is
// here; nothing in it is secret, but the reason is handed to every reader,
// which is why the server bounds its length.
type Revocation struct {
	UserID string
	// DirectoryVersion reserved for this operation.
	DirectoryVersion int64

	// The device that signed the revocation and the key version it signed with.
	RevokedByDeviceID     string
	AuthorizingKeyVersion int64
	// The target that is inside the signed bytes.
	SignedTargetDeviceID string

	Reason                   string
	RevokedAt                int64
	RevokeAllOtherDevices    bool
	RevokesTrust             bool
	ExpectedDirectoryVersion int64

	Signature             []byte
	SignatureAlgorithm    int32
	SignatureInputVersion string
	TenantID              string
	OperationID           string
	IssuedAt              int64
	ExpiresAt             int64

	// Targets are the devices whose state this operation actually changed, in
	// ascending device identifier order. An operation that changed nothing
	// writes no record at all.
	Targets []RevocationTarget
}

// Challenge is a short-lived, single-use authorization challenge.
//
// It binds the requesting device, its public material, the account, the scan
// session and the directory version, so an authorization cannot be replayed
// into another session, another device or a rolled-back directory.
type Challenge struct {
	ChallengeID                     string
	UserID                          string
	RequestingDeviceID              string
	RequestingIdentityPublicKey     []byte
	RequestingSigningPublicKey      []byte
	RequestingMLSSignaturePublicKey []byte
	RequestingPlatform              int32
	DeviceName                      string
	IssuedAt                        int64
	ExpiresAt                       int64
	Nonce                           []byte
	SessionID                       string
	ApproximateRegion               string
	KeyVersion                      int64
	SignatureAlgorithm              int32
	SignatureInputVersion           string
	DirectoryVersion                int64
	TenantID                        string

	Consumed         bool
	ConsumedAt       int64
	ConsumedByDevice string
}

// DirectoryEntry is one published public key directory entry.
//
// Sequence and DirectoryVersion are assigned by the server; the client signs
// only the material it knows (see docs/protocol/device-signature-inputs.md
// section 4.5).
type DirectoryEntry struct {
	UserID                string
	DeviceID              string
	IdentityPublicKey     []byte
	SignedPreKey          []byte
	SignedPreKeyID        int64
	Signature             []byte
	ExpiresAt             int64
	DirectoryVersion      int64
	Sequence              int64
	SigningPublicKey      []byte
	SignatureAlgorithm    int32
	MLSSignaturePublicKey []byte
	KeyVersion            int64
	SignatureInputVersion string
	TenantID              string

	// IssuedAt and OperationID are the two header fields of the signed input
	// that the publisher chose. They are stored and returned unchanged so a
	// reader can rebuild the signed bytes and verify the entry without
	// trusting the server (docs/protocol/device-signature-inputs.md).
	IssuedAt    int64
	OperationID string
}

// KeyPackage is one uploaded piece of public key material of a device
// (AGENTS.md section 36).
//
// The server never interprets Material: it is produced and consumed by the
// protocol library. What the server stores is the envelope, the device
// signature over it and the claim state.
type KeyPackage struct {
	UserID       string
	DeviceID     string
	KeyPackageID string

	Protocol    string
	CipherSuite string
	// OneTime separates single-use material from rotatable signed material.
	OneTime bool

	// Material is opaque to the server.
	Material []byte

	IssuedAt  int64
	ExpiresAt int64

	KeyVersion            int64
	Signature             []byte
	SignatureAlgorithm    int32
	SignatureInputVersion string
	TenantID              string

	// UploadOperationID is the operation identifier of the upload request
	// that produced Signature. It is part of the signed header, so a device
	// that fetches this package can rebuild the signed bytes and verify it.
	// It is never the operation of the fetch that claimed the package.
	UploadOperationID string

	UploadedAt int64

	// ClaimedByOperationID is empty while the package is available. A claimed
	// package never returns to the pool, even when the response was lost.
	ClaimedByOperationID string
	ClaimedByUserID      string
	ClaimedByDeviceID    string
	ClaimedAt            int64
}

// KeyPackageClaim identifies one attempt to consume a package.
type KeyPackageClaim struct {
	TargetUserID      string
	TargetDeviceID    string
	RequesterUserID   string
	RequesterDeviceID string
	OperationID       string
	Protocol          string
	CipherSuite       string
	OneTime           bool
	NowMs             int64
}

// CapabilityOption is one named option of a capability declaration.
//
// A mandatory option must be understood by the peer: an option nobody
// understands must never be silently ignored, because it may carry a security
// requirement (AGENTS.md section 45). A non-mandatory option only affects an
// ordinary feature and may be ignored.
type CapabilityOption struct {
	Name      string
	Mandatory bool
}

// CapabilityRecord is the last accepted capability declaration of one device
// (AGENTS.md section 45).
//
// It is authenticated: the declaration is signed by the device signing key and
// the server verifies it against the stored public key of that device. A
// declaration is never trusted for what it claims about a protocol: it only
// records what this build says it can do, and it never substitutes for actual
// protocol verification.
//
// Nothing secret is stored here: versions, suite names, capability values and
// option names are metadata.
type CapabilityRecord struct {
	UserID   string
	DeviceID string

	// CapabilityVersion is monotonic per device. A declaration whose version
	// is not strictly greater than the stored one must be refused: an older
	// declaration is a replay and must never replace a newer one.
	CapabilityVersion int64

	SdkVersion       string
	ProtocolVersion  string
	MinSecureVersion string
	MaxSecureVersion string
	CipherSuite      string

	Capabilities []int32
	Options      []CapabilityOption

	Deprecated bool

	IssuedAt  int64
	ExpiresAt int64

	KeyVersion            int64
	Signature             []byte
	SignatureAlgorithm    int32
	SignatureInputVersion string
	TenantID              string

	StoredAt int64
}

// TokenBinding records which device a token was issued to.
//
// The JWT issued by the auth domain carries no device claim, so the binding is
// kept here. A revocation deletes the bindings of the device and kicks those
// tokens, which is what makes a revoked device fail with an unexpired token.
type TokenBinding struct {
	UserID     string
	PlatformID int32
	// TokenID is the JWT ID claim.
	TokenID  string
	Token    string
	DeviceID string
	BoundAt  int64
}

// LoginRecord is one sign-in kept for the device centre.
type LoginRecord struct {
	UserID            string
	DeviceID          string
	LoggedInAt        int64
	ApproximateRegion string
	Platform          int32
	Anomaly           bool
	AnomalyReason     string
}

// AccountState holds the per-account counters and the bootstrap flag.
//
// Bootstrapped never returns to false: an account that already has a device
// history must never be able to run the first-registration path again, because
// that path grants trust without an authorizing device.
type AccountState struct {
	UserID           string
	Bootstrapped     bool
	BootstrappedAt   int64
	DirectoryVersion int64
	Sequence         int64
}

// Store is the persistence surface of the E2EE module.
//
// Every rule below is a requirement on every implementation.
type Store interface {
	// BootstrapAccount atomically claims the first-registration right of an
	// account.
	//
	// It must return (true, nil) for exactly one caller per account and
	// (false, nil) for every later caller, including concurrent ones. It must
	// never reset an existing account state.
	BootstrapAccount(ctx context.Context, userID string, nowMs int64) (claimed bool, err error)

	// InsertDevice stores a new device.
	//
	// It must fail with ErrDuplicate when the device already exists, including
	// when the stored device is in a terminal state: a revoked credential must
	// never be re-created.
	InsertDevice(ctx context.Context, d *Device) error

	// GetDevice returns one device, or ErrNotFound.
	GetDevice(ctx context.Context, userID, deviceID string) (*Device, error)

	// ListDevices returns every device of the account, including terminal ones.
	ListDevices(ctx context.Context, userID string) ([]*Device, error)

	// CountDevices returns the number of devices that are not terminal.
	CountDevices(ctx context.Context, userID string) (int, error)

	// UpdateDevice replaces a device record.
	//
	// It must refuse the write with ErrConflict when d.TrustVersion is lower
	// than the stored one, and with ErrTerminal when the stored device is in a
	// terminal state and the write would change the trust state or the key
	// material. A stale snapshot restored from a backup must therefore never
	// resurrect a revoked device.
	UpdateDevice(ctx context.Context, d *Device) error

	// AppendTrustRecord appends to the trust history. It must reject a record
	// whose Version is not greater than the last stored version of that device.
	AppendTrustRecord(ctx context.Context, r *TrustRecord) error

	// ListTrustRecords returns the trust history of the account.
	ListTrustRecords(ctx context.Context, userID string) ([]*TrustRecord, error)

	// AppendRevocation appends the evidence of one revocation operation.
	//
	// It must refuse a record that already exists for the same (user, directory
	// version) with ErrDuplicate: the evidence log is append-only, and one
	// directory version belongs to exactly one operation.
	AppendRevocation(ctx context.Context, r *Revocation) error

	// Revocations returns the evidence of the account recorded at a directory
	// version strictly greater than sinceDirectoryVersion, oldest first.
	//
	// limit bounds the number of operations in a page, not the number of
	// devices: every record of a returned version is included, so a caller can
	// advance its cursor to the highest version it received. hasMore reports
	// whether further versions exist.
	Revocations(ctx context.Context, userID string, sinceDirectoryVersion int64, limit int) ([]*Revocation, bool, error)

	// InsertChallenge stores a challenge. The challenge ID must be unique.
	InsertChallenge(ctx context.Context, c *Challenge) error

	// GetChallenge returns a challenge without consuming it.
	GetChallenge(ctx context.Context, challengeID string) (*Challenge, error)

	// ConsumeChallenge atomically consumes a single-use challenge.
	//
	// It must return ErrChallengeUsed when the challenge was already consumed,
	// ErrChallengeExpired when it is past its expiry and ErrNotFound when it
	// does not exist. Two concurrent callers must never both succeed.
	ConsumeChallenge(ctx context.Context, challengeID, byDeviceID string, nowMs int64) (*Challenge, error)

	// NextDirectoryVersion returns the next monotonic directory version of the
	// account and stores it.
	NextDirectoryVersion(ctx context.Context, userID string) (int64, error)

	// DirectoryVersion returns the current directory version of the account.
	DirectoryVersion(ctx context.Context, userID string) (int64, error)

	// NextSequence returns the next global sequence number.
	NextSequence(ctx context.Context) (int64, error)

	// UpsertDirectoryEntry stores a directory entry.
	//
	// It must refuse the write with ErrConflict when the stored entry for the
	// same device has a higher DirectoryVersion: a rolled-back directory must
	// never overwrite a newer one.
	UpsertDirectoryEntry(ctx context.Context, e *DirectoryEntry) error

	// DirectoryEntries returns entries of the account with a sequence strictly
	// greater than sinceSequence, oldest first. hasMore reports whether more
	// entries exist beyond the returned page.
	DirectoryEntries(ctx context.Context, userID string, sinceSequence int64, limit int) ([]*DirectoryEntry, bool, error)

	// BindToken records the device a token was issued to. Re-binding the same
	// token to another device must be refused with ErrConflict.
	BindToken(ctx context.Context, b *TokenBinding) error

	// DeviceForToken returns the device a token is bound to, or ErrNotFound when
	// the token is not device-bound.
	DeviceForToken(ctx context.Context, userID string, platformID int32, tokenID string) (string, error)

	// TokensForDevice returns every token binding of one device.
	TokensForDevice(ctx context.Context, userID, deviceID string) ([]*TokenBinding, error)

	// DeleteTokenBindings removes every token binding of one device.
	DeleteTokenBindings(ctx context.Context, userID, deviceID string) error

	// AppendLoginRecord appends a login record.
	AppendLoginRecord(ctx context.Context, r *LoginRecord) error

	// LoginRecords returns the login records of one device at or after since,
	// newest first. hasMore reports whether more records exist.
	LoginRecords(ctx context.Context, userID, deviceID string, since int64, limit int) ([]*LoginRecord, bool, error)

	// InsertKeyPackage stores one uploaded package.
	//
	// It must return ErrDuplicate when a package with the same
	// (user, device, keyPackageID) already exists, so a re-uploaded or
	// replayed package can never create a second copy of the same material.
	InsertKeyPackage(ctx context.Context, p *KeyPackage) error

	// ClaimKeyPackage atomically claims one available package.
	//
	// The rules are not advisory:
	//
	//   - A repeated claim with the same (requester user, requester device,
	//     operation ID) returns the package that claim already took, so a lost
	//     response can be retried safely. It must never pick a second package.
	//   - That retry rule is bound to the whole request, not only to the
	//     requester. When a claim identity already exists for another target or
	//     another selection (protocol, cipher suite, one-time), the call must be
	//     refused with ErrConflict and must never return a package that belongs
	//     to another target: an operation ID is signed for exactly one fetch.
	//   - Two different claims must never receive the same package.
	//   - An expired package must never be handed out.
	//   - A claimed package must never return to the pool, whether or not the
	//     caller received the response.
	//
	// When nothing is available it returns (nil, 0, nil): exhaustion is a
	// recoverable state the caller reports to the client, not an error and
	// never a reason to fall back to plaintext.
	ClaimKeyPackage(ctx context.Context, c KeyPackageClaim) (*KeyPackage, int, error)

	// CountAvailableKeyPackages returns how many packages of one device are
	// still usable at nowMs: unclaimed and not expired.
	CountAvailableKeyPackages(ctx context.Context, userID, deviceID string, nowMs int64) (int, error)

	// DeleteKeyPackages removes every package of one device, claimed or not.
	// A revocation must take the inventory of that device out of circulation.
	DeleteKeyPackages(ctx context.Context, userID, deviceID string) error

	// UpsertCapabilities stores the capability declaration of one device.
	//
	// It must refuse the write with ErrConflict when the stored record has a
	// CapabilityVersion greater than or equal to the incoming one, so a
	// replayed older declaration can never replace a newer one.
	UpsertCapabilities(ctx context.Context, r *CapabilityRecord) error

	// GetCapabilities returns the stored declaration of one device, or
	// ErrNotFound. An expired declaration must still be returned: expiry is a
	// policy decision of the caller, not a reason to hide state.
	GetCapabilities(ctx context.Context, userID, deviceID string) (*CapabilityRecord, error)

	// ListCapabilities returns every stored declaration of an account.
	ListCapabilities(ctx context.Context, userID string) ([]*CapabilityRecord, error)

	// There is deliberately no delete for a capability declaration: removing
	// the record would also remove the monotonic watermark, so a replayed
	// older declaration would be accepted as if it were the first one. A
	// device that may no longer act is excluded by its trust state when the
	// declaration is reported and when a negotiation is computed.

	// Close releases the resources of the store.
	Close(ctx context.Context) error
}
