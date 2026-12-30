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

package e2eesig

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// Device trust signatures (ADR 0004).
//
// The server verifies Ed25519 (RFC 8032) signatures with the Go standard
// library. It never implements the algorithm itself, and it never signs on
// behalf of a device: the only signature it produces is the directory
// checkpoint, with the independent server directory signing key.
//
// The signed bytes are NOT a protobuf serialization. They are a canonical CBOR
// array defined in docs/protocol/device-signature-inputs.md, so that every
// runtime produces the same bytes.

// SignatureInputVersion is the version of the canonical signing input. A
// request that names any other version must be refused, never interpreted.
const SignatureInputVersion = "openim.device.sig.v1"

// SignatureAlgorithmEd25519 is the only algorithm identifier this build
// accepts. Downgrading to anything else is forbidden.
const SignatureAlgorithmEd25519 = "ed25519"

// Signing domains. The domain is part of the signed bytes, so a signature made
// for one operation can never be replayed as another.
const (
	DomainRegister            = "device.register"
	DomainAuthorize           = "device.authorize"
	DomainRevoke              = "device.revoke"
	DomainRotate              = "device.rotate"
	DomainDirectoryEntry      = "device.directory-entry"
	DomainTokenBinding        = "device.token-binding"
	DomainDirectoryCheckpoint = "directory.checkpoint"
	// DomainKeyPackage authenticates one uploaded key package: the material is
	// opaque to the server, so the device signing key binds it to the device,
	// the protocol, the suite and the expiry.
	DomainKeyPackage = "device.key-package"
	// DomainKeyPackageFetch authenticates a request to consume one key package
	// of another device. An unauthorized device must never receive key
	// material, so the requester signs as well.
	DomainKeyPackageFetch = "device.key-package-fetch"
	// DomainCapabilityReport authenticates a capability declaration. The device
	// itself signs its identity, key version, versions, cipher suite and declared
	// capabilities with the Device Signing Key, so a report cannot be replayed
	// across devices or downgraded to an older capability version.
	DomainCapabilityReport = "device.capability-report"
)

// Ed25519 key and signature lengths. A public key or signature of any other
// length is rejected before any verification is attempted.
const (
	ed25519PublicKeyLength = ed25519.PublicKeySize
	ed25519SignatureLength = ed25519.SignatureSize
)

// Errors of the signature layer. They deliberately do not describe how far a
// verification got: distinguishing "bad signature" from "bad length" would
// leak progress to a forger.
var (
	ErrSignatureAlgorithm = errors.New("e2ee: unsupported signature algorithm")
	ErrSignatureVersion   = errors.New("e2ee: unsupported signature input version")
	ErrSignatureDomain    = errors.New("e2ee: signature domain mismatch")
	ErrSignatureInvalid   = errors.New("e2ee: signature verification failed")
	ErrSignatureTime      = errors.New("e2ee: signature is outside its validity window")
	ErrSigningKeyLength   = errors.New("e2ee: signing public key must be an Ed25519 public key")
)

// maxClockSkewMs is how far a client clock may be ahead of the server before an
// issuedAt is refused. It exists to tolerate ordinary clock drift, not to
// extend the life of a signature: expiresAt is still enforced.
const maxClockSkewMs = 5 * 60 * 1000

var (
	encModeOnce sync.Once
	encMode     cbor.EncMode
	encModeErr  error
)

// deterministicEncMode returns the RFC 8949 core deterministic encoder.
//
// The signing input uses only definite-length arrays, text strings, byte
// strings, unsigned integers and booleans, so the encoder options below are a
// statement of intent as much as an enforcement: no map ordering, no
// indefinite lengths and no shortest-float questions can arise.
func deterministicEncMode() (cbor.EncMode, error) {
	encModeOnce.Do(func() {
		opts := cbor.CoreDetEncOptions()
		encMode, encModeErr = opts.EncMode()
	})
	return encMode, encModeErr
}

// Header is the common prefix of every signing input.
type Header struct {
	// TenantID identifies the service instance. It stops a signature made
	// against one deployment from being replayed against another.
	TenantID string
	UserID   string
	// OperationID identifies this operation.
	OperationID string
	// IssuedAt and ExpiresAt are Unix milliseconds. ExpiresAt is 0 when the
	// operation has no expiry.
	IssuedAt  int64
	ExpiresAt int64
}

// encodeSigningInput builds the canonical CBOR array: the fixed header followed
// by the operation specific tail, in the order defined by the specification.
//
// Elements are converted to a small set of CBOR types on purpose. Passing an
// arbitrary Go value here would make the signed bytes depend on how the value
// happens to be represented.
func encodeSigningInput(domain string, h Header, tail []any) ([]byte, error) {
	if domain == "" {
		return nil, errors.New("e2ee: signing domain must not be empty")
	}
	items := make([]any, 0, 8+len(tail))
	items = append(items,
		SignatureInputVersion,
		SignatureAlgorithmEd25519,
		domain,
		h.TenantID,
		h.UserID,
		h.OperationID,
		uint64(nonNegative(h.IssuedAt)),
		uint64(nonNegative(h.ExpiresAt)),
	)
	for i, v := range tail {
		switch v.(type) {
		case string, []byte, bool, uint64, []any:
			items = append(items, v)
		default:
			return nil, fmt.Errorf("e2ee: signing input element %d has an unsupported type %T", i, v)
		}
	}
	mode, err := deterministicEncMode()
	if err != nil {
		return nil, err
	}
	return mode.Marshal(items)
}

// nonNegative clamps a timestamp to zero. A negative timestamp is never valid,
// and encoding it as an unsigned integer would otherwise wrap it into a huge
// value that could look like a far future expiry.
func nonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// RegisterSigningInput is signed by the device being registered: it proves the
// caller holds the private half of the device signing key.
func RegisterSigningInput(h Header, targetDeviceID string, targetSigningPublicKey, targetIdentityPublicKey, targetMLSSignaturePublicKey []byte, keyVersion int64, platform int32) ([]byte, error) {
	return encodeSigningInput(DomainRegister, h, []any{
		targetDeviceID,
		bytesOrEmpty(targetSigningPublicKey),
		bytesOrEmpty(targetIdentityPublicKey),
		bytesOrEmpty(targetMLSSignaturePublicKey),
		uint64(nonNegative(keyVersion)),
		uint64(nonNegative(int64(platform))),
	})
}

// AuthorizeSigningInput is signed by an already trusted device that has the
// right to authorize another device.
func AuthorizeSigningInput(h Header, authorizingDeviceID, targetDeviceID string, targetSigningPublicKey, targetIdentityPublicKey, targetMLSSignaturePublicKey []byte, keyVersion int64, challengeID string, challengeNonce []byte, sessionID string, directoryVersion int64) ([]byte, error) {
	return encodeSigningInput(DomainAuthorize, h, []any{
		authorizingDeviceID,
		targetDeviceID,
		bytesOrEmpty(targetSigningPublicKey),
		bytesOrEmpty(targetIdentityPublicKey),
		bytesOrEmpty(targetMLSSignaturePublicKey),
		uint64(nonNegative(keyVersion)),
		challengeID,
		bytesOrEmpty(challengeNonce),
		sessionID,
		uint64(nonNegative(directoryVersion)),
	})
}

// RevokeSigningInput is signed by a device that has the right to revoke.
func RevokeSigningInput(h Header, authorizingDeviceID, targetDeviceID string, expectedDirectoryVersion int64, revokesTrust, revokeAllOtherDevices bool, reason string) ([]byte, error) {
	return encodeSigningInput(DomainRevoke, h, []any{
		authorizingDeviceID,
		targetDeviceID,
		uint64(nonNegative(expectedDirectoryVersion)),
		revokesTrust,
		revokeAllOtherDevices,
		reason,
	})
}

// RotateSigningInput is signed by the device itself with its current signing
// key, and binds the new public material.
func RotateSigningInput(h Header, deviceID string, oldKeyVersion, newKeyVersion int64, newSigningPublicKey, newIdentityPublicKey, newMLSSignaturePublicKey []byte) ([]byte, error) {
	return encodeSigningInput(DomainRotate, h, []any{
		deviceID,
		uint64(nonNegative(oldKeyVersion)),
		uint64(nonNegative(newKeyVersion)),
		bytesOrEmpty(newSigningPublicKey),
		bytesOrEmpty(newIdentityPublicKey),
		bytesOrEmpty(newMLSSignaturePublicKey),
	})
}

// DirectoryEntrySigningInput is signed by the device that publishes the entry.
// The server assigned sequence and directory version are deliberately absent:
// the client cannot know them when it signs.
func DirectoryEntrySigningInput(h Header, deviceID string, signingPublicKey, identityPublicKey, signedPreKey []byte, signedPreKeyID int64, mlsSignaturePublicKey []byte, keyVersion int64) ([]byte, error) {
	return encodeSigningInput(DomainDirectoryEntry, h, []any{
		deviceID,
		bytesOrEmpty(signingPublicKey),
		bytesOrEmpty(identityPublicKey),
		bytesOrEmpty(signedPreKey),
		uint64(nonNegative(signedPreKeyID)),
		bytesOrEmpty(mlsSignaturePublicKey),
		uint64(nonNegative(keyVersion)),
	})
}

// TokenBindingSigningInput is signed by the device that asks for a token, so a
// token can be bound to a device instead of only to an account and platform.
func TokenBindingSigningInput(h Header, deviceID string, platformID int64, keyVersion int64) ([]byte, error) {
	return encodeSigningInput(DomainTokenBinding, h, []any{
		deviceID,
		uint64(nonNegative(platformID)),
		uint64(nonNegative(keyVersion)),
	})
}

// DirectoryCheckpointSigningInput is signed by the independent server
// directory signing key. It proves consistency and detects rollback; it never
// grants trust in a device.
func DirectoryCheckpointSigningInput(h Header, directoryVersion, sequence int64, rootHash []byte, keyID string) ([]byte, error) {
	return encodeSigningInput(DomainDirectoryCheckpoint, h, []any{
		uint64(nonNegative(directoryVersion)),
		uint64(nonNegative(sequence)),
		bytesOrEmpty(rootHash),
		keyID,
	})
}

// KeyPackageSigningInput is signed by the device that uploads the material.
//
// The server never interprets the package bytes; the signature binds them to
// the device, the package identifier, the protocol, the cipher suite, the
// one-time flag and the key version, so a package cannot be replayed as
// another device's, another suite's or another purpose's material.
func KeyPackageSigningInput(h Header, deviceID, keyPackageID, protocol, cipherSuite string, oneTime bool, keyPackage []byte, keyVersion int64) ([]byte, error) {
	return encodeSigningInput(DomainKeyPackage, h, []any{
		deviceID,
		keyPackageID,
		protocol,
		cipherSuite,
		oneTime,
		bytesOrEmpty(keyPackage),
		uint64(nonNegative(keyVersion)),
	})
}

// KeyPackageFetchSigningInput is signed by the device that asks for material.
//
// The header user is the requester; the target account is bound in the tail,
// so a fetch signed for one peer cannot be replayed against another.
func KeyPackageFetchSigningInput(h Header, requesterDeviceID, targetUserID, targetDeviceID, protocol, cipherSuite string, oneTime bool, requesterKeyVersion int64) ([]byte, error) {
	return encodeSigningInput(DomainKeyPackageFetch, h, []any{
		requesterDeviceID,
		targetUserID,
		targetDeviceID,
		protocol,
		cipherSuite,
		oneTime,
		uint64(nonNegative(requesterKeyVersion)),
	})
}

// CapabilityOption is one named option carried by a capability report.
//
// A mandatory option changes the safety of the declared capabilities, so a peer
// that does not understand it must reject the declaration rather than ignore it.
type CapabilityOption struct {
	Name      string
	Mandatory bool
}

// CapabilityReportSigningInput is signed by the device itself with its Device
// Signing Key. The header carries the tenant, account, operation and validity
// window; the tail binds the exact capability declaration.
//
// Capabilities and options are canonicalized internally so the signed bytes do
// not depend on the order a caller happened to pass: capabilities are sorted
// ascending by value and options ascending by option name (bytewise).
// Duplicate capabilities, duplicate option names and an empty option name are
// refused instead of silently dropped, because such a declaration is not well
// formed.
func CapabilityReportSigningInput(
	h Header,
	deviceID string,
	keyVersion, capabilityVersion int64,
	sdkVersion, protocolVersion, minSecureVersion, maxSecureVersion, cipherSuite string,
	capabilities []int32,
	options []CapabilityOption,
	deprecated bool,
) ([]byte, error) {
	values := make([]uint64, len(capabilities))
	for i, capability := range capabilities {
		values[i] = uint64(nonNegative(int64(capability)))
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	for i := 1; i < len(values); i++ {
		if values[i] == values[i-1] {
			return nil, fmt.Errorf("e2ee: duplicate capability value %d", values[i])
		}
	}
	encodedCapabilities := make([]any, len(values))
	for i, value := range values {
		encodedCapabilities[i] = value
	}

	sortedOptions := append([]CapabilityOption(nil), options...)
	for _, option := range sortedOptions {
		if option.Name == "" {
			return nil, errors.New("e2ee: capability option name must not be empty")
		}
	}
	sort.Slice(sortedOptions, func(i, j int) bool {
		return sortedOptions[i].Name < sortedOptions[j].Name
	})
	for i := 1; i < len(sortedOptions); i++ {
		if sortedOptions[i].Name == sortedOptions[i-1].Name {
			return nil, fmt.Errorf("e2ee: duplicate capability option %q", sortedOptions[i].Name)
		}
	}
	encodedOptions := make([]any, len(sortedOptions))
	for i, option := range sortedOptions {
		encodedOptions[i] = []any{option.Name, option.Mandatory}
	}

	return encodeSigningInput(DomainCapabilityReport, h, []any{
		deviceID,
		uint64(nonNegative(keyVersion)),
		uint64(nonNegative(capabilityVersion)),
		sdkVersion,
		protocolVersion,
		minSecureVersion,
		maxSecureVersion,
		cipherSuite,
		encodedCapabilities,
		encodedOptions,
		deprecated,
	})
}

func bytesOrEmpty(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// VerifyEd25519 verifies a signature over an already built signing input.
//
// It refuses any public key or signature whose length is not the Ed25519 one,
// and it never reports how far a verification got.
func VerifyEd25519(publicKey, message, signature []byte) error {
	if len(publicKey) != ed25519PublicKeyLength {
		return ErrSigningKeyLength
	}
	if len(signature) != ed25519SignatureLength {
		return ErrSignatureInvalid
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return ErrSignatureInvalid
	}
	return nil
}

// RequireAlgorithmAndVersion refuses anything this build does not speak.
//
// The check is exact on purpose: an unknown algorithm or an unknown signature
// input version must never be interpreted, and there is no fallback.
func RequireAlgorithmAndVersion(algorithm string, inputVersion string) error {
	if algorithm != SignatureAlgorithmEd25519 {
		return ErrSignatureAlgorithm
	}
	if inputVersion != SignatureInputVersion {
		return ErrSignatureVersion
	}
	return nil
}

// ValidateSignatureWindow enforces the validity window of a signature.
func ValidateSignatureWindow(issuedAt, expiresAt, nowMs int64) error {
	if issuedAt <= 0 {
		return ErrSignatureTime
	}
	if issuedAt-nowMs > maxClockSkewMs {
		return ErrSignatureTime
	}
	if expiresAt > 0 && nowMs > expiresAt {
		return ErrSignatureTime
	}
	return nil
}
