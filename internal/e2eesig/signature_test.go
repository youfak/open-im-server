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
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// ---- RFC 8032 official test vectors (section 7.1) ----
//
// The vectors are the official ones, not values produced by this repository.
// They pin that the verification path really is Ed25519 as specified.

type rfc8032Vector struct {
	name      string
	secretKey string
	publicKey string
	message   string
	signature string
}

var rfc8032Vectors = []rfc8032Vector{
	{
		name:      "TEST 1",
		secretKey: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		publicKey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		message:   "",
		signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
			"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
	},
	{
		name:      "TEST 2",
		secretKey: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		publicKey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		message:   "72",
		signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
			"085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
	},
	{
		name:      "TEST 3",
		secretKey: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
		publicKey: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
		message:   "af82",
		signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
			"18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
	},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestRFC8032OfficialVectors(t *testing.T) {
	for _, v := range rfc8032Vectors {
		t.Run(v.name, func(t *testing.T) {
			seed := mustHex(t, v.secretKey)
			msg := mustHex(t, v.message)
			wantSig := mustHex(t, v.signature)

			priv := ed25519.NewKeyFromSeed(seed)
			pub := priv.Public().(ed25519.PublicKey)
			if hex.EncodeToString(pub) != v.publicKey {
				t.Fatalf("public key mismatch: got %s want %s", hex.EncodeToString(pub), v.publicKey)
			}

			sig := ed25519.Sign(priv, msg)
			if hex.EncodeToString(sig) != v.signature {
				t.Fatalf("signature mismatch: got %s want %s", hex.EncodeToString(sig), v.signature)
			}

			// The verification path this module uses must accept the official
			// signature over the official message.
			if err := VerifyEd25519(pub, msg, wantSig); err != nil {
				t.Fatalf("official vector must verify: %v", err)
			}
		})
	}
}

func TestRFC8032VectorsRejectTampering(t *testing.T) {
	for _, v := range rfc8032Vectors {
		t.Run(v.name, func(t *testing.T) {
			pub := mustHex(t, v.publicKey)
			msg := mustHex(t, v.message)
			sig := mustHex(t, v.signature)

			tampered := append([]byte(nil), sig...)
			tampered[0] ^= 0x01
			if err := VerifyEd25519(pub, msg, tampered); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("a tampered signature must be refused, got %v", err)
			}

			if len(msg) > 0 {
				tamperedMsg := append([]byte(nil), msg...)
				tamperedMsg[0] ^= 0x01
				if err := VerifyEd25519(pub, tamperedMsg, sig); !errors.Is(err, ErrSignatureInvalid) {
					t.Fatalf("a tampered message must be refused, got %v", err)
				}
			}
		})
	}
}

func TestVerifyRejectsWrongLengths(t *testing.T) {
	pub := make([]byte, ed25519PublicKeyLength)
	sig := make([]byte, ed25519SignatureLength)
	msg := []byte("x")

	if err := VerifyEd25519(pub[:31], msg, sig); !errors.Is(err, ErrSigningKeyLength) {
		t.Fatalf("a short public key must be refused, got %v", err)
	}
	if err := VerifyEd25519(pub, msg, sig[:63]); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("a short signature must be refused, got %v", err)
	}
	if err := VerifyEd25519(pub, msg, append(sig, 0x00)); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("a long signature must be refused, got %v", err)
	}
}

// TestVerifyRejectsSubstitutedPublicKey pins that a signature made by one key
// is refused when the directory says another key. This is the server side of
// the public key substitution defence.
func TestVerifyRejectsSubstitutedPublicKey(t *testing.T) {
	seedA := make([]byte, ed25519.SeedSize)
	seedA[0] = 0x01
	privA := ed25519.NewKeyFromSeed(seedA)

	seedB := make([]byte, ed25519.SeedSize)
	seedB[0] = 0x02
	privB := ed25519.NewKeyFromSeed(seedB)

	msg := []byte("device.register")
	sig := ed25519.Sign(privA, msg)

	if err := VerifyEd25519(privA.Public().(ed25519.PublicKey), msg, sig); err != nil {
		t.Fatalf("the genuine key must verify: %v", err)
	}
	if err := VerifyEd25519(privB.Public().(ed25519.PublicKey), msg, sig); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("a substituted public key must be refused, got %v", err)
	}
}

func TestRequireAlgorithmAndVersion(t *testing.T) {
	if err := RequireAlgorithmAndVersion(SignatureAlgorithmEd25519, SignatureInputVersion); err != nil {
		t.Fatalf("the supported pair must be accepted: %v", err)
	}
	if err := RequireAlgorithmAndVersion("", SignatureInputVersion); !errors.Is(err, ErrSignatureAlgorithm) {
		t.Fatalf("an empty algorithm must be refused, got %v", err)
	}
	if err := RequireAlgorithmAndVersion("ecdsa-p256", SignatureInputVersion); !errors.Is(err, ErrSignatureAlgorithm) {
		t.Fatalf("an unknown algorithm must be refused, got %v", err)
	}
	if err := RequireAlgorithmAndVersion(SignatureAlgorithmEd25519, ""); !errors.Is(err, ErrSignatureVersion) {
		t.Fatalf("an empty input version must be refused, got %v", err)
	}
	if err := RequireAlgorithmAndVersion(SignatureAlgorithmEd25519, "openim.device.sig.v0"); !errors.Is(err, ErrSignatureVersion) {
		t.Fatalf("an unknown input version must be refused, got %v", err)
	}
}

func TestValidateSignatureWindow(t *testing.T) {
	const now = int64(1700000000000)

	if err := ValidateSignatureWindow(now, now+60000, now); err != nil {
		t.Fatalf("a current signature must be accepted: %v", err)
	}
	if err := ValidateSignatureWindow(0, now+60000, now); !errors.Is(err, ErrSignatureTime) {
		t.Fatalf("a signature without an issue time must be refused, got %v", err)
	}
	if err := ValidateSignatureWindow(now-60000, now-1, now); !errors.Is(err, ErrSignatureTime) {
		t.Fatalf("an expired signature must be refused, got %v", err)
	}
	if err := ValidateSignatureWindow(now+maxClockSkewMs+1, 0, now); !errors.Is(err, ErrSignatureTime) {
		t.Fatalf("a signature issued far in the future must be refused, got %v", err)
	}
	if err := ValidateSignatureWindow(now-60000, 0, now); err != nil {
		t.Fatalf("a signature without expiry must stay valid inside the window: %v", err)
	}
}

// ---- canonical signing input ----

func goldenHeader() Header {
	return Header{
		TenantID:    "tenant-1",
		UserID:      "user-1",
		OperationID: "op-1",
		IssuedAt:    1700000000000,
		ExpiresAt:   1700000060000,
	}
}

func mustHexFixed(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func goldenInputs(t *testing.T) map[string][]byte {
	t.Helper()
	signing := mustHexFixed(0x01)
	identity := mustHexFixed(0x02)
	mls := mustHexFixed(0x03)
	preKey := mustHexFixed(0x04)
	h := goldenHeader()

	inputs := map[string][]byte{}
	add := func(name string, b []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		inputs[name] = b
	}

	b, err := RegisterSigningInput(h, "device-2", signing, identity, mls, 1, 1)
	add(DomainRegister, b, err)
	b, err = AuthorizeSigningInput(h, "device-1", "device-2", signing, identity, mls, 1, "challenge-1", mustHexFixed(0x09), "session-1", 7)
	add(DomainAuthorize, b, err)
	b, err = RevokeSigningInput(h, "device-1", "device-2", 7, true, false, "lost device")
	add(DomainRevoke, b, err)
	b, err = RotateSigningInput(h, "device-1", 1, 2, signing, identity, mls)
	add(DomainRotate, b, err)
	b, err = DirectoryEntrySigningInput(h, "device-1", signing, identity, preKey, 42, mls, 1)
	add(DomainDirectoryEntry, b, err)
	b, err = TokenBindingSigningInput(h, "device-1", 1, 1)
	add(DomainTokenBinding, b, err)
	b, err = DirectoryCheckpointSigningInput(h, 7, 42, mustHexFixed(0x0a), "dir-key-1")
	add(DomainDirectoryCheckpoint, b, err)
	b, err = KeyPackageSigningInput(h, "device-1", "kp-1", "signal", "signal-v1", true, mustHexFixed(0x0b), 1)
	add(DomainKeyPackage, b, err)
	b, err = KeyPackageFetchSigningInput(h, "device-1", "user-2", "device-2", "signal", "signal-v1", true, 1)
	add(DomainKeyPackageFetch, b, err)
	b, err = CapabilityReportSigningInput(h, "device-1", 1, 5, "sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1", []int32{10, 2, 1}, []CapabilityOption{{Name: "beta", Mandatory: false}, {Name: "alpha", Mandatory: true}}, false)
	add(DomainCapabilityReport, b, err)

	return inputs
}

// TestSigningInputGoldenVectors pins the exact bytes of every signing input.
//
// The expected values are golden: they must never be edited to make a change
// pass. A change to the specification requires a new signature input version
// and new vectors.
func TestSigningInputGoldenVectors(t *testing.T) {
	inputs := goldenInputs(t)
	want := goldenSigningInputHex()

	for domain, got := range inputs {
		exp, ok := want[domain]
		if !ok {
			t.Fatalf("no golden vector for domain %q", domain)
		}
		if hex.EncodeToString(got) != exp {
			t.Errorf("domain %s: got %s want %s", domain, hex.EncodeToString(got), exp)
		}
	}
	if len(want) != len(inputs) {
		t.Fatalf("golden vector count %d does not match domain count %d", len(want), len(inputs))
	}
}

func TestSigningInputIsDeterministic(t *testing.T) {
	first := goldenInputs(t)
	second := goldenInputs(t)
	for domain := range first {
		if hex.EncodeToString(first[domain]) != hex.EncodeToString(second[domain]) {
			t.Fatalf("domain %s is not deterministic", domain)
		}
	}
}

// TestSigningInputsAreDomainSeparated pins that the same tail signed for one
// operation cannot be replayed as another operation.
func TestSigningInputsAreDomainSeparated(t *testing.T) {
	inputs := goldenInputs(t)
	seen := map[string]string{}
	for domain, b := range inputs {
		h := hex.EncodeToString(b)
		if other, dup := seen[h]; dup {
			t.Fatalf("domains %s and %s produce identical signing input", domain, other)
		}
		seen[h] = domain
	}
}

func TestSigningInputBindsEveryHeaderField(t *testing.T) {
	signing := mustHexFixed(0x01)
	identity := mustHexFixed(0x02)
	mls := mustHexFixed(0x03)
	base := goldenHeader()

	build := func(h Header) []byte {
		b, err := RegisterSigningInput(h, "device-2", signing, identity, mls, 1, 1)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		return b
	}

	reference := hex.EncodeToString(build(base))

	mutations := map[string]func(Header) Header{
		"tenantID":    func(h Header) Header { h.TenantID = "tenant-2"; return h },
		"userID":      func(h Header) Header { h.UserID = "user-2"; return h },
		"operationID": func(h Header) Header { h.OperationID = "op-2"; return h },
		"issuedAt":    func(h Header) Header { h.IssuedAt += 1; return h },
		"expiresAt":   func(h Header) Header { h.ExpiresAt += 1; return h },
	}
	for name, mutate := range mutations {
		if got := hex.EncodeToString(build(mutate(base))); got == reference {
			t.Fatalf("changing %s did not change the signing input", name)
		}
	}
}

func TestCapabilityReportSigningInputIsCanonical(t *testing.T) {
	h := goldenHeader()
	canonical, err := CapabilityReportSigningInput(
		h, "device-1", 1, 5,
		"sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1",
		[]int32{1, 2, 10},
		[]CapabilityOption{{Name: "alpha", Mandatory: true}, {Name: "beta", Mandatory: false}},
		false,
	)
	if err != nil {
		t.Fatalf("canonical input: %v", err)
	}
	unordered, err := CapabilityReportSigningInput(
		h, "device-1", 1, 5,
		"sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1",
		[]int32{10, 2, 1},
		[]CapabilityOption{{Name: "beta", Mandatory: false}, {Name: "alpha", Mandatory: true}},
		false,
	)
	if err != nil {
		t.Fatalf("unordered input: %v", err)
	}
	if hex.EncodeToString(canonical) != hex.EncodeToString(unordered) {
		t.Fatal("capability report signing input must not depend on input order")
	}

	if _, err := CapabilityReportSigningInput(
		h, "device-1", 1, 5,
		"sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1",
		[]int32{1, 1}, nil, false,
	); err == nil {
		t.Fatal("duplicate capabilities must be refused")
	}
	if _, err := CapabilityReportSigningInput(
		h, "device-1", 1, 5,
		"sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1",
		nil, []CapabilityOption{{Name: "", Mandatory: true}}, false,
	); err == nil {
		t.Fatal("an empty option name must be refused")
	}
	if _, err := CapabilityReportSigningInput(
		h, "device-1", 1, 5,
		"sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1",
		nil, []CapabilityOption{{Name: "alpha", Mandatory: true}, {Name: "alpha", Mandatory: false}}, false,
	); err == nil {
		t.Fatal("duplicate option names must be refused")
	}

	// The capability version is part of the signed tail: a replay of an older
	// declaration must not verify against a newer one.
	newer, err := CapabilityReportSigningInput(
		h, "device-1", 1, 6,
		"sdk-1.2.3", "openim.e2ee.v1", "1.0.0", "2.0.0", "signal-v1",
		[]int32{1, 2, 10},
		[]CapabilityOption{{Name: "alpha", Mandatory: true}, {Name: "beta", Mandatory: false}},
		false,
	)
	if err != nil {
		t.Fatalf("newer input: %v", err)
	}
	if hex.EncodeToString(newer) == hex.EncodeToString(canonical) {
		t.Fatal("capabilityVersion must be bound into the signing input")
	}
}

func TestSigningInputRejectsUnsupportedElementTypes(t *testing.T) {
	_, err := encodeSigningInput(DomainRegister, goldenHeader(), []any{float64(1.5)})
	if err == nil {
		t.Fatal("a float must not be encodable into a signing input")
	}
	if _, err := encodeSigningInput("", goldenHeader(), nil); err == nil {
		t.Fatal("an empty domain must be refused")
	}
}

// TestWriteGoldenVectors regenerates the cross-language vectors.
//
// It only runs when E2EE_VECTORS_OUT names an output path, so a normal test
// run never rewrites the pinned file.
func TestWriteGoldenVectors(t *testing.T) {
	out := os.Getenv("E2EE_VECTORS_OUT")
	if out == "" {
		t.Skip("set E2EE_VECTORS_OUT to regenerate the cross-language vectors")
	}

	inputs := goldenInputs(t)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	domains := make([]string, 0, len(inputs))
	for domain := range inputs {
		domains = append(domains, domain)
	}
	sortStrings(domains)

	vectors := make([]map[string]string, 0, len(domains))
	for _, domain := range domains {
		input := inputs[domain]
		vectors = append(vectors, map[string]string{
			"domain":    domain,
			"publicKey": hex.EncodeToString(pub),
			"input":     hex.EncodeToString(input),
			"signature": hex.EncodeToString(ed25519.Sign(priv, input)),
		})
	}

	payload := map[string]any{
		"signatureInputVersion": SignatureInputVersion,
		"signatureAlgorithm":    SignatureAlgorithmEd25519,
		"vectors":               vectors,
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(out, append(raw, byte(10)), 0o644); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
	t.Logf("wrote %d vectors to %s", len(vectors), out)
}

// sortStrings sorts in place without pulling in another import.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
