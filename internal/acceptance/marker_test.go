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

package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// The expected values below were produced by an independent implementation
// (Python hmac and hashlib over the canonical encoding the interface
// documents), so they are a real oracle and not a copy of this package.
const (
	markerInputKAT1 = "6f70656e696d2f653265652f616363657074616e63652f6d61726b6572000000000100000000000000027531000000026331000000026d31"
	markerInputKAT2 = "6f70656e696d2f653265652f616363657074616e63652f6d61726b65720000000001000000027431000000027532000000026332000000026d32"
	markerInputKAT3 = "6f70656e696d2f653265652f616363657074616e63652f6d61726b65720000000001000000000000000261620000000163000000016d"
	markerInputKAT4 = "6f70656e696d2f653265652f616363657074616e63652f6d61726b65720000000001000000000000000161000000026263000000016d"

	markerMAC1 = "54f8c73edde795b6460f8fe7a47ac1fa602402fc64a354c95f6e07c89043996f"
	markerMAC2 = "e57539e0f38a882e488aa509c61230480172102173d186448efa4d6cc99b80cf"
)

func markerKATKey(version int) MarkerKey {
	return MarkerKey{Version: version, Key: testKeyMaterial(version)}
}

func TestMarkerInputMatchesTheCanonicalEncoding(t *testing.T) {
	cases := []struct {
		name string
		key  Key
		want string
	}{
		{"single tenant", Key{SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"}, markerInputKAT1},
		{"with a tenant", Key{TenantID: "t1", SendID: "u2", ConversationID: "c2", ClientMsgID: "m2"}, markerInputKAT2},
		{"boundary left", Key{SendID: "ab", ConversationID: "c", ClientMsgID: "m"}, markerInputKAT3},
		{"boundary right", Key{SendID: "a", ConversationID: "bc", ClientMsgID: "m"}, markerInputKAT4},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got, err := MarkerInput(c.key)
			if err != nil {
				t.Fatalf("MarkerInput: %v", err)
			}
			want, err := hex.DecodeString(c.want)
			if err != nil {
				t.Fatalf("bad fixture: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("canonical input mismatch\n got %x\nwant %x", got, want)
			}
		})
	}
}

func TestMarkerMatchesAnIndependentKnownAnswer(t *testing.T) {
	got, err := Marker(markerKATKey(1), Key{SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"})
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	if got != markerMAC1 {
		t.Fatalf("marker mismatch\n got %s\nwant %s", got, markerMAC1)
	}
	got, err = Marker(markerKATKey(2), Key{TenantID: "t1", SendID: "u2", ConversationID: "c2", ClientMsgID: "m2"})
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	if got != markerMAC2 {
		t.Fatalf("marker mismatch\n got %s\nwant %s", got, markerMAC2)
	}
}

// A naive concatenation would make ("ab","c") and ("a","bc") collide, which
// would let one business key impersonate another.
func TestMarkerIsUnambiguousAcrossFieldBoundaries(t *testing.T) {
	left := Key{SendID: "ab", ConversationID: "c", ClientMsgID: "m"}
	right := Key{SendID: "a", ConversationID: "bc", ClientMsgID: "m"}

	leftInput, err := MarkerInput(left)
	if err != nil {
		t.Fatalf("MarkerInput: %v", err)
	}
	rightInput, err := MarkerInput(right)
	if err != nil {
		t.Fatalf("MarkerInput: %v", err)
	}
	if bytes.Equal(leftInput, rightInput) {
		t.Fatal("the canonical input must not collide across field boundaries")
	}

	leftMarker, err := Marker(markerKATKey(1), left)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	rightMarker, err := Marker(markerKATKey(1), right)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	if leftMarker == rightMarker {
		t.Fatal("two different business keys must not share a marker")
	}
}

func TestMarkerDependsOnEveryComponentAndOnTheKeyVersion(t *testing.T) {
	base := Key{TenantID: "t1", SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"}
	baseMarker, err := Marker(markerKATKey(1), base)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}

	variants := map[string]Key{
		"tenant":       {TenantID: "t2", SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"},
		"send":         {TenantID: "t1", SendID: "u2", ConversationID: "c1", ClientMsgID: "m1"},
		"conversation": {TenantID: "t1", SendID: "u1", ConversationID: "c2", ClientMsgID: "m1"},
		"client msg":   {TenantID: "t1", SendID: "u1", ConversationID: "c1", ClientMsgID: "m2"},
	}
	for name, key := range variants {
		got, err := Marker(markerKATKey(1), key)
		if err != nil {
			t.Fatalf("Marker(%s): %v", name, err)
		}
		if got == baseMarker {
			t.Fatalf("the marker must depend on the %s component", name)
		}
	}

	otherVersion, err := Marker(markerKATKey(2), base)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	if otherVersion == baseMarker {
		t.Fatal("the marker must depend on the marker key version")
	}
}

func TestMarkerIsKeyedAndNotAPlainDigest(t *testing.T) {
	key := Key{SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"}
	input, err := MarkerInput(key)
	if err != nil {
		t.Fatalf("MarkerInput: %v", err)
	}
	got, err := Marker(markerKATKey(1), key)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	if len(got) != 64 {
		t.Fatalf("the marker must be 64 hex characters, got %d", len(got))
	}
	plain := sha256.Sum256(input)
	if got == hex.EncodeToString(plain[:]) {
		t.Fatal("the marker must be keyed, not a plain digest of the canonical input")
	}
	naive := sha256.Sum256([]byte(key.TenantID + key.SendID + key.ConversationID + key.ClientMsgID))
	if got == hex.EncodeToString(naive[:]) {
		t.Fatal("the marker must not be a digest of a naive concatenation")
	}
}

func TestMarkerRejectsUnusableKeyMaterial(t *testing.T) {
	key := Key{SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"}
	unusable := []MarkerKey{
		{Version: 1, Key: nil},
		{Version: 1, Key: []byte{}},
		{Version: 1, Key: make([]byte, 31)},
		{Version: 0, Key: testKeyMaterial(1)},
		{Version: -1, Key: testKeyMaterial(1)},
	}
	for _, mk := range unusable {
		if _, err := Marker(mk, key); !errors.Is(err, ErrInvalidMarkerKey) {
			t.Fatalf("unusable key material (version %d, %d bytes) must be ErrInvalidMarkerKey, got %v", mk.Version, len(mk.Key), err)
		}
	}
}

func TestMarkerInputRejectsAnEmptyBusinessKeyComponent(t *testing.T) {
	for _, key := range []Key{
		{ConversationID: "c1", ClientMsgID: "m1"},
		{SendID: "u1", ClientMsgID: "m1"},
		{SendID: "u1", ConversationID: "c1"},
	} {
		if _, err := MarkerInput(key); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("an empty business key component must be ErrInvalidRequest, got %v", err)
		}
	}
	// An empty tenant is the single tenant deployment, not an error.
	if _, err := MarkerInput(Key{SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"}); err != nil {
		t.Fatalf("an empty tenant must be accepted: %v", err)
	}
}

func TestStaticKeyRingValidatesItsMaterial(t *testing.T) {
	if _, err := NewStaticKeyRing(1, nil); !errors.Is(err, ErrInvalidMarkerKey) {
		t.Fatalf("an empty key ring must be ErrInvalidMarkerKey, got %v", err)
	}
	if _, err := NewStaticKeyRing(1, map[int][]byte{1: make([]byte, 16)}); !errors.Is(err, ErrInvalidMarkerKey) {
		t.Fatalf("short key material must be ErrInvalidMarkerKey, got %v", err)
	}
	if _, err := NewStaticKeyRing(2, map[int][]byte{1: testKeyMaterial(1)}); !errors.Is(err, ErrInvalidMarkerKey) {
		t.Fatalf("a current version without material must be ErrInvalidMarkerKey, got %v", err)
	}

	material := testKeyMaterial(1)
	ring, err := NewStaticKeyRing(2, map[int][]byte{1: material, 2: testKeyMaterial(2)})
	if err != nil {
		t.Fatalf("NewStaticKeyRing: %v", err)
	}
	// The ring must copy the material it was given.
	material[0] = 0xff
	got, ok := ring.Key(1)
	if !ok {
		t.Fatal("version 1 must resolve")
	}
	if got.Key[0] == 0xff {
		t.Fatal("the key ring must not alias the material it was given")
	}
	if _, ok := ring.Key(3); ok {
		t.Fatal("an unknown version must not resolve")
	}
	current, err := ring.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if current.Version != 2 {
		t.Fatalf("the current version must be 2, got %d", current.Version)
	}
	// The material a caller receives must be a copy as well.
	current.Key[0] = 0xee
	again, err := ring.Current()
	if err != nil || again.Key[0] == 0xee {
		t.Fatalf("the key ring must not hand out its own material: %v (%v)", again, err)
	}
}
