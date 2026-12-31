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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// MarkerEncodingV1 is the version of the canonical marker input encoding. It
// is stored with every record, so a future encoding can be told apart from
// this one instead of silently colliding with it.
const MarkerEncodingV1 = 1

// markerDomainLabel separates this digest from every other use of the same
// key material.
const markerDomainLabel = "openim/e2ee/acceptance/marker"

// minMarkerKeyLen is the smallest marker key this package accepts.
const minMarkerKeyLen = 32

// markerRef identifies one marker of one key version.
type markerRef struct {
	version int
	marker  string
}

// validateKey refuses a business key with an empty component. An empty tenant
// is the single tenant deployment and is allowed.
func validateKey(key Key) error {
	if key.SendID == "" || key.ConversationID == "" || key.ClientMsgID == "" {
		return ErrInvalidRequest
	}
	return nil
}

// validateMarkerKey refuses unusable marker key material. A short key or a
// missing version would weaken the only thing that stops a deleted message
// from coming back.
func validateMarkerKey(mk MarkerKey) error {
	if mk.Version <= 0 || len(mk.Key) < minMarkerKeyLen {
		return ErrInvalidMarkerKey
	}
	return nil
}

// MarkerInput builds the canonical, versioned input of a marker.
//
// The encoding is the fixed domain label, a NUL terminator, the encoding
// version as a big endian uint32, and then every component of the business key
// as a big endian uint32 length followed by its bytes. The lengths make the
// encoding unambiguous: ("ab","c") and ("a","bc") never produce the same input,
// which a concatenation with a separator could not guarantee.
func MarkerInput(key Key) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(markerDomainLabel)+1+4+4*4+
		len(key.TenantID)+len(key.SendID)+len(key.ConversationID)+len(key.ClientMsgID))
	out = append(out, markerDomainLabel...)
	out = append(out, 0)
	out = binary.BigEndian.AppendUint32(out, uint32(MarkerEncodingV1))
	for _, component := range []string{key.TenantID, key.SendID, key.ConversationID, key.ClientMsgID} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(component)))
		out = append(out, component...)
	}
	return out, nil
}

// Marker computes the keyed marker of a business key: the hex encoded
// HMAC-SHA-256 of the canonical input under the given marker key.
func Marker(mk MarkerKey, key Key) (string, error) {
	if err := validateMarkerKey(mk); err != nil {
		return "", err
	}
	input, err := MarkerInput(key)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, mk.Key)
	mac.Write(input)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// staticKeyRing is a key ring built from configuration. It never changes
// after construction, so it is safe for concurrent use.
type staticKeyRing struct {
	current int
	keys    map[int][]byte
}

// NewStaticKeyRing returns a key ring holding a copy of the given material.
//
// It refuses a ring whose current version has no material, a version that is
// not positive and any key shorter than 32 bytes: a ledger that cannot
// recompute a marker must fail closed, not accept with a weaker one.
func NewStaticKeyRing(current int, keys map[int][]byte) (KeyRing, error) {
	if current <= 0 || len(keys) == 0 {
		return nil, ErrInvalidMarkerKey
	}
	copied := make(map[int][]byte, len(keys))
	for version, material := range keys {
		if version <= 0 || len(material) < minMarkerKeyLen {
			return nil, ErrInvalidMarkerKey
		}
		copied[version] = append([]byte(nil), material...)
	}
	if _, ok := copied[current]; !ok {
		return nil, ErrInvalidMarkerKey
	}
	return &staticKeyRing{current: current, keys: copied}, nil
}

func (r *staticKeyRing) Current() (MarkerKey, error) {
	material, ok := r.keys[r.current]
	if !ok {
		return MarkerKey{}, ErrKeyUnavailable
	}
	return MarkerKey{Version: r.current, Key: append([]byte(nil), material...)}, nil
}

func (r *staticKeyRing) Key(version int) (MarkerKey, bool) {
	material, ok := r.keys[version]
	if !ok {
		return MarkerKey{}, false
	}
	return MarkerKey{Version: version, Key: append([]byte(nil), material...)}, true
}
