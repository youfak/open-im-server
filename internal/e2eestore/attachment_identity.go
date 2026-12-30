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

package e2eestore

import (
	"crypto/rand"
	"encoding/hex"
)

// identifierBytes is the number of random bytes of every server generated
// attachment identifier. 16 bytes are 128 bits, which is the minimum ADR 0014
// section 4.1 and ADR 0015 section 4.1 require.
const identifierBytes = 16

// newOpaqueID returns an unpredictable identifier.
//
// It reads from the operating system CSPRNG only. An identifier must never be
// derived from a timestamp, a sequence number, a file name, a plaintext, a
// plaintext hash, a size, a MIME type or any other enumerable value, and it
// must never be derived from another identifier: referenceID, attachmentID and
// objectID are independent (ADR 0014 section 4.2).
//
// The encoding is lowercase hex, so an identifier is 32 characters long and
// satisfies the object reference shape the RPC layer validates.
func newOpaqueID() (string, error) {
	buf := make([]byte, identifierBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// newAttachmentID returns the identifier of a logical attachment.
func newAttachmentID() (string, error) { return newOpaqueID() }

// newReferenceID returns the identifier of one reference.
func newReferenceID() (string, error) { return newOpaqueID() }
