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

package outbox

import (
	"crypto/sha256"
	"encoding/hex"
	"unicode/utf8"
)

// validateKey refuses a business key with an empty component. An empty tenant
// is the single tenant deployment and is allowed.
func validateKey(key Key) error {
	if key.SendID == "" || key.ConversationID == "" || key.ClientMsgID == "" {
		return ErrInvalidRequest
	}
	return nil
}

func validateNow(nowMs int64) error {
	if nowMs <= 0 {
		return ErrInvalidRequest
	}
	return nil
}

func validateOwner(owner string) error {
	if owner == "" {
		return ErrInvalidRequest
	}
	return nil
}

// normalizeEnqueue validates an enqueue attempt and returns the digest of the
// canonical encoding of its envelope. It writes nothing. The envelope is
// checked against the whitelist rules and against the business key fail
// closed: an unknown version, a forbidden field or option, a missing field, a
// mismatched identity or an oversized envelope is refused.
func normalizeEnqueue(req EnqueueRequest) (string, error) {
	if err := validateKey(req.Key); err != nil {
		return "", err
	}
	if err := validateNow(req.NowMs); err != nil {
		return "", err
	}
	if err := validateEnvelopeForKey(req.Key, req.Envelope); err != nil {
		return "", err
	}
	return envelopeDigest(req.Envelope.Encode()), nil
}

// envelopeDigest is the lower case hex SHA-256 digest of an encoded
// envelope. It is computed here, never supplied by a caller, so the digest a
// task carries always describes the envelope the task stores. Because
// Envelope.Encode is deterministic, the same Envelope always yields the same
// digest.
func envelopeDigest(encoded []byte) string {
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// truncate shortens a diagnostic text to at most max bytes without cutting a
// UTF-8 sequence in half, so a stored reason or error stays readable.
func truncate(text string, max int) string {
	if len(text) <= max {
		return text
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// cloneTask returns a copy a caller may keep, so a caller can never change a
// stored task through the value it was handed.
func cloneTask(task *Task) *Task {
	if task == nil {
		return nil
	}
	cloned := *task
	cloned.Envelope = task.Envelope.Clone()
	return &cloned
}
