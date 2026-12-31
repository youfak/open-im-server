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
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// normalizeRequest validates an acceptance attempt and returns the normalised
// envelope digest. It writes nothing.
func normalizeRequest(req AcceptRequest) (string, error) {
	if err := validateKey(req.Key); err != nil {
		return "", err
	}
	if req.NowMs <= 0 {
		return "", ErrInvalidRequest
	}
	return normalizeDigest(req.EnvelopeDigest)
}

// normalizeDigest accepts a 64 character hexadecimal digest and returns it in
// lower case, so the same envelope always compares equal.
func normalizeDigest(digest string) (string, error) {
	if len(digest) != 64 {
		return "", ErrInvalidRequest
	}
	lower := strings.ToLower(digest)
	if _, err := hex.DecodeString(lower); err != nil {
		return "", ErrInvalidRequest
	}
	return lower, nil
}

// classifyRecord decides what a request that found an existing record means.
// A compacted record can never be accepted again, a different envelope is a
// conflict, and the same envelope is the retry of an acceptance that already
// happened.
func classifyRecord(record *Record, digest string) (*AcceptResult, error) {
	if record.State == StateCompacted {
		return nil, ErrNotReacceptable
	}
	if record.EnvelopeDigest != digest {
		return nil, ErrConflict
	}
	return &AcceptResult{Record: cloneRecord(record), Created: false}, nil
}

func cloneRecord(record *Record) *Record {
	if record == nil {
		return nil
	}
	c := *record
	return &c
}

// newServerMsgID returns a fresh server message ID. The system random source
// must never fail silently: an ID that is not unique would merge two
// messages.
func newServerMsgID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", ErrRandomSource
	}
	return hex.EncodeToString(buf[:]), nil
}

func containsVersion(versions []int, version int) bool {
	for _, v := range versions {
		if v == version {
			return true
		}
	}
	return false
}
