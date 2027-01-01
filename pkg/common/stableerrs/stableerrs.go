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

// Package stableerrs defines the 18 stable error codes and their five
// disposal actions approved by the maintainer decision of 2027-01-01
// (DEC-47 §5.1 and §5.2), together with the typed error and the strict
// classification mechanism approved by DEC-47 §5.3.
//
// What this package is. It is the definition stage of DEC-47: the approved
// names and actions are defined once, in one place, and every classification
// goes through an exact match against that definition. The authoritative
// contract stays docs/contracts/errors.txt and docs/contracts/errors.v1.json;
// the names and actions here are transcribed from them and must not be added
// to, removed, renamed or reinterpreted.
//
// What this package is not. It is not the wiring stage. No server entry point
// returns a classified error yet, no client receives a stable code, and no
// cross-process carrier exists: adding one is a protocol change that has to
// follow Protocol First (DEC-47 §5.5), and the protocol release is not
// confirmed. The wiring stage and the acceptance stage are therefore not
// started and must not be reported as started (DEC-47 §5.1 requires the three
// stages to be recorded separately).
//
// Four properties are deliberate.
//
//   - A stable code is never derived from error text, from a language, from a
//     substring relationship or from a third party error description
//     (DEC-47 §5.3). Classification is an exact match against the approved
//     names and, for an existing error, a standard library error chain lookup.
//   - An unknown error is never mapped to success and never mapped to a safely
//     retryable state (DEC-47 §5.3). The zero Code and the zero Action are not
//     contract values, an unclassified code resolves to no action at all, and
//     no method in this package reports success or retry safety. The contract
//     defines an action per code but no retryable flag, so none is inferred.
//   - A classified error keeps the original server error reachable through the
//     standard library error chain, so the original numeric code stays
//     available for controlled diagnosis (docs/contracts/guide.md §99).
//   - A classified error is not a numeric server error and not a tools error
//     wrapper. It must not be returned in place of an existing server error on
//     a path that extracts the numeric code: the wiring stage has to verify
//     how the existing unwrap helper traverses this type before any entry
//     point adopts it, because tools cannot be modified (KI-152).
package stableerrs

import (
	"errors"
	"fmt"
)

// Code is one of the 18 stable error codes of DEC-47.
//
// The zero value is not a contract value: it means that an error is not
// classified.
type Code string

// The 18 approved stable error codes, transcribed verbatim from
// docs/contracts/errors.txt.
const (
	CodeInvalidArgument       Code = "INVALID_ARGUMENT"
	CodeInvalidFilter         Code = "INVALID_FILTER"
	CodeUnsupportedCapability Code = "UNSUPPORTED_CAPABILITY"
	CodePermissionDenied      Code = "PERMISSION_DENIED"
	CodeDeviceRevoked         Code = "DEVICE_REVOKED"
	CodeCursorExpired         Code = "CURSOR_EXPIRED"
	CodeResyncRequired        Code = "RESYNC_REQUIRED"
	CodeNetworkUnavailable    Code = "NETWORK_UNAVAILABLE"
	CodeRateLimited           Code = "RATE_LIMITED"
	CodeStorageFull           Code = "STORAGE_FULL"
	CodeAuthRequired          Code = "AUTH_REQUIRED"
	CodeReferenceExpired      Code = "REFERENCE_EXPIRED"
	CodeReferenceRevoked      Code = "REFERENCE_REVOKED"
	CodeIntegrityFailed       Code = "INTEGRITY_FAILED"
	CodeSecurityBlocked       Code = "SECURITY_BLOCKED"
	CodeConflict              Code = "CONFLICT"
	CodeUnknownOutcome        Code = "UNKNOWN_OUTCOME"
	CodeCancelled             Code = "CANCELLED"
)

// Action is one of the five disposal actions of DEC-47.
//
// The zero value is not a contract value: it means that no action applies.
type Action string

// The five approved disposal actions, transcribed verbatim from
// docs/contracts/errors.v1.json.
const (
	ActionStop    Action = "STOP"
	ActionReset   Action = "RESET"
	ActionBackoff Action = "BACKOFF"
	ActionWait    Action = "WAIT"
	ActionQuery   Action = "QUERY"
)

// contractOrder is the listing order of docs/contracts/errors.txt.
var contractOrder = []Code{
	CodeInvalidArgument,
	CodeInvalidFilter,
	CodeUnsupportedCapability,
	CodePermissionDenied,
	CodeDeviceRevoked,
	CodeCursorExpired,
	CodeResyncRequired,
	CodeNetworkUnavailable,
	CodeRateLimited,
	CodeStorageFull,
	CodeAuthRequired,
	CodeReferenceExpired,
	CodeReferenceRevoked,
	CodeIntegrityFailed,
	CodeSecurityBlocked,
	CodeConflict,
	CodeUnknownOutcome,
	CodeCancelled,
}

// contractActions is the disposal action of every approved code, transcribed
// verbatim from docs/contracts/errors.v1.json. A code that is absent from this
// table is not an approved code.
var contractActions = map[Code]Action{
	CodeInvalidArgument:       ActionStop,
	CodeInvalidFilter:         ActionStop,
	CodeUnsupportedCapability: ActionStop,
	CodePermissionDenied:      ActionStop,
	CodeDeviceRevoked:         ActionStop,
	CodeCursorExpired:         ActionReset,
	CodeResyncRequired:        ActionReset,
	CodeNetworkUnavailable:    ActionBackoff,
	CodeRateLimited:           ActionBackoff,
	CodeStorageFull:           ActionWait,
	CodeAuthRequired:          ActionWait,
	CodeReferenceExpired:      ActionStop,
	CodeReferenceRevoked:      ActionStop,
	CodeIntegrityFailed:       ActionStop,
	CodeSecurityBlocked:       ActionStop,
	CodeConflict:              ActionQuery,
	CodeUnknownOutcome:        ActionQuery,
	CodeCancelled:             ActionStop,
}

// AllCodes returns the 18 approved codes in contract order.
//
// The returned slice is a copy: a caller cannot change the definition.
func AllCodes() []Code {
	out := make([]Code, len(contractOrder))
	copy(out, contractOrder)
	return out
}

// IsValid reports whether c is one of the 18 approved codes.
func (c Code) IsValid() bool {
	_, ok := contractActions[c]
	return ok
}

// IsValid reports whether a is one of the five approved disposal actions.
func (a Action) IsValid() bool {
	switch a {
	case ActionStop, ActionReset, ActionBackoff, ActionWait, ActionQuery:
		return true
	default:
		return false
	}
}

// ParseCode parses one contract name exactly.
//
// It performs no trimming, no case folding, no prefix, suffix or substring
// matching and no language detection: a stable code must never be derived from
// text similarity (DEC-47 §5.3). The second result is false and the returned
// code is the zero code when s is not an approved name.
func ParseCode(s string) (Code, bool) {
	code := Code(s)
	if !code.IsValid() {
		return "", false
	}
	return code, true
}

// ActionOf returns the approved disposal action of an approved code.
//
// The second result is false and the returned action is the zero action when c
// is not one of the 18 approved codes. An unknown error therefore resolves to
// no action at all, which is neither a stop nor any of the actions that let a
// client continue (DEC-47 §5.3).
func ActionOf(c Code) (Action, bool) {
	action, ok := contractActions[c]
	if !ok {
		return "", false
	}
	return action, true
}

// Error is a stable code attached to an original server error.
//
// It deliberately does not implement the numeric server error interface and
// does not implement the tools error wrapper interfaces: it must not be
// mistaken for a server error code, and it must not be returned in place of
// one on a path that extracts the numeric code.
type Error struct {
	code  Code
	cause error
}

// Wrap attaches an approved stable code to an original error.
//
// It refuses a code that is not one of the 18 approved codes, because an
// unclassified error must never be presented as a classified one. It refuses a
// nil original error, because a classified error has to keep the original
// numeric code available for controlled diagnosis. It refuses an original
// error that already carries a stable code, because two codes on one error
// would make the classification ambiguous.
func Wrap(code Code, cause error) (*Error, error) {
	if !code.IsValid() {
		return nil, fmt.Errorf("stableerrs: %q is not one of the approved stable error codes", string(code))
	}
	if cause == nil {
		return nil, errors.New("stableerrs: a classified error must keep the original error")
	}
	if _, ok := CodeOf(cause); ok {
		return nil, errors.New("stableerrs: the original error already carries a stable error code")
	}
	return &Error{code: code, cause: cause}, nil
}

// StableCode returns the approved stable code of this error.
func (e *Error) StableCode() Code { return e.code }

// Unwrap returns the original error, so the original numeric code stays
// reachable through the standard library error chain.
func (e *Error) Unwrap() error { return e.cause }

// Error names the stable code and nothing else.
//
// The original error text is deliberately not concatenated: a diagnostic line
// must not gain text from this type, and the original error stays available
// through Unwrap for controlled diagnosis (DEC-81 B4 redaction requirement and
// docs/contracts/guide.md §95).
func (e *Error) Error() string { return "stable error " + string(e.code) }

// CodeOf returns the stable code carried by err.
//
// It looks only at the standard library error chain and never reads error
// text. The second result is false and the returned code is the zero code when
// err is nil, when err carries no stable code, and when the carried value is
// not one of the 18 approved codes: an error value that carries no approved
// code must never be reported as classified. A wrapper that does not implement
// Unwrap is not traversed: the wiring stage has to verify traversal before an
// entry point adopts this type.
func CodeOf(err error) (Code, bool) {
	if err == nil {
		return "", false
	}
	var classified *Error
	if errors.As(err, &classified) && classified != nil && classified.code.IsValid() {
		return classified.code, true
	}
	return "", false
}
