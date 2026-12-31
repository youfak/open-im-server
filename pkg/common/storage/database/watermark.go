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

package database

import "github.com/openimsdk/tools/errs"

// Sentinel errors returned by the watermark storage layer. They are exported so
// callers and tests can tell a refused write apart from a database failure.
var (
	// ErrWatermarkInvalid reports a value that can never be stored as a
	// watermark, such as a negative sequence.
	ErrWatermarkInvalid = errs.New("watermark: value must not be negative")
	// ErrWatermarkOutOfRange reports a watermark that would hide messages the
	// conversation has already allocated (beyond the authoritative max_seq).
	ErrWatermarkOutOfRange = errs.New("watermark: value exceeds the authoritative boundary")
)
