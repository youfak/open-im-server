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

// Sentinel error returned by the message storage layer. It is exported so
// callers and tests can tell a refused write apart from a database failure.
var (
	// ErrMessageNotStored reports that the message a write targets is not
	// stored: the document or the message slot does not exist, or the message
	// was physically deleted. A revocation annotates an existing message and
	// must never create one or revive a deleted one.
	ErrMessageNotStored = errs.New("msg: message is not stored")
)
