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

package msg

import (
	"reflect"
	"sort"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/webhookupgrade"
)

// TestUpgradeDiagnoseUsesTheSameWhitelist keeps the preflight upgrade check
// and the whitelist the send path enforces from drifting apart. The check
// reports to an operator which fields an enabled BeforeMsgModify callback may
// no longer rewrite, so a whitelist change that is not mirrored there would
// report the wrong fields.
func TestUpgradeDiagnoseUsesTheSameWhitelist(t *testing.T) {
	want := make([]string, 0, len(allowedMsgModifyFields))
	for name := range allowedMsgModifyFields {
		want = append(want, name)
	}
	sort.Strings(want)
	if got := webhookupgrade.AllowedFieldNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("webhookupgrade.AllowedFieldNames() = %v, want the enforced whitelist %v", got, want)
	}
}
