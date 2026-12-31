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

package internalrpc

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/spf13/viper"
)

// Severity classifies one finding of the upgrade check.
type Severity string

const (
	// SeverityBlocking marks a configuration this build refuses to start with.
	SeverityBlocking Severity = "blocking"
	// SeverityWarning marks a behaviour change or an untreated risk the
	// operator has to decide on.
	SeverityWarning Severity = "warning"
	// SeverityInfo marks a state that needs no action.
	SeverityInfo Severity = "info"
)

// Finding is one result of the upgrade check.
type Finding struct {
	Severity Severity
	// Code identifies the finding; it is stable and safe to match on.
	Code string
	// Detail explains the finding in one sentence.
	Detail string
}

// Diagnose reports what an upgrade to this build changes for the
// cross-instance entry and which untreated risks the configuration still
// carries. It performs no I/O and reads the configuration only, so it can
// run before any service starts.
func Diagnose(share config.Share) []Finding {
	var findings []Finding
	cfg := share.InternalRPC
	switch {
	case cfg.Enabled:
		if _, err := New(share); err != nil {
			findings = append(findings, Finding{
				Severity: SeverityBlocking,
				Code:     "entry_enabled_but_unusable",
				Detail:   "the process refuses to start with this entry configuration: " + err.Error(),
			})
		} else {
			findings = append(findings, Finding{
				Severity: SeverityWarning,
				Code:     "entry_enabled_without_anti_replay",
				Detail:   "the entry is enabled and its configuration is complete, but anti-replay (KI-150) and audit persistence (KI-149) are not implemented, so the enabling conditions of DEC-17 part three are not met",
			})
		}
	default:
		findings = append(findings, Finding{
			Severity: SeverityWarning,
			Code:     "entry_disabled",
			Detail:   "the entry is not registered: gateway online status, online push, kick and multi-terminal login check reach this instance only, so a multi-instance standalone deployment loses its fan-out",
		})
	}
	if isWeakSecret(share.Secret) {
		findings = append(findings, Finding{
			Severity: SeverityWarning,
			Code:     "share_secret_weak",
			Detail:   "share.secret is empty, a well known value or one repeated character; it still signs administrator tokens, JWTs and object links (KI-120)",
		})
	}
	return findings
}

// DiagnoseDocument reports the findings of Diagnose for one share.yml
// document, and additionally reports whether the document declares the
// internalRpc section at all: a file without the section was written before
// the entry was governed and upgrades to a disabled entry.
func DiagnoseDocument(data []byte) ([]Finding, error) {
	v := viper.New()
	v.SetConfigType(config.StructTagName)
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	var share config.Share
	if err := v.Unmarshal(&share, config.ApplyDecoderConfig); err != nil {
		return nil, err
	}
	findings := Diagnose(share)
	if !v.IsSet("internalRpc") {
		findings = append(findings, Finding{
			Severity: SeverityWarning,
			Code:     "internal_rpc_section_absent",
			Detail:   "share.yml declares no internalRpc section: it was written before the entry was governed and upgrades to a disabled entry",
		})
	}
	return findings, nil
}

// HasBlocking reports whether one finding makes this build refuse to start.
func HasBlocking(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityBlocking {
			return true
		}
	}
	return false
}

// Report renders one line per finding.
func Report(findings []Finding) string {
	var b strings.Builder
	for _, f := range findings {
		fmt.Fprintf(&b, "[%s] %s: %s\n", f.Severity, f.Code, f.Detail)
	}
	return b.String()
}
