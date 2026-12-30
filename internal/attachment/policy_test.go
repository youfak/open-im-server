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

package attachment

import (
	"errors"
	"testing"
	"time"

	pbattachment "github.com/openimsdk/protocol/attachment"
)

const (
	polUnspecified = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_UNSPECIFIED
	polDefault     = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_DEFAULT
	polFollow      = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FOLLOW_MESSAGE
	polFixed       = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FIXED_TTL
	polPermanent   = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_PERMANENT
)

func testDeployment() DeploymentPolicy {
	return DeploymentPolicy{DefaultTTL: 7 * 24 * time.Hour, MaxTTL: 30 * 24 * time.Hour}
}

func TestTheDefaultStorageLifetimeIsTheDeploymentDefault(t *testing.T) {
	dep := testDeployment()
	for _, policy := range []pbattachment.AttachmentStoragePolicy{polUnspecified, polDefault} {
		ttl, err := ClampStorageLifetime(StorageLifetimeRequest{Policy: policy}, dep, nil)
		if err != nil {
			t.Fatalf("the deployment default must be honoured: %v", err)
		}
		if ttl != dep.DefaultTTL {
			t.Fatalf("expected the deployment default %s, got %s", dep.DefaultTTL, ttl)
		}
	}
}

func TestADeploymentWithoutAPositiveDefaultIsRefused(t *testing.T) {
	if _, err := ClampStorageLifetime(StorageLifetimeRequest{Policy: polDefault}, DeploymentPolicy{}, nil); err == nil {
		t.Fatal("a deployment without a positive default storage lifetime must be refused")
	}
}

func TestAGroupPolicyMayShortenTheDefaultAndTheCapButNeverExtendThem(t *testing.T) {
	dep := testDeployment()
	group := &GroupLifetimePolicy{DefaultTTL: 24 * time.Hour, MaxTTL: 15 * 24 * time.Hour}

	ttl, err := ClampStorageLifetime(StorageLifetimeRequest{Policy: polDefault}, dep, group)
	if err != nil {
		t.Fatalf("the group default must be honoured: %v", err)
	}
	if ttl != 24*time.Hour {
		t.Fatalf("a group default must replace the deployment default, got %s", ttl)
	}

	ttl, err = ClampStorageLifetime(
		StorageLifetimeRequest{Policy: polFixed, RequestedTTL: 20 * 24 * time.Hour}, dep, group)
	if err != nil {
		t.Fatalf("a fixed lifetime must be honoured: %v", err)
	}
	if ttl != group.MaxTTL {
		t.Fatalf("a sender must never extend the lifetime beyond the group maximum, got %s", ttl)
	}

	// A group default above the deployment maximum must not extend it.
	ttl, err = ClampStorageLifetime(
		StorageLifetimeRequest{Policy: polDefault}, dep, &GroupLifetimePolicy{DefaultTTL: 90 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("the group default must be honoured: %v", err)
	}
	if ttl != dep.MaxTTL {
		t.Fatalf("a group default must not extend the deployment maximum, got %s", ttl)
	}
}

func TestAFixedStorageLifetimeIsRaisedToTheMinimumAndClampedToTheCaps(t *testing.T) {
	dep := testDeployment()

	ttl, err := ClampStorageLifetime(StorageLifetimeRequest{Policy: polFixed, RequestedTTL: time.Second}, dep, nil)
	if err != nil {
		t.Fatalf("a fixed lifetime must be honoured: %v", err)
	}
	if ttl != MinStorageLifetime {
		t.Fatalf("a lifetime that would end before the upload finishes must be raised, got %s", ttl)
	}

	ttl, err = ClampStorageLifetime(
		StorageLifetimeRequest{Policy: polFixed, RequestedTTL: 40 * 24 * time.Hour}, dep, nil)
	if err != nil {
		t.Fatalf("a fixed lifetime must be honoured: %v", err)
	}
	if ttl != dep.MaxTTL {
		t.Fatalf("a sender must never extend the lifetime beyond the deployment maximum, got %s", ttl)
	}

	for _, requested := range []time.Duration{0, -time.Hour} {
		if _, err := ClampStorageLifetime(
			StorageLifetimeRequest{Policy: polFixed, RequestedTTL: requested}, dep, nil); err == nil {
			t.Fatalf("a fixed lifetime of %s must be refused", requested)
		}
	}
}

func TestAFixedLifetimeOutsideTheConfiguredTiersIsRefusedInsteadOfBeingReplaced(t *testing.T) {
	dep := DeploymentPolicy{
		DefaultTTL: 7 * 24 * time.Hour,
		Tiers: []StorageTier{
			{Name: "1h", TTL: time.Hour},
			{Name: "7d", TTL: 7 * 24 * time.Hour},
			{Name: "permanent", TTL: 0},
		},
	}
	if err := ValidateTiers(dep.Tiers); err != nil {
		t.Fatalf("the reviewed tiers must be valid: %v", err)
	}
	for _, tier := range dep.Tiers {
		if tier.TTL == 0 {
			continue
		}
		if _, err := ClampStorageLifetime(
			StorageLifetimeRequest{Policy: polFixed, RequestedTTL: tier.TTL}, dep, nil); err != nil {
			t.Fatalf("the configured tier %q must be accepted: %v", tier.Name, err)
		}
	}

	if _, err := ClampStorageLifetime(
		StorageLifetimeRequest{Policy: polFixed, RequestedTTL: 3 * time.Hour}, dep, nil); err == nil {
		t.Fatal("a lifetime outside the configured tiers must be refused instead of being silently replaced")
	}

	dep.AllowCustom = true
	if _, err := ClampStorageLifetime(
		StorageLifetimeRequest{Policy: polFixed, RequestedTTL: 3 * time.Hour}, dep, nil); err != nil {
		t.Fatalf("a deployment that allows custom lifetimes must accept one: %v", err)
	}
}

func TestPermanentOnlyTakesEffectWhenNothingForcesAnExpiry(t *testing.T) {
	dep := testDeployment()
	ttl, err := ClampStorageLifetime(StorageLifetimeRequest{Policy: polPermanent}, dep, nil)
	if err != nil {
		t.Fatalf("permanent must be answered: %v", err)
	}
	if ttl != dep.MaxTTL {
		t.Fatalf("permanent must not take effect while a deployment maximum applies, got %s", ttl)
	}

	unbounded := DeploymentPolicy{DefaultTTL: 7 * 24 * time.Hour}
	ttl, err = ClampStorageLifetime(StorageLifetimeRequest{Policy: polPermanent}, unbounded, nil)
	if err != nil {
		t.Fatalf("permanent must be answered: %v", err)
	}
	if ttl != 0 {
		t.Fatalf("permanent must mean no storage expiry when nothing forces one, got %s", ttl)
	}

	// A group cap is a forced expiry policy too.
	group := &GroupLifetimePolicy{MaxTTL: 48 * time.Hour}
	ttl, err = ClampStorageLifetime(StorageLifetimeRequest{Policy: polPermanent}, unbounded, group)
	if err != nil {
		t.Fatalf("permanent must be answered: %v", err)
	}
	if ttl != group.MaxTTL {
		t.Fatalf("permanent must not take effect while a group maximum applies, got %s", ttl)
	}
}

func TestAFollowMessageRequestIsRefusedBeforeTheObjectIsBound(t *testing.T) {
	_, err := ClampStorageLifetime(StorageLifetimeRequest{Policy: polFollow}, testDeployment(), nil)
	if err == nil {
		t.Fatal("FOLLOW_MESSAGE must be refused instead of being replaced by another lifetime")
	}
	if !errors.Is(err, ErrFollowMessageUnresolved) {
		t.Fatalf("expected ErrFollowMessageUnresolved, got %v", err)
	}
}

func TestAnUnknownStoragePolicyIsNeverTreatedAsTheDefault(t *testing.T) {
	_, err := ClampStorageLifetime(
		StorageLifetimeRequest{Policy: pbattachment.AttachmentStoragePolicy(99)}, testDeployment(), nil)
	if err == nil {
		t.Fatal("an unknown storage policy must be refused")
	}
}

func TestAnInvalidTierListMakesThePolicyUnusable(t *testing.T) {
	cases := []struct {
		name  string
		tiers []StorageTier
	}{
		{"no name", []StorageTier{{TTL: time.Hour}}},
		{"duplicate name", []StorageTier{{Name: "1h", TTL: time.Hour}, {Name: "1h", TTL: 2 * time.Hour}}},
		{"negative lifetime", []StorageTier{{Name: "bad", TTL: -time.Hour}}},
	}
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			if err := ValidateTiers(one.tiers); err == nil {
				t.Fatal("an invalid tier list must be refused")
			}
		})
	}
}

func TestTheEarliestDeadlineDecidesWhenAndItsKindDecidesWhat(t *testing.T) {
	out, found := EarliestDeadline(
		Deadline{Kind: DeadlineServerStorage, At: 3000},
		Deadline{Kind: DeadlineMessageExpiration, At: 5000},
		Deadline{Kind: DeadlineAttachmentDestruction, At: 4000},
	)
	if !found {
		t.Fatal("a deadline must be found")
	}
	if out.Kind != DeadlineServerStorage || out.At != 3000 {
		t.Fatalf("expected the earliest deadline, got %+v", out)
	}
	if out.Kind.DestroysEveryCopy() {
		t.Fatal("a server storage expiry must never oblige a client to destroy a local copy")
	}
}

func TestALifetimeThatNeverEndsIsNotACandidate(t *testing.T) {
	out, found := EarliestDeadline(
		Deadline{Kind: DeadlineServerStorage},
		Deadline{Kind: DeadlineNone, At: 1},
	)
	if found {
		t.Fatalf("a lifetime that never ends must not produce a deadline, got %+v", out)
	}

	out, found = EarliestDeadline(
		Deadline{Kind: DeadlineServerStorage},
		Deadline{Kind: DeadlineMessageExpiration, At: 9000},
	)
	if !found || out.Kind != DeadlineMessageExpiration {
		t.Fatalf("expected the message expiration, got %+v (found=%v)", out, found)
	}
}

func TestADestructionIsNeverMaskedByAStorageExpiryOnTheSameInstant(t *testing.T) {
	out, found := EarliestDeadline(
		Deadline{Kind: DeadlineServerStorage, At: 4000},
		Deadline{Kind: DeadlineAttachmentDestruction, At: 4000},
	)
	if !found {
		t.Fatal("a deadline must be found")
	}
	if out.Kind != DeadlineAttachmentDestruction {
		t.Fatalf("on the same instant the destroying deadline must win, got %+v", out)
	}

	// The answer must not depend on the order of the candidates.
	out, _ = EarliestDeadline(
		Deadline{Kind: DeadlineAttachmentDestruction, At: 4000},
		Deadline{Kind: DeadlineServerStorage, At: 4000},
	)
	if out.Kind != DeadlineAttachmentDestruction {
		t.Fatalf("the answer must not depend on the candidate order, got %+v", out)
	}
}

func TestTheAnswerOnTheSameInstantNeverDependsOnTheCandidateOrder(t *testing.T) {
	// Two lifetimes of the same strength on the same instant: the answer must
	// still be the same one, whichever order they arrive in.
	first, found := EarliestDeadline(
		Deadline{Kind: DeadlineUnreferenced, At: 4_000},
		Deadline{Kind: DeadlineServerStorage, At: 4_000},
	)
	if !found || first.Kind != DeadlineServerStorage {
		t.Fatalf("expected the storage deadline, got %+v (found=%v)", first, found)
	}
	second, _ := EarliestDeadline(
		Deadline{Kind: DeadlineServerStorage, At: 4_000},
		Deadline{Kind: DeadlineUnreferenced, At: 4_000},
	)
	if second.Kind != first.Kind || second.At != first.At {
		t.Fatalf("the answer must not depend on the candidate order, got %+v and %+v", first, second)
	}

	// Two destroying lifetimes on the same instant are equally deterministic.
	third, _ := EarliestDeadline(
		Deadline{Kind: DeadlineAttachmentDestruction, At: 4_000},
		Deadline{Kind: DeadlineMessageExpiration, At: 4_000},
	)
	fourth, _ := EarliestDeadline(
		Deadline{Kind: DeadlineMessageExpiration, At: 4_000},
		Deadline{Kind: DeadlineAttachmentDestruction, At: 4_000},
	)
	if third.Kind != fourth.Kind || third.At != fourth.At {
		t.Fatalf("the answer must not depend on the candidate order, got %+v and %+v", third, fourth)
	}
	if !third.Kind.DestroysEveryCopy() {
		t.Fatal("both candidates destroy every controlled copy")
	}
}

func TestAPermanentStorageLifetimeProducesNoDeadline(t *testing.T) {
	permanent := StorageDeadline(1000, 0)
	if permanent.At != 0 || permanent.Kind != DeadlineServerStorage {
		t.Fatalf("a permanent storage lifetime must produce no deadline, got %+v", permanent)
	}

	d := StorageDeadline(1000, time.Hour)
	if d.Kind != DeadlineServerStorage || d.At != 1000+time.Hour.Milliseconds() {
		t.Fatalf("expected the storage deadline one hour after 1000, got %+v", d)
	}
	if d.Kind.DestroysEveryCopy() {
		t.Fatal("a server storage expiry must never destroy a local copy")
	}
}

func TestOnlyTheDestroyingKindsObligeAClientToDestroyALocalCopy(t *testing.T) {
	destroying := map[DeadlineKind]bool{
		DeadlineSessionLifecycle:      true,
		DeadlineMessageExpiration:     true,
		DeadlineAttachmentDestruction: true,
		DeadlineUnreferenced:          false,
	}
	for kind := DeadlineNone; kind <= DeadlineUnreferenced; kind++ {
		if got := kind.DestroysEveryCopy(); got != destroying[kind] {
			t.Fatalf("kind %d: expected destroys=%v, got %v", int32(kind), destroying[kind], got)
		}
	}
}
