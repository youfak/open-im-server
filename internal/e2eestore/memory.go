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
	"context"
	"sort"
	"strconv"
	"sync"
)

// Memory is an in-memory implementation of Store.
//
// It exists so the security rules of the interface can be exercised by tests
// without a database, and it must enforce exactly the same rules as the Mongo
// implementation. It is not a production store: nothing survives a restart,
// and a single process cannot be a deployment.
type Memory struct {
	mu sync.Mutex

	accounts   map[string]*AccountState
	devices    map[string]*Device
	trust      map[string][]*TrustRecord
	challenges map[string]*Challenge
	entries    map[string]*DirectoryEntry
	bindings   map[string]*TokenBinding
	logins     map[string][]*LoginRecord
	packages   map[string]*KeyPackage
	// capabilities holds the last accepted declaration of each device.
	capabilities map[string]*CapabilityRecord
	// revocations holds the evidence of every revocation operation of an
	// account, one record per directory version.
	revocations map[string][]*Revocation
	// claims maps a claim identity to what that claim took, so a retried
	// operation returns the same package instead of consuming a second one.
	claims map[string]claimRecord

	sequence int64
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		accounts:     make(map[string]*AccountState),
		devices:      make(map[string]*Device),
		trust:        make(map[string][]*TrustRecord),
		challenges:   make(map[string]*Challenge),
		entries:      make(map[string]*DirectoryEntry),
		bindings:     make(map[string]*TokenBinding),
		logins:       make(map[string][]*LoginRecord),
		packages:     make(map[string]*KeyPackage),
		capabilities: make(map[string]*CapabilityRecord),
		revocations:  make(map[string][]*Revocation),
		claims:       make(map[string]claimRecord),
	}
}

// keySep separates the parts of a composite key. It is a NUL byte, which
// cannot occur in a user ID, a device ID or a token ID.
var keySep = string(rune(0))

func deviceKey(userID, deviceID string) string { return userID + keySep + deviceID }

func tokenKey(userID string, platformID int32, tokenID string) string {
	return userID + keySep + strconv.Itoa(int(platformID)) + keySep + tokenID
}

func cloneDevice(d *Device) *Device {
	if d == nil {
		return nil
	}
	c := *d
	c.IdentityPublicKey = append([]byte(nil), d.IdentityPublicKey...)
	c.SigningPublicKey = append([]byte(nil), d.SigningPublicKey...)
	c.MLSSignaturePublicKey = append([]byte(nil), d.MLSSignaturePublicKey...)
	c.EvidenceSignature = append([]byte(nil), d.EvidenceSignature...)
	return &c
}

func cloneTrust(r *TrustRecord) *TrustRecord {
	if r == nil {
		return nil
	}
	c := *r
	c.EvidenceSignature = append([]byte(nil), r.EvidenceSignature...)
	return &c
}

func cloneChallenge(c *Challenge) *Challenge {
	if c == nil {
		return nil
	}
	out := *c
	out.RequestingIdentityPublicKey = append([]byte(nil), c.RequestingIdentityPublicKey...)
	out.RequestingSigningPublicKey = append([]byte(nil), c.RequestingSigningPublicKey...)
	out.RequestingMLSSignaturePublicKey = append([]byte(nil), c.RequestingMLSSignaturePublicKey...)
	out.Nonce = append([]byte(nil), c.Nonce...)
	return &out
}

func cloneEntry(e *DirectoryEntry) *DirectoryEntry {
	if e == nil {
		return nil
	}
	c := *e
	c.IdentityPublicKey = append([]byte(nil), e.IdentityPublicKey...)
	c.SignedPreKey = append([]byte(nil), e.SignedPreKey...)
	c.Signature = append([]byte(nil), e.Signature...)
	c.SigningPublicKey = append([]byte(nil), e.SigningPublicKey...)
	c.MLSSignaturePublicKey = append([]byte(nil), e.MLSSignaturePublicKey...)
	return &c
}

func cloneBinding(b *TokenBinding) *TokenBinding {
	if b == nil {
		return nil
	}
	c := *b
	return &c
}

func cloneLogin(r *LoginRecord) *LoginRecord {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

func (m *Memory) account(userID string) *AccountState {
	a, ok := m.accounts[userID]
	if !ok {
		a = &AccountState{UserID: userID}
		m.accounts[userID] = a
	}
	return a
}

func (m *Memory) BootstrapAccount(ctx context.Context, userID string, nowMs int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	a := m.account(userID)
	if a.Bootstrapped {
		return false, nil
	}
	a.Bootstrapped = true
	a.BootstrappedAt = nowMs
	return true, nil
}

func (m *Memory) InsertDevice(ctx context.Context, d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := deviceKey(d.UserID, d.DeviceID)
	if _, ok := m.devices[key]; ok {
		// A device that already exists must never be re-created, and a
		// terminal one must never be resurrected by re-registration.
		return ErrDuplicate
	}
	m.devices[key] = cloneDevice(d)
	return nil
}

func (m *Memory) GetDevice(ctx context.Context, userID, deviceID string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	d, ok := m.devices[deviceKey(userID, deviceID)]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneDevice(d), nil
}

func (m *Memory) ListDevices(ctx context.Context, userID string) ([]*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*Device
	for _, d := range m.devices {
		if d.UserID == userID {
			out = append(out, cloneDevice(d))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, nil
}

func (m *Memory) CountDevices(ctx context.Context, userID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	n := 0
	for _, d := range m.devices {
		if d.UserID == userID && !d.TrustState.IsTerminal() {
			n++
		}
	}
	return n, nil
}

func (m *Memory) UpdateDevice(ctx context.Context, d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := deviceKey(d.UserID, d.DeviceID)
	existing, ok := m.devices[key]
	if !ok {
		return ErrNotFound
	}
	// REVOKED and EXPIRED are terminal. Refusing every write is the strongest
	// form of the rule: a restored snapshot, a replayed authorization or a
	// concurrent writer can never move such a device again.
	if existing.TrustState.IsTerminal() {
		return ErrTerminal
	}
	if d.TrustVersion < existing.TrustVersion {
		return ErrConflict
	}
	m.devices[key] = cloneDevice(d)
	return nil
}

func (m *Memory) AppendTrustRecord(ctx context.Context, r *TrustRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := deviceKey(r.UserID, r.DeviceID)
	for _, existing := range m.trust[key] {
		if existing.Version >= r.Version {
			return ErrConflict
		}
	}
	m.trust[key] = append(m.trust[key], cloneTrust(r))
	return nil
}

func (m *Memory) ListTrustRecords(ctx context.Context, userID string) ([]*TrustRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*TrustRecord
	for key, records := range m.trust {
		if len(key) > len(userID) && key[:len(userID)] == userID && key[len(userID)] == 0 {
			for _, r := range records {
				out = append(out, cloneTrust(r))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceID != out[j].DeviceID {
			return out[i].DeviceID < out[j].DeviceID
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

func cloneRevocation(r *Revocation) *Revocation {
	if r == nil {
		return nil
	}
	c := *r
	c.Signature = append([]byte(nil), r.Signature...)
	c.Targets = append([]RevocationTarget(nil), r.Targets...)
	return &c
}

func (m *Memory) AppendRevocation(ctx context.Context, r *Revocation) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, existing := range m.revocations[r.UserID] {
		if existing.DirectoryVersion == r.DirectoryVersion {
			// One directory version belongs to exactly one operation; a second
			// record for it would let a reader see two different stories about
			// the same revocation.
			return ErrDuplicate
		}
	}
	m.revocations[r.UserID] = append(m.revocations[r.UserID], cloneRevocation(r))
	return nil
}

func (m *Memory) Revocations(ctx context.Context, userID string, sinceDirectoryVersion int64, limit int) ([]*Revocation, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	records := append([]*Revocation(nil), m.revocations[userID]...)
	sort.Slice(records, func(i, j int) bool {
		return records[i].DirectoryVersion < records[j].DirectoryVersion
	})
	var out []*Revocation
	for _, r := range records {
		if r.DirectoryVersion <= sinceDirectoryVersion {
			continue
		}
		if limit > 0 && len(out) >= limit {
			return out, true, nil
		}
		out = append(out, cloneRevocation(r))
	}
	return out, false, nil
}

func (m *Memory) InsertChallenge(ctx context.Context, c *Challenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.challenges[c.ChallengeID]; ok {
		return ErrDuplicate
	}
	m.challenges[c.ChallengeID] = cloneChallenge(c)
	return nil
}

func (m *Memory) GetChallenge(ctx context.Context, challengeID string) (*Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.challenges[challengeID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneChallenge(c), nil
}

func (m *Memory) ConsumeChallenge(ctx context.Context, challengeID, byDeviceID string, nowMs int64) (*Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.challenges[challengeID]
	if !ok {
		return nil, ErrNotFound
	}
	if c.Consumed {
		return nil, ErrChallengeUsed
	}
	if c.ExpiresAt > 0 && nowMs > c.ExpiresAt {
		return nil, ErrChallengeExpired
	}
	c.Consumed = true
	c.ConsumedAt = nowMs
	c.ConsumedByDevice = byDeviceID
	return cloneChallenge(c), nil
}

func (m *Memory) NextDirectoryVersion(ctx context.Context, userID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	a := m.account(userID)
	a.DirectoryVersion++
	return a.DirectoryVersion, nil
}

func (m *Memory) DirectoryVersion(ctx context.Context, userID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.account(userID).DirectoryVersion, nil
}

func (m *Memory) NextSequence(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sequence++
	return m.sequence, nil
}

func (m *Memory) UpsertDirectoryEntry(ctx context.Context, e *DirectoryEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := deviceKey(e.UserID, e.DeviceID)
	if existing, ok := m.entries[key]; ok && existing.DirectoryVersion > e.DirectoryVersion {
		return ErrConflict
	}
	m.entries[key] = cloneEntry(e)
	return nil
}

func (m *Memory) DirectoryEntries(ctx context.Context, userID string, sinceSequence int64, limit int) ([]*DirectoryEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*DirectoryEntry
	for _, e := range m.entries {
		if e.UserID == userID && e.Sequence > sinceSequence {
			out = append(out, cloneEntry(e))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

func (m *Memory) BindToken(ctx context.Context, b *TokenBinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := tokenKey(b.UserID, b.PlatformID, b.TokenID)
	if existing, ok := m.bindings[key]; ok && existing.DeviceID != b.DeviceID {
		// A token must never be re-bound to another device: that would let a
		// revoked device borrow a live token.
		return ErrConflict
	}
	m.bindings[key] = cloneBinding(b)
	return nil
}

func (m *Memory) DeviceForToken(ctx context.Context, userID string, platformID int32, tokenID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	b, ok := m.bindings[tokenKey(userID, platformID, tokenID)]
	if !ok {
		return "", ErrNotFound
	}
	return b.DeviceID, nil
}

func (m *Memory) TokensForDevice(ctx context.Context, userID, deviceID string) ([]*TokenBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*TokenBinding
	for _, b := range m.bindings {
		if b.UserID == userID && b.DeviceID == deviceID {
			out = append(out, cloneBinding(b))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TokenID < out[j].TokenID })
	return out, nil
}

func (m *Memory) DeleteTokenBindings(ctx context.Context, userID, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, b := range m.bindings {
		if b.UserID == userID && b.DeviceID == deviceID {
			delete(m.bindings, key)
		}
	}
	return nil
}

func (m *Memory) AppendLoginRecord(ctx context.Context, r *LoginRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := deviceKey(r.UserID, r.DeviceID)
	m.logins[key] = append(m.logins[key], cloneLogin(r))
	return nil
}

func (m *Memory) LoginRecords(ctx context.Context, userID, deviceID string, since int64, limit int) ([]*LoginRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*LoginRecord
	for _, r := range m.logins[deviceKey(userID, deviceID)] {
		if r.LoggedInAt >= since {
			out = append(out, cloneLogin(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LoggedInAt > out[j].LoggedInAt })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

func keyPackageKey(userID, deviceID, keyPackageID string) string {
	return userID + keySep + deviceID + keySep + keyPackageID
}

func claimKey(requesterUserID, requesterDeviceID, operationID string) string {
	return requesterUserID + keySep + requesterDeviceID + keySep + operationID
}

// claimRecord remembers what one claim identity already took. The request
// fingerprint is kept next to the package key so a reused operation ID can be
// told apart from an honest retry even after the package was deleted.
type claimRecord struct {
	packageKey     string
	targetUserID   string
	targetDeviceID string
	protocol       string
	cipherSuite    string
	oneTime        bool
}

// matches reports whether c asks for exactly the material this record took.
// An operation ID is signed for one target and one selection, so a reused
// identity must never be answered with material of another target.
func (r claimRecord) matches(c KeyPackageClaim) bool {
	return r.targetUserID == c.TargetUserID &&
		r.targetDeviceID == c.TargetDeviceID &&
		r.protocol == c.Protocol &&
		r.cipherSuite == c.CipherSuite &&
		r.oneTime == c.OneTime
}

func cloneKeyPackage(p *KeyPackage) *KeyPackage {
	if p == nil {
		return nil
	}
	c := *p
	c.Material = append([]byte(nil), p.Material...)
	c.Signature = append([]byte(nil), p.Signature...)
	return &c
}

// available reports whether a package may still be handed out.
func (p *KeyPackage) available(nowMs int64) bool {
	return p.ClaimedByOperationID == "" && p.ExpiresAt > nowMs
}

func (m *Memory) InsertKeyPackage(ctx context.Context, p *KeyPackage) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := keyPackageKey(p.UserID, p.DeviceID, p.KeyPackageID)
	if _, ok := m.packages[key]; ok {
		// A re-upload must never create a second copy of the same material.
		return ErrDuplicate
	}
	m.packages[key] = cloneKeyPackage(p)
	return nil
}

func (m *Memory) ClaimKeyPackage(ctx context.Context, c KeyPackageClaim) (*KeyPackage, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	identity := claimKey(c.RequesterUserID, c.RequesterDeviceID, c.OperationID)
	if record, ok := m.claims[identity]; ok {
		// A reused operation ID that asks for another target or another
		// selection must be refused instead of answered with material that
		// belongs to a different request.
		if !record.matches(c) {
			return nil, 0, ErrConflict
		}
		// A retry of the same operation returns what that operation already
		// took. When the package was deleted meanwhile, it returns nothing:
		// a retry must never be served with different material.
		p, exists := m.packages[record.packageKey]
		if !exists {
			return nil, m.countAvailableLocked(c.TargetUserID, c.TargetDeviceID, c.NowMs), nil
		}
		return cloneKeyPackage(p), m.countAvailableLocked(c.TargetUserID, c.TargetDeviceID, c.NowMs), nil
	}

	var candidate *KeyPackage
	var candidateKey string
	for key, p := range m.packages {
		if p.UserID != c.TargetUserID || p.DeviceID != c.TargetDeviceID {
			continue
		}
		if p.Protocol != c.Protocol || p.CipherSuite != c.CipherSuite || p.OneTime != c.OneTime {
			continue
		}
		if !p.available(c.NowMs) {
			continue
		}
		if candidate == nil ||
			p.UploadedAt < candidate.UploadedAt ||
			(p.UploadedAt == candidate.UploadedAt && p.KeyPackageID < candidate.KeyPackageID) {
			candidate = p
			candidateKey = key
		}
	}
	if candidate == nil {
		return nil, 0, nil
	}

	candidate.ClaimedByOperationID = c.OperationID
	candidate.ClaimedByUserID = c.RequesterUserID
	candidate.ClaimedByDeviceID = c.RequesterDeviceID
	candidate.ClaimedAt = c.NowMs
	m.claims[identity] = claimRecord{
		packageKey:     candidateKey,
		targetUserID:   c.TargetUserID,
		targetDeviceID: c.TargetDeviceID,
		protocol:       c.Protocol,
		cipherSuite:    c.CipherSuite,
		oneTime:        c.OneTime,
	}

	return cloneKeyPackage(candidate), m.countAvailableLocked(c.TargetUserID, c.TargetDeviceID, c.NowMs), nil
}

func (m *Memory) countAvailableLocked(userID, deviceID string, nowMs int64) int {
	n := 0
	for _, p := range m.packages {
		if p.UserID == userID && p.DeviceID == deviceID && p.available(nowMs) {
			n++
		}
	}
	return n
}

func (m *Memory) CountAvailableKeyPackages(ctx context.Context, userID, deviceID string, nowMs int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.countAvailableLocked(userID, deviceID, nowMs), nil
}

func (m *Memory) DeleteKeyPackages(ctx context.Context, userID, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, p := range m.packages {
		if p.UserID == userID && p.DeviceID == deviceID {
			delete(m.packages, key)
		}
	}
	return nil
}

func cloneCapabilityRecord(r *CapabilityRecord) *CapabilityRecord {
	if r == nil {
		return nil
	}
	c := *r
	c.Capabilities = append([]int32(nil), r.Capabilities...)
	c.Options = append([]CapabilityOption(nil), r.Options...)
	c.Signature = append([]byte(nil), r.Signature...)
	return &c
}

func (m *Memory) UpsertCapabilities(ctx context.Context, r *CapabilityRecord) error {
	if r == nil {
		return ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := deviceKey(r.UserID, r.DeviceID)
	// A declaration that is not strictly newer is a replay: it must never
	// replace what the server already accepted.
	if existing, ok := m.capabilities[key]; ok && existing.CapabilityVersion >= r.CapabilityVersion {
		return ErrConflict
	}
	m.capabilities[key] = cloneCapabilityRecord(r)
	return nil
}

func (m *Memory) GetCapabilities(ctx context.Context, userID, deviceID string) (*CapabilityRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.capabilities[deviceKey(userID, deviceID)]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneCapabilityRecord(record), nil
}

func (m *Memory) ListCapabilities(ctx context.Context, userID string) ([]*CapabilityRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*CapabilityRecord
	for _, record := range m.capabilities {
		if record.UserID == userID {
			out = append(out, cloneCapabilityRecord(record))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, nil
}

func (m *Memory) Close(ctx context.Context) error { return nil }
