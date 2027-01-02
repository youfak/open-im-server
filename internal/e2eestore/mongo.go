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
	"errors"

	"github.com/openimsdk/tools/db/mongoutil"
	"github.com/openimsdk/tools/errs"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Collection names of the native E2EE persistence surface. These collections
// hold public device material, trust metadata and lifecycle state only; no
// message body, user private key, group secret or recovery key is stored here.
const (
	accountCollectionName      = "e2ee_device_account"
	deviceCollectionName       = "e2ee_device"
	trustCollectionName        = "e2ee_device_trust"
	challengeCollectionName    = "e2ee_device_challenge"
	directoryCollectionName    = "e2ee_public_key_directory"
	tokenBindingCollectionName = "e2ee_device_token_binding"
	loginRecordCollectionName  = "e2ee_device_login_record"
	keyPackageCollectionName   = "e2ee_key_package"
	capabilityCollectionName   = "e2ee_device_capability"
	revocationCollectionName   = "e2ee_device_revocation"
	sequenceCollectionName     = "e2ee_sequence"

	globalSequenceID = "global"
)

type accountDoc struct {
	UserID           string `bson:"_id"`
	Bootstrapped     bool   `bson:"bootstrapped"`
	BootstrappedAt   int64  `bson:"bootstrapped_at"`
	DirectoryVersion int64  `bson:"directory_version"`
	Sequence         int64  `bson:"sequence"`
}

type deviceDoc struct {
	UserID                string     `bson:"user_id"`
	DeviceID              string     `bson:"device_id"`
	Platform              int32      `bson:"platform"`
	IdentityPublicKey     []byte     `bson:"identity_public_key"`
	SigningPublicKey      []byte     `bson:"signing_public_key"`
	MLSSignaturePublicKey []byte     `bson:"mls_signature_public_key"`
	KeyVersion            int64      `bson:"key_version"`
	SignatureAlgorithm    int32      `bson:"signature_algorithm"`
	DeviceName            string     `bson:"device_name"`
	RegisteredAt          int64      `bson:"registered_at"`
	TrustState            TrustState `bson:"trust_state"`
	TrustLevel            int32      `bson:"trust_level"`
	LastActiveAt          int64      `bson:"last_active_at"`
	IdleExpiresAt         int64      `bson:"idle_expires_at"`
	TrustVersion          int64      `bson:"trust_version"`
	TrustChangedAt        int64      `bson:"trust_changed_at"`
	TrustChangedBy        string     `bson:"trust_changed_by"`
	TrustReason           string     `bson:"trust_reason"`
	EvidenceSignature     []byte     `bson:"evidence_signature"`
	EvidenceAlgorithm     int32      `bson:"evidence_algorithm"`
	EvidenceInputVersion  string     `bson:"evidence_input_version"`
}

type trustRecordDoc struct {
	UserID                string     `bson:"user_id"`
	DeviceID              string     `bson:"device_id"`
	TrustState            TrustState `bson:"trust_state"`
	StateChangedAt        int64      `bson:"state_changed_at"`
	ChangedByDeviceID     string     `bson:"changed_by_device_id"`
	Reason                string     `bson:"reason"`
	Version               int64      `bson:"version"`
	EvidenceSignature     []byte     `bson:"evidence_signature"`
	SignatureAlgorithm    int32      `bson:"signature_algorithm"`
	SignatureInputVersion string     `bson:"signature_input_version"`
}

type revocationTargetDoc struct {
	DeviceID     string `bson:"device_id"`
	TrustVersion int64  `bson:"trust_version"`
}

type revocationDoc struct {
	UserID                   string                `bson:"user_id"`
	DirectoryVersion         int64                 `bson:"directory_version"`
	RevokedByDeviceID        string                `bson:"revoked_by_device_id"`
	AuthorizingKeyVersion    int64                 `bson:"authorizing_key_version"`
	SignedTargetDeviceID     string                `bson:"signed_target_device_id"`
	Reason                   string                `bson:"reason"`
	RevokedAt                int64                 `bson:"revoked_at"`
	RevokeAllOtherDevices    bool                  `bson:"revoke_all_other_devices"`
	RevokesTrust             bool                  `bson:"revokes_trust"`
	ExpectedDirectoryVersion int64                 `bson:"expected_directory_version"`
	Signature                []byte                `bson:"signature"`
	SignatureAlgorithm       int32                 `bson:"signature_algorithm"`
	SignatureInputVersion    string                `bson:"signature_input_version"`
	TenantID                 string                `bson:"tenant_id"`
	OperationID              string                `bson:"operation_id"`
	IssuedAt                 int64                 `bson:"issued_at"`
	ExpiresAt                int64                 `bson:"expires_at"`
	Targets                  []revocationTargetDoc `bson:"targets"`
}

type challengeDoc struct {
	ChallengeID                     string `bson:"challenge_id"`
	UserID                          string `bson:"user_id"`
	RequestingDeviceID              string `bson:"requesting_device_id"`
	RequestingIdentityPublicKey     []byte `bson:"requesting_identity_public_key"`
	RequestingSigningPublicKey      []byte `bson:"requesting_signing_public_key"`
	RequestingMLSSignaturePublicKey []byte `bson:"requesting_mls_signature_public_key"`
	RequestingPlatform              int32  `bson:"requesting_platform"`
	DeviceName                      string `bson:"device_name"`
	IssuedAt                        int64  `bson:"issued_at"`
	ExpiresAt                       int64  `bson:"expires_at"`
	Nonce                           []byte `bson:"nonce"`
	SessionID                       string `bson:"session_id"`
	ApproximateRegion               string `bson:"approximate_region"`
	KeyVersion                      int64  `bson:"key_version"`
	SignatureAlgorithm              int32  `bson:"signature_algorithm"`
	SignatureInputVersion           string `bson:"signature_input_version"`
	DirectoryVersion                int64  `bson:"directory_version"`
	TenantID                        string `bson:"tenant_id"`
	Consumed                        bool   `bson:"consumed"`
	ConsumedAt                      int64  `bson:"consumed_at"`
	ConsumedByDevice                string `bson:"consumed_by_device"`
}

type directoryEntryDoc struct {
	UserID                string `bson:"user_id"`
	DeviceID              string `bson:"device_id"`
	IdentityPublicKey     []byte `bson:"identity_public_key"`
	SignedPreKey          []byte `bson:"signed_pre_key"`
	SignedPreKeyID        int64  `bson:"signed_pre_key_id"`
	Signature             []byte `bson:"signature"`
	ExpiresAt             int64  `bson:"expires_at"`
	DirectoryVersion      int64  `bson:"directory_version"`
	Sequence              int64  `bson:"sequence"`
	SigningPublicKey      []byte `bson:"signing_public_key"`
	SignatureAlgorithm    int32  `bson:"signature_algorithm"`
	MLSSignaturePublicKey []byte `bson:"mls_signature_public_key"`
	KeyVersion            int64  `bson:"key_version"`
	SignatureInputVersion string `bson:"signature_input_version"`
	TenantID              string `bson:"tenant_id"`
	IssuedAt              int64  `bson:"issued_at"`
	OperationID           string `bson:"operation_id"`
}

type tokenBindingDoc struct {
	UserID     string `bson:"user_id"`
	PlatformID int32  `bson:"platform_id"`
	TokenID    string `bson:"token_id"`
	Token      string `bson:"token"`
	DeviceID   string `bson:"device_id"`
	BoundAt    int64  `bson:"bound_at"`
}

type loginRecordDoc struct {
	UserID            string `bson:"user_id"`
	DeviceID          string `bson:"device_id"`
	LoggedInAt        int64  `bson:"logged_in_at"`
	ApproximateRegion string `bson:"approximate_region"`
	Platform          int32  `bson:"platform"`
	Anomaly           bool   `bson:"anomaly"`
	AnomalyReason     string `bson:"anomaly_reason"`
}

type keyPackageDoc struct {
	UserID                string `bson:"user_id"`
	DeviceID              string `bson:"device_id"`
	KeyPackageID          string `bson:"key_package_id"`
	Protocol              string `bson:"protocol"`
	CipherSuite           string `bson:"cipher_suite"`
	OneTime               bool   `bson:"one_time"`
	Material              []byte `bson:"material"`
	IssuedAt              int64  `bson:"issued_at"`
	ExpiresAt             int64  `bson:"expires_at"`
	KeyVersion            int64  `bson:"key_version"`
	Signature             []byte `bson:"signature"`
	SignatureAlgorithm    int32  `bson:"signature_algorithm"`
	SignatureInputVersion string `bson:"signature_input_version"`
	TenantID              string `bson:"tenant_id"`
	UploadOperationID     string `bson:"upload_operation_id"`
	UploadedAt            int64  `bson:"uploaded_at"`
	ClaimedByOperationID  string `bson:"claimed_by_operation_id"`
	ClaimedByUserID       string `bson:"claimed_by_user_id"`
	ClaimedByDeviceID     string `bson:"claimed_by_device_id"`
	ClaimedAt             int64  `bson:"claimed_at"`
}

type capabilityDoc struct {
	UserID                string             `bson:"user_id"`
	DeviceID              string             `bson:"device_id"`
	CapabilityVersion     int64              `bson:"capability_version"`
	SdkVersion            string             `bson:"sdk_version"`
	ProtocolVersion       string             `bson:"protocol_version"`
	MinSecureVersion      string             `bson:"min_secure_version"`
	MaxSecureVersion      string             `bson:"max_secure_version"`
	CipherSuite           string             `bson:"cipher_suite"`
	Capabilities          []int32            `bson:"capabilities"`
	Options               []capabilityOption `bson:"options"`
	Deprecated            bool               `bson:"deprecated"`
	IssuedAt              int64              `bson:"issued_at"`
	ExpiresAt             int64              `bson:"expires_at"`
	KeyVersion            int64              `bson:"key_version"`
	Signature             []byte             `bson:"signature"`
	SignatureAlgorithm    int32              `bson:"signature_algorithm"`
	SignatureInputVersion string             `bson:"signature_input_version"`
	TenantID              string             `bson:"tenant_id"`
	StoredAt              int64              `bson:"stored_at"`
}

type capabilityOption struct {
	Name      string `bson:"name"`
	Mandatory bool   `bson:"mandatory"`
}
type sequenceDoc struct {
	ID  string `bson:"_id"`
	Seq int64  `bson:"seq"`
}

// Mongo is the MongoDB implementation of Store.
//
// Every security rule of the interface is enforced by a database primitive
// (unique index, conditional atomic update, or compare-and-swap replacement)
// rather than by a read followed by a write, so concurrent server instances
// cannot both win a one-shot authorization decision.
type Mongo struct {
	accounts      *mongo.Collection
	devices       *mongo.Collection
	trust         *mongo.Collection
	challenges    *mongo.Collection
	directory     *mongo.Collection
	tokenBindings *mongo.Collection
	loginRecords  *mongo.Collection
	keyPackages   *mongo.Collection
	capabilities  *mongo.Collection
	revocations   *mongo.Collection
	sequences     *mongo.Collection
}

var _ Store = (*Mongo)(nil)

// NewMongo returns a Mongo store and creates the unique indexes the atomic
// guarantees depend on.
func NewMongo(db *mongo.Database) (*Mongo, error) {
	if db == nil {
		return nil, errs.New("e2eestore: nil mongo database")
	}
	m := &Mongo{
		accounts:      db.Collection(accountCollectionName),
		devices:       db.Collection(deviceCollectionName),
		trust:         db.Collection(trustCollectionName),
		challenges:    db.Collection(challengeCollectionName),
		directory:     db.Collection(directoryCollectionName),
		tokenBindings: db.Collection(tokenBindingCollectionName),
		loginRecords:  db.Collection(loginRecordCollectionName),
		keyPackages:   db.Collection(keyPackageCollectionName),
		capabilities:  db.Collection(capabilityCollectionName),
		revocations:   db.Collection(revocationCollectionName),
		sequences:     db.Collection(sequenceCollectionName),
	}
	ctx := context.Background()
	if err := createIndexes(ctx, m.devices, mongo.IndexModel{
		Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.trust, mongo.IndexModel{
		Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}, {Key: "version", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.challenges, mongo.IndexModel{
		Keys:    bson.D{{Key: "challenge_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.directory,
		mongo.IndexModel{
			Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		mongo.IndexModel{
			Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "sequence", Value: 1}},
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.tokenBindings,
		mongo.IndexModel{
			Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "platform_id", Value: 1}, {Key: "token_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		mongo.IndexModel{
			Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}},
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.loginRecords, mongo.IndexModel{
		Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}, {Key: "logged_in_at", Value: 1}},
	}); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.keyPackages,
		// A re-uploaded or replayed package must never create a second copy
		// of the same (user, device, keyPackageID) material.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}, {Key: "key_package_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		// One claim identity (requester user, requester device, operation ID)
		// can be carried by at most one package. The partial filter keeps
		// unclaimed packages (empty operation ID) out of the index, so only
		// claimed ones compete for a claim identity.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "claimed_by_user_id", Value: 1},
				{Key: "claimed_by_device_id", Value: 1},
				{Key: "claimed_by_operation_id", Value: 1},
			},
			Options: options.Index().
				SetUnique(true).
				SetPartialFilterExpression(bson.M{"claimed_by_operation_id": bson.M{"$gt": ""}}),
		},
		// Serves the claim selection: filter on user/device/protocol/suite/
		// one-time/claimed state, sorted by uploaded_at then key_package_id.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "user_id", Value: 1},
				{Key: "device_id", Value: 1},
				{Key: "protocol", Value: 1},
				{Key: "cipher_suite", Value: 1},
				{Key: "one_time", Value: 1},
				{Key: "claimed_by_operation_id", Value: 1},
				{Key: "uploaded_at", Value: 1},
				{Key: "key_package_id", Value: 1},
			},
		},
		// Serves the available-package count and the device-wide delete.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "user_id", Value: 1},
				{Key: "device_id", Value: 1},
				{Key: "claimed_by_operation_id", Value: 1},
				{Key: "expires_at", Value: 1},
			},
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.revocations,
		// One operation per directory version: a second record for the same
		// version would give a reader two different stories about one
		// revocation.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "directory_version", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.capabilities,
		// One declaration per device. The unique index turns a concurrent
		// first write into an atomic duplicate key instead of a
		// read-then-write race.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "device_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
	); err != nil {
		return nil, err
	}
	return m, nil
}

func createIndexes(ctx context.Context, coll *mongo.Collection, models ...mongo.IndexModel) error {
	if len(models) == 0 {
		return nil
	}
	if _, err := coll.Indexes().CreateMany(ctx, models); err != nil {
		return errs.WrapMsg(err, "e2eestore: create indexes", "collection", coll.Name())
	}
	return nil
}

func deviceToDoc(d *Device) deviceDoc {
	return deviceDoc{
		UserID:                d.UserID,
		DeviceID:              d.DeviceID,
		Platform:              d.Platform,
		IdentityPublicKey:     d.IdentityPublicKey,
		SigningPublicKey:      d.SigningPublicKey,
		MLSSignaturePublicKey: d.MLSSignaturePublicKey,
		KeyVersion:            d.KeyVersion,
		SignatureAlgorithm:    d.SignatureAlgorithm,
		DeviceName:            d.DeviceName,
		RegisteredAt:          d.RegisteredAt,
		TrustState:            d.TrustState,
		TrustLevel:            d.TrustLevel,
		LastActiveAt:          d.LastActiveAt,
		IdleExpiresAt:         d.IdleExpiresAt,
		TrustVersion:          d.TrustVersion,
		TrustChangedAt:        d.TrustChangedAt,
		TrustChangedBy:        d.TrustChangedBy,
		TrustReason:           d.TrustReason,
		EvidenceSignature:     d.EvidenceSignature,
		EvidenceAlgorithm:     d.EvidenceAlgorithm,
		EvidenceInputVersion:  d.EvidenceInputVersion,
	}
}

func docToDevice(d *deviceDoc) *Device {
	return &Device{
		UserID:                d.UserID,
		DeviceID:              d.DeviceID,
		Platform:              d.Platform,
		IdentityPublicKey:     d.IdentityPublicKey,
		SigningPublicKey:      d.SigningPublicKey,
		MLSSignaturePublicKey: d.MLSSignaturePublicKey,
		KeyVersion:            d.KeyVersion,
		SignatureAlgorithm:    d.SignatureAlgorithm,
		DeviceName:            d.DeviceName,
		RegisteredAt:          d.RegisteredAt,
		TrustState:            d.TrustState,
		TrustLevel:            d.TrustLevel,
		LastActiveAt:          d.LastActiveAt,
		IdleExpiresAt:         d.IdleExpiresAt,
		TrustVersion:          d.TrustVersion,
		TrustChangedAt:        d.TrustChangedAt,
		TrustChangedBy:        d.TrustChangedBy,
		TrustReason:           d.TrustReason,
		EvidenceSignature:     d.EvidenceSignature,
		EvidenceAlgorithm:     d.EvidenceAlgorithm,
		EvidenceInputVersion:  d.EvidenceInputVersion,
	}
}

func trustToDoc(r *TrustRecord) trustRecordDoc {
	return trustRecordDoc{
		UserID:                r.UserID,
		DeviceID:              r.DeviceID,
		TrustState:            r.TrustState,
		StateChangedAt:        r.StateChangedAt,
		ChangedByDeviceID:     r.ChangedByDeviceID,
		Reason:                r.Reason,
		Version:               r.Version,
		EvidenceSignature:     r.EvidenceSignature,
		SignatureAlgorithm:    r.SignatureAlgorithm,
		SignatureInputVersion: r.SignatureInputVersion,
	}
}

func docToTrust(r *trustRecordDoc) *TrustRecord {
	return &TrustRecord{
		UserID:                r.UserID,
		DeviceID:              r.DeviceID,
		TrustState:            r.TrustState,
		StateChangedAt:        r.StateChangedAt,
		ChangedByDeviceID:     r.ChangedByDeviceID,
		Reason:                r.Reason,
		Version:               r.Version,
		EvidenceSignature:     r.EvidenceSignature,
		SignatureAlgorithm:    r.SignatureAlgorithm,
		SignatureInputVersion: r.SignatureInputVersion,
	}
}

func revocationToDoc(r *Revocation) revocationDoc {
	targets := make([]revocationTargetDoc, 0, len(r.Targets))
	for _, t := range r.Targets {
		targets = append(targets, revocationTargetDoc{DeviceID: t.DeviceID, TrustVersion: t.TrustVersion})
	}
	return revocationDoc{
		UserID:                   r.UserID,
		DirectoryVersion:         r.DirectoryVersion,
		RevokedByDeviceID:        r.RevokedByDeviceID,
		AuthorizingKeyVersion:    r.AuthorizingKeyVersion,
		SignedTargetDeviceID:     r.SignedTargetDeviceID,
		Reason:                   r.Reason,
		RevokedAt:                r.RevokedAt,
		RevokeAllOtherDevices:    r.RevokeAllOtherDevices,
		RevokesTrust:             r.RevokesTrust,
		ExpectedDirectoryVersion: r.ExpectedDirectoryVersion,
		Signature:                r.Signature,
		SignatureAlgorithm:       r.SignatureAlgorithm,
		SignatureInputVersion:    r.SignatureInputVersion,
		TenantID:                 r.TenantID,
		OperationID:              r.OperationID,
		IssuedAt:                 r.IssuedAt,
		ExpiresAt:                r.ExpiresAt,
		Targets:                  targets,
	}
}

func docToRevocation(d *revocationDoc) *Revocation {
	targets := make([]RevocationTarget, 0, len(d.Targets))
	for _, t := range d.Targets {
		targets = append(targets, RevocationTarget{DeviceID: t.DeviceID, TrustVersion: t.TrustVersion})
	}
	return &Revocation{
		UserID:                   d.UserID,
		DirectoryVersion:         d.DirectoryVersion,
		RevokedByDeviceID:        d.RevokedByDeviceID,
		AuthorizingKeyVersion:    d.AuthorizingKeyVersion,
		SignedTargetDeviceID:     d.SignedTargetDeviceID,
		Reason:                   d.Reason,
		RevokedAt:                d.RevokedAt,
		RevokeAllOtherDevices:    d.RevokeAllOtherDevices,
		RevokesTrust:             d.RevokesTrust,
		ExpectedDirectoryVersion: d.ExpectedDirectoryVersion,
		Signature:                append([]byte(nil), d.Signature...),
		SignatureAlgorithm:       d.SignatureAlgorithm,
		SignatureInputVersion:    d.SignatureInputVersion,
		TenantID:                 d.TenantID,
		OperationID:              d.OperationID,
		IssuedAt:                 d.IssuedAt,
		ExpiresAt:                d.ExpiresAt,
		Targets:                  targets,
	}
}

func (m *Mongo) AppendRevocation(ctx context.Context, r *Revocation) error {
	if err := mongoutil.InsertOne(ctx, m.revocations, revocationToDoc(r)); err != nil {
		if isDuplicateKeyError(err) {
			return ErrDuplicate
		}
		return wrapStoreError("append revocation", err)
	}
	return nil
}

func (m *Mongo) Revocations(ctx context.Context, userID string, sinceDirectoryVersion int64, limit int) ([]*Revocation, bool, error) {
	filter := bson.M{
		"user_id":           userID,
		"directory_version": bson.M{"$gt": sinceDirectoryVersion},
	}
	opt := options.Find().SetSort(bson.D{{Key: "directory_version", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit) + 1)
	}
	docs, err := mongoutil.Find[*revocationDoc](ctx, m.revocations, filter, opt)
	if err != nil {
		return nil, false, wrapStoreError("list revocations", err)
	}
	hasMore := false
	if limit > 0 && len(docs) > limit {
		docs = docs[:limit]
		hasMore = true
	}
	if len(docs) == 0 {
		return nil, false, nil
	}
	out := make([]*Revocation, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToRevocation(doc))
	}
	return out, hasMore, nil
}

func challengeToDoc(c *Challenge) challengeDoc {
	return challengeDoc{
		ChallengeID:                     c.ChallengeID,
		UserID:                          c.UserID,
		RequestingDeviceID:              c.RequestingDeviceID,
		RequestingIdentityPublicKey:     c.RequestingIdentityPublicKey,
		RequestingSigningPublicKey:      c.RequestingSigningPublicKey,
		RequestingMLSSignaturePublicKey: c.RequestingMLSSignaturePublicKey,
		RequestingPlatform:              c.RequestingPlatform,
		DeviceName:                      c.DeviceName,
		IssuedAt:                        c.IssuedAt,
		ExpiresAt:                       c.ExpiresAt,
		Nonce:                           c.Nonce,
		SessionID:                       c.SessionID,
		ApproximateRegion:               c.ApproximateRegion,
		KeyVersion:                      c.KeyVersion,
		SignatureAlgorithm:              c.SignatureAlgorithm,
		SignatureInputVersion:           c.SignatureInputVersion,
		DirectoryVersion:                c.DirectoryVersion,
		TenantID:                        c.TenantID,
		Consumed:                        c.Consumed,
		ConsumedAt:                      c.ConsumedAt,
		ConsumedByDevice:                c.ConsumedByDevice,
	}
}

func docToChallenge(c *challengeDoc) *Challenge {
	return &Challenge{
		ChallengeID:                     c.ChallengeID,
		UserID:                          c.UserID,
		RequestingDeviceID:              c.RequestingDeviceID,
		RequestingIdentityPublicKey:     c.RequestingIdentityPublicKey,
		RequestingSigningPublicKey:      c.RequestingSigningPublicKey,
		RequestingMLSSignaturePublicKey: c.RequestingMLSSignaturePublicKey,
		RequestingPlatform:              c.RequestingPlatform,
		DeviceName:                      c.DeviceName,
		IssuedAt:                        c.IssuedAt,
		ExpiresAt:                       c.ExpiresAt,
		Nonce:                           c.Nonce,
		SessionID:                       c.SessionID,
		ApproximateRegion:               c.ApproximateRegion,
		KeyVersion:                      c.KeyVersion,
		SignatureAlgorithm:              c.SignatureAlgorithm,
		SignatureInputVersion:           c.SignatureInputVersion,
		DirectoryVersion:                c.DirectoryVersion,
		TenantID:                        c.TenantID,
		Consumed:                        c.Consumed,
		ConsumedAt:                      c.ConsumedAt,
		ConsumedByDevice:                c.ConsumedByDevice,
	}
}

func directoryToDoc(e *DirectoryEntry) directoryEntryDoc {
	return directoryEntryDoc{
		UserID:                e.UserID,
		DeviceID:              e.DeviceID,
		IdentityPublicKey:     e.IdentityPublicKey,
		SignedPreKey:          e.SignedPreKey,
		SignedPreKeyID:        e.SignedPreKeyID,
		Signature:             e.Signature,
		ExpiresAt:             e.ExpiresAt,
		DirectoryVersion:      e.DirectoryVersion,
		Sequence:              e.Sequence,
		SigningPublicKey:      e.SigningPublicKey,
		SignatureAlgorithm:    e.SignatureAlgorithm,
		MLSSignaturePublicKey: e.MLSSignaturePublicKey,
		KeyVersion:            e.KeyVersion,
		SignatureInputVersion: e.SignatureInputVersion,
		TenantID:              e.TenantID,
		IssuedAt:              e.IssuedAt,
		OperationID:           e.OperationID,
	}
}

func docToDirectory(e *directoryEntryDoc) *DirectoryEntry {
	return &DirectoryEntry{
		UserID:                e.UserID,
		DeviceID:              e.DeviceID,
		IdentityPublicKey:     e.IdentityPublicKey,
		SignedPreKey:          e.SignedPreKey,
		SignedPreKeyID:        e.SignedPreKeyID,
		Signature:             e.Signature,
		ExpiresAt:             e.ExpiresAt,
		DirectoryVersion:      e.DirectoryVersion,
		Sequence:              e.Sequence,
		SigningPublicKey:      e.SigningPublicKey,
		SignatureAlgorithm:    e.SignatureAlgorithm,
		MLSSignaturePublicKey: e.MLSSignaturePublicKey,
		KeyVersion:            e.KeyVersion,
		SignatureInputVersion: e.SignatureInputVersion,
		TenantID:              e.TenantID,
		IssuedAt:              e.IssuedAt,
		OperationID:           e.OperationID,
	}
}

func bindingToDoc(b *TokenBinding) tokenBindingDoc {
	return tokenBindingDoc{
		UserID:     b.UserID,
		PlatformID: b.PlatformID,
		TokenID:    b.TokenID,
		Token:      b.Token,
		DeviceID:   b.DeviceID,
		BoundAt:    b.BoundAt,
	}
}

func docToBinding(b *tokenBindingDoc) *TokenBinding {
	return &TokenBinding{
		UserID:     b.UserID,
		PlatformID: b.PlatformID,
		TokenID:    b.TokenID,
		Token:      b.Token,
		DeviceID:   b.DeviceID,
		BoundAt:    b.BoundAt,
	}
}

func loginToDoc(r *LoginRecord) loginRecordDoc {
	return loginRecordDoc{
		UserID:            r.UserID,
		DeviceID:          r.DeviceID,
		LoggedInAt:        r.LoggedInAt,
		ApproximateRegion: r.ApproximateRegion,
		Platform:          r.Platform,
		Anomaly:           r.Anomaly,
		AnomalyReason:     r.AnomalyReason,
	}
}

func docToLogin(r *loginRecordDoc) *LoginRecord {
	return &LoginRecord{
		UserID:            r.UserID,
		DeviceID:          r.DeviceID,
		LoggedInAt:        r.LoggedInAt,
		ApproximateRegion: r.ApproximateRegion,
		Platform:          r.Platform,
		Anomaly:           r.Anomaly,
		AnomalyReason:     r.AnomalyReason,
	}
}

func keyPackageToDoc(p *KeyPackage) keyPackageDoc {
	return keyPackageDoc{
		UserID:                p.UserID,
		DeviceID:              p.DeviceID,
		KeyPackageID:          p.KeyPackageID,
		Protocol:              p.Protocol,
		CipherSuite:           p.CipherSuite,
		OneTime:               p.OneTime,
		Material:              p.Material,
		IssuedAt:              p.IssuedAt,
		ExpiresAt:             p.ExpiresAt,
		KeyVersion:            p.KeyVersion,
		Signature:             p.Signature,
		SignatureAlgorithm:    p.SignatureAlgorithm,
		SignatureInputVersion: p.SignatureInputVersion,
		TenantID:              p.TenantID,
		UploadOperationID:     p.UploadOperationID,
		UploadedAt:            p.UploadedAt,
		ClaimedByOperationID:  p.ClaimedByOperationID,
		ClaimedByUserID:       p.ClaimedByUserID,
		ClaimedByDeviceID:     p.ClaimedByDeviceID,
		ClaimedAt:             p.ClaimedAt,
	}
}

func docToKeyPackage(d *keyPackageDoc) *KeyPackage {
	return &KeyPackage{
		UserID:                d.UserID,
		DeviceID:              d.DeviceID,
		KeyPackageID:          d.KeyPackageID,
		Protocol:              d.Protocol,
		CipherSuite:           d.CipherSuite,
		OneTime:               d.OneTime,
		Material:              d.Material,
		IssuedAt:              d.IssuedAt,
		ExpiresAt:             d.ExpiresAt,
		KeyVersion:            d.KeyVersion,
		Signature:             d.Signature,
		SignatureAlgorithm:    d.SignatureAlgorithm,
		SignatureInputVersion: d.SignatureInputVersion,
		TenantID:              d.TenantID,
		UploadOperationID:     d.UploadOperationID,
		UploadedAt:            d.UploadedAt,
		ClaimedByOperationID:  d.ClaimedByOperationID,
		ClaimedByUserID:       d.ClaimedByUserID,
		ClaimedByDeviceID:     d.ClaimedByDeviceID,
		ClaimedAt:             d.ClaimedAt,
	}
}

// BootstrapAccount claims the account with an insert on _id. Exactly one caller
// can create the document; every later caller hits the duplicate key and is
// refused without touching the stored state, so bootstrapped never flips back.
func (m *Mongo) BootstrapAccount(ctx context.Context, userID string, nowMs int64) (bool, error) {
	doc := accountDoc{
		UserID:         userID,
		Bootstrapped:   true,
		BootstrappedAt: nowMs,
	}
	if err := mongoutil.InsertOne(ctx, m.accounts, doc); err != nil {
		if !isDuplicateKeyError(err) {
			return false, wrapStoreError("bootstrap account", err)
		}
		// An account document can already exist without being bootstrapped,
		// because a directory version may be reserved before the first device
		// registers. Claiming such a document must stay atomic, and it must
		// never flip an account that is already bootstrapped back to false.
		res, updateErr := m.accounts.UpdateOne(ctx,
			bson.M{"_id": userID, "bootstrapped": false},
			bson.M{"$set": bson.M{"bootstrapped": true, "bootstrapped_at": nowMs}},
		)
		if updateErr != nil {
			return false, wrapStoreError("claim account", updateErr)
		}
		return res.MatchedCount > 0, nil
	}
	return true, nil
}

// InsertDevice relies on the unique user_id/device_id index so an existing
// device, including a terminal one, can never be re-created.
func (m *Mongo) InsertDevice(ctx context.Context, d *Device) error {
	if err := mongoutil.InsertOne(ctx, m.devices, deviceToDoc(d)); err != nil {
		if isDuplicateKeyError(err) {
			return ErrDuplicate
		}
		return wrapStoreError("insert device", err)
	}
	return nil
}

func (m *Mongo) GetDevice(ctx context.Context, userID, deviceID string) (*Device, error) {
	doc, err := m.findDeviceDoc(ctx, userID, deviceID)
	if err != nil {
		return nil, err
	}
	return docToDevice(doc), nil
}

func (m *Mongo) findDeviceDoc(ctx context.Context, userID, deviceID string) (*deviceDoc, error) {
	doc, err := mongoutil.FindOne[*deviceDoc](ctx, m.devices, bson.M{
		"user_id":   userID,
		"device_id": deviceID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("find device", err)
	}
	return doc, nil
}

func (m *Mongo) ListDevices(ctx context.Context, userID string) ([]*Device, error) {
	docs, err := mongoutil.Find[*deviceDoc](ctx, m.devices,
		bson.M{"user_id": userID},
		options.Find().SetSort(bson.D{{Key: "device_id", Value: 1}}),
	)
	if err != nil {
		return nil, wrapStoreError("list devices", err)
	}
	if len(docs) == 0 {
		return nil, nil
	}
	out := make([]*Device, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToDevice(doc))
	}
	return out, nil
}

func (m *Mongo) CountDevices(ctx context.Context, userID string) (int, error) {
	count, err := mongoutil.Count(ctx, m.devices, bson.M{
		"user_id": userID,
		"trust_state": bson.M{"$nin": []int32{
			int32(TrustStateRevoked),
			int32(TrustStateExpired),
		}},
	})
	if err != nil {
		return 0, wrapStoreError("count devices", err)
	}
	return int(count), nil
}

// UpdateDevice uses a conditional replacement so a stored terminal state can
// never be overwritten and a stale snapshot cannot roll the trust version
// backwards, even when several server instances race on the same device.
func (m *Mongo) UpdateDevice(ctx context.Context, d *Device) error {
	replacement := deviceToDoc(d)
	filter := bson.M{
		"user_id":   d.UserID,
		"device_id": d.DeviceID,
		"trust_state": bson.M{"$nin": []int32{
			int32(TrustStateRevoked),
			int32(TrustStateExpired),
		}},
		"trust_version": bson.M{"$lte": d.TrustVersion},
	}
	for attempt := 0; attempt < 2; attempt++ {
		res, err := m.devices.ReplaceOne(ctx, filter, replacement)
		if err != nil {
			return wrapStoreError("update device", err)
		}
		if res.MatchedCount > 0 {
			return nil
		}
		existing, findErr := m.findDeviceDoc(ctx, d.UserID, d.DeviceID)
		if errors.Is(findErr, ErrNotFound) {
			return ErrNotFound
		}
		if findErr != nil {
			return findErr
		}
		if existing.TrustState.IsTerminal() {
			return ErrTerminal
		}
		if existing.TrustVersion > d.TrustVersion {
			return ErrConflict
		}
	}
	return ErrConflict
}

// AppendTrustRecord appends to the append-only trust history. The unique
// user_id/device_id/version index makes a duplicate version atomic; the head
// check rejects a stale record whose version is below an already stored one.
func (m *Mongo) AppendTrustRecord(ctx context.Context, r *TrustRecord) error {
	last, err := mongoutil.FindOne[*trustRecordDoc](ctx, m.trust,
		bson.M{"user_id": r.UserID, "device_id": r.DeviceID},
		options.FindOne().
			SetSort(bson.D{{Key: "version", Value: -1}}).
			SetProjection(bson.M{"_id": 0, "version": 1}),
	)
	if err == nil {
		if last.Version >= r.Version {
			return ErrConflict
		}
	} else if !isNotFoundError(err) {
		return wrapStoreError("find latest trust record", err)
	}
	if err := mongoutil.InsertOne(ctx, m.trust, trustToDoc(r)); err != nil {
		if isDuplicateKeyError(err) {
			return ErrConflict
		}
		return wrapStoreError("append trust record", err)
	}
	return nil
}

func (m *Mongo) ListTrustRecords(ctx context.Context, userID string) ([]*TrustRecord, error) {
	docs, err := mongoutil.Find[*trustRecordDoc](ctx, m.trust,
		bson.M{"user_id": userID},
		options.Find().SetSort(bson.D{{Key: "device_id", Value: 1}, {Key: "version", Value: 1}}),
	)
	if err != nil {
		return nil, wrapStoreError("list trust records", err)
	}
	if len(docs) == 0 {
		return nil, nil
	}
	out := make([]*TrustRecord, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToTrust(doc))
	}
	return out, nil
}

func (m *Mongo) InsertChallenge(ctx context.Context, c *Challenge) error {
	if err := mongoutil.InsertOne(ctx, m.challenges, challengeToDoc(c)); err != nil {
		if isDuplicateKeyError(err) {
			return ErrDuplicate
		}
		return wrapStoreError("insert challenge", err)
	}
	return nil
}

func (m *Mongo) GetChallenge(ctx context.Context, challengeID string) (*Challenge, error) {
	doc, err := mongoutil.FindOne[*challengeDoc](ctx, m.challenges, bson.M{
		"challenge_id": challengeID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("get challenge", err)
	}
	return docToChallenge(doc), nil
}

// ConsumeChallenge performs the single-use transition with one conditional
// find-and-update. Only an unconsumed, unexpired challenge can match, so two
// concurrent callers can never both succeed.
func (m *Mongo) ConsumeChallenge(ctx context.Context, challengeID, byDeviceID string, nowMs int64) (*Challenge, error) {
	filter := bson.M{
		"challenge_id": challengeID,
		"consumed":     false,
		"$or": []bson.M{
			{"expires_at": bson.M{"$lte": int64(0)}},
			{"expires_at": bson.M{"$gte": nowMs}},
		},
	}
	update := bson.M{
		"$set": bson.M{
			"consumed":           true,
			"consumed_at":        nowMs,
			"consumed_by_device": byDeviceID,
		},
	}
	doc, err := mongoutil.FindOneAndUpdate[*challengeDoc](ctx, m.challenges, filter, update,
		options.FindOneAndUpdate().SetReturnDocument(options.After))
	if err == nil {
		return docToChallenge(doc), nil
	}
	if !isNotFoundError(err) {
		return nil, wrapStoreError("consume challenge", err)
	}
	existing, getErr := m.GetChallenge(ctx, challengeID)
	if getErr != nil {
		return nil, getErr
	}
	if existing.Consumed {
		return nil, ErrChallengeUsed
	}
	if existing.ExpiresAt > 0 && nowMs > existing.ExpiresAt {
		return nil, ErrChallengeExpired
	}
	return nil, errs.New("e2eestore: challenge could not be consumed")
}

// NextDirectoryVersion and NextSequence use atomic increments on a single
// document, so every server instance observes a strictly increasing value.
func (m *Mongo) NextDirectoryVersion(ctx context.Context, userID string) (int64, error) {
	update := bson.M{
		"$inc": bson.M{"directory_version": 1},
		"$setOnInsert": bson.M{
			"bootstrapped":    false,
			"bootstrapped_at": int64(0),
			"sequence":        int64(0),
		},
	}
	doc, err := mongoutil.FindOneAndUpdate[*accountDoc](ctx, m.accounts,
		bson.M{"_id": userID},
		update,
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After),
	)
	if err != nil {
		return 0, wrapStoreError("next directory version", err)
	}
	return doc.DirectoryVersion, nil
}

func (m *Mongo) DirectoryVersion(ctx context.Context, userID string) (int64, error) {
	doc, err := mongoutil.FindOne[*accountDoc](ctx, m.accounts, bson.M{"_id": userID})
	if err != nil {
		if isNotFoundError(err) {
			return 0, nil
		}
		return 0, wrapStoreError("get directory version", err)
	}
	return doc.DirectoryVersion, nil
}

func (m *Mongo) NextSequence(ctx context.Context) (int64, error) {
	doc, err := mongoutil.FindOneAndUpdate[*sequenceDoc](ctx, m.sequences,
		bson.M{"_id": globalSequenceID},
		bson.M{"$inc": bson.M{"seq": 1}},
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After),
	)
	if err != nil {
		return 0, wrapStoreError("next sequence", err)
	}
	return doc.Seq, nil
}

// UpsertDirectoryEntry refuses a rolled-back directory write with a version
// guard in the update filter; the unique device index catches an upsert race
// and the retry then reports the stored winner.
func (m *Mongo) UpsertDirectoryEntry(ctx context.Context, e *DirectoryEntry) error {
	filter := bson.M{
		"user_id":   e.UserID,
		"device_id": e.DeviceID,
		"$or": []bson.M{
			{"directory_version": bson.M{"$lte": e.DirectoryVersion}},
			{"directory_version": bson.M{"$exists": false}},
		},
	}
	update := bson.M{"$set": directoryToDoc(e)}
	for attempt := 0; attempt < 2; attempt++ {
		err := mongoutil.UpdateOne(ctx, m.directory, filter, update, false, options.Update().SetUpsert(true))
		if err == nil {
			return nil
		}
		if !isDuplicateKeyError(err) {
			return wrapStoreError("upsert directory entry", err)
		}
		existing, findErr := m.findDirectoryEntryDoc(ctx, e.UserID, e.DeviceID)
		if errors.Is(findErr, ErrNotFound) {
			continue
		}
		if findErr != nil {
			return findErr
		}
		if existing.DirectoryVersion > e.DirectoryVersion {
			return ErrConflict
		}
	}
	return ErrConflict
}

func (m *Mongo) findDirectoryEntryDoc(ctx context.Context, userID, deviceID string) (*directoryEntryDoc, error) {
	doc, err := mongoutil.FindOne[*directoryEntryDoc](ctx, m.directory, bson.M{
		"user_id":   userID,
		"device_id": deviceID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("find directory entry", err)
	}
	return doc, nil
}

func (m *Mongo) DirectoryEntries(ctx context.Context, userID string, sinceSequence int64, limit int) ([]*DirectoryEntry, bool, error) {
	filter := bson.M{
		"user_id":  userID,
		"sequence": bson.M{"$gt": sinceSequence},
	}
	opt := options.Find().SetSort(bson.D{{Key: "sequence", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit) + 1)
	}
	docs, err := mongoutil.Find[*directoryEntryDoc](ctx, m.directory, filter, opt)
	if err != nil {
		return nil, false, wrapStoreError("list directory entries", err)
	}
	hasMore := false
	if limit > 0 && len(docs) > limit {
		docs = docs[:limit]
		hasMore = true
	}
	if len(docs) == 0 {
		return nil, false, nil
	}
	out := make([]*DirectoryEntry, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToDirectory(doc))
	}
	return out, hasMore, nil
}

// BindToken refuses to move an issued token to another device, because that
// would let a revoked device keep using a live token. The unique token index
// turns the refusal into an atomic duplicate key instead of a read-then-write.
func (m *Mongo) BindToken(ctx context.Context, b *TokenBinding) error {
	filter := bson.M{
		"user_id":     b.UserID,
		"platform_id": b.PlatformID,
		"token_id":    b.TokenID,
		"$or": []bson.M{
			{"device_id": b.DeviceID},
			{"device_id": bson.M{"$exists": false}},
		},
	}
	update := bson.M{"$set": bindingToDoc(b)}
	for attempt := 0; attempt < 2; attempt++ {
		err := mongoutil.UpdateOne(ctx, m.tokenBindings, filter, update, false, options.Update().SetUpsert(true))
		if err == nil {
			return nil
		}
		if !isDuplicateKeyError(err) {
			return wrapStoreError("bind token", err)
		}
		existing, findErr := m.findTokenBindingDoc(ctx, b.UserID, b.PlatformID, b.TokenID)
		if errors.Is(findErr, ErrNotFound) {
			continue
		}
		if findErr != nil {
			return findErr
		}
		if existing.DeviceID != b.DeviceID {
			return ErrConflict
		}
	}
	return ErrConflict
}

func (m *Mongo) findTokenBindingDoc(ctx context.Context, userID string, platformID int32, tokenID string) (*tokenBindingDoc, error) {
	doc, err := mongoutil.FindOne[*tokenBindingDoc](ctx, m.tokenBindings, bson.M{
		"user_id":     userID,
		"platform_id": platformID,
		"token_id":    tokenID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("find token binding", err)
	}
	return doc, nil
}

func (m *Mongo) DeviceForToken(ctx context.Context, userID string, platformID int32, tokenID string) (string, error) {
	doc, err := m.findTokenBindingDoc(ctx, userID, platformID, tokenID)
	if err != nil {
		return "", err
	}
	return doc.DeviceID, nil
}

func (m *Mongo) TokensForDevice(ctx context.Context, userID, deviceID string) ([]*TokenBinding, error) {
	docs, err := mongoutil.Find[*tokenBindingDoc](ctx, m.tokenBindings,
		bson.M{"user_id": userID, "device_id": deviceID},
		options.Find().SetSort(bson.D{{Key: "token_id", Value: 1}}),
	)
	if err != nil {
		return nil, wrapStoreError("list token bindings", err)
	}
	if len(docs) == 0 {
		return nil, nil
	}
	out := make([]*TokenBinding, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToBinding(doc))
	}
	return out, nil
}

func (m *Mongo) DeleteTokenBindings(ctx context.Context, userID, deviceID string) error {
	if err := mongoutil.DeleteMany(ctx, m.tokenBindings, bson.M{
		"user_id":   userID,
		"device_id": deviceID,
	}); err != nil {
		return wrapStoreError("delete token bindings", err)
	}
	return nil
}

func (m *Mongo) AppendLoginRecord(ctx context.Context, r *LoginRecord) error {
	if err := mongoutil.InsertOne(ctx, m.loginRecords, loginToDoc(r)); err != nil {
		return wrapStoreError("append login record", err)
	}
	return nil
}

func (m *Mongo) LoginRecords(ctx context.Context, userID, deviceID string, since int64, limit int) ([]*LoginRecord, bool, error) {
	filter := bson.M{
		"user_id":      userID,
		"device_id":    deviceID,
		"logged_in_at": bson.M{"$gte": since},
	}
	opt := options.Find().SetSort(bson.D{{Key: "logged_in_at", Value: -1}})
	if limit > 0 {
		opt.SetLimit(int64(limit) + 1)
	}
	docs, err := mongoutil.Find[*loginRecordDoc](ctx, m.loginRecords, filter, opt)
	if err != nil {
		return nil, false, wrapStoreError("list login records", err)
	}
	hasMore := false
	if limit > 0 && len(docs) > limit {
		docs = docs[:limit]
		hasMore = true
	}
	if len(docs) == 0 {
		return nil, false, nil
	}
	out := make([]*LoginRecord, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToLogin(doc))
	}
	return out, hasMore, nil
}

// InsertKeyPackage relies on the unique user_id/device_id/key_package_id
// index so a re-uploaded or replayed package can never create a second copy.
func (m *Mongo) InsertKeyPackage(ctx context.Context, p *KeyPackage) error {
	if err := mongoutil.InsertOne(ctx, m.keyPackages, keyPackageToDoc(p)); err != nil {
		if isDuplicateKeyError(err) {
			return ErrDuplicate
		}
		return wrapStoreError("insert key package", err)
	}
	return nil
}

// ClaimKeyPackage claims one package with a single conditional find-and-update
// so two concurrent claims can never take the same package. Idempotency is
// enforced by the unique claim-identity index: a repeated operation either
// finds its package up front or loses the index race and re-reads it.
func (m *Mongo) ClaimKeyPackage(ctx context.Context, c KeyPackageClaim) (*KeyPackage, int, error) {
	existing, err := m.findClaimedKeyPackageDoc(ctx, c)
	if err != nil {
		return nil, 0, err
	}
	if existing != nil {
		if !claimAnswers(existing, c) {
			return nil, 0, ErrConflict
		}
		count, countErr := m.CountAvailableKeyPackages(ctx, c.TargetUserID, c.TargetDeviceID, c.NowMs)
		if countErr != nil {
			return nil, 0, countErr
		}
		return docToKeyPackage(existing), count, nil
	}

	filter := bson.M{
		"user_id":                 c.TargetUserID,
		"device_id":               c.TargetDeviceID,
		"protocol":                c.Protocol,
		"cipher_suite":            c.CipherSuite,
		"one_time":                c.OneTime,
		"claimed_by_operation_id": "",
		"expires_at":              bson.M{"$gt": c.NowMs},
	}
	update := bson.M{
		"$set": bson.M{
			"claimed_by_operation_id": c.OperationID,
			"claimed_by_user_id":      c.RequesterUserID,
			"claimed_by_device_id":    c.RequesterDeviceID,
			"claimed_at":              c.NowMs,
		},
	}
	opt := options.FindOneAndUpdate().
		SetSort(bson.D{{Key: "uploaded_at", Value: 1}, {Key: "key_package_id", Value: 1}}).
		SetReturnDocument(options.After)
	doc, err := mongoutil.FindOneAndUpdate[*keyPackageDoc](ctx, m.keyPackages, filter, update, opt)
	if err == nil {
		count, countErr := m.CountAvailableKeyPackages(ctx, c.TargetUserID, c.TargetDeviceID, c.NowMs)
		if countErr != nil {
			return nil, 0, countErr
		}
		return docToKeyPackage(doc), count, nil
	}
	if isNotFoundError(err) {
		return nil, 0, nil
	}
	if isDuplicateKeyError(err) {
		// A concurrent retry of the same operation won the unique claim
		// index. Return the package that operation claimed.
		existing, findErr := m.findClaimedKeyPackageDoc(ctx, c)
		if findErr != nil {
			return nil, 0, findErr
		}
		if existing == nil {
			return nil, 0, wrapStoreError("claim key package", err)
		}
		if !claimAnswers(existing, c) {
			return nil, 0, ErrConflict
		}
		count, countErr := m.CountAvailableKeyPackages(ctx, c.TargetUserID, c.TargetDeviceID, c.NowMs)
		if countErr != nil {
			return nil, 0, countErr
		}
		return docToKeyPackage(existing), count, nil
	}
	return nil, 0, wrapStoreError("claim key package", err)
}

// claimAnswers reports whether an already claimed package answers exactly
// this request. The claim identity alone is not enough: an operation ID is
// signed for one target and one selection, so a reused identity must never be
// served with material that belongs to another target.
func claimAnswers(doc *keyPackageDoc, c KeyPackageClaim) bool {
	return doc.UserID == c.TargetUserID &&
		doc.DeviceID == c.TargetDeviceID &&
		doc.Protocol == c.Protocol &&
		doc.CipherSuite == c.CipherSuite &&
		doc.OneTime == c.OneTime
}

func (m *Mongo) findClaimedKeyPackageDoc(ctx context.Context, c KeyPackageClaim) (*keyPackageDoc, error) {
	doc, err := mongoutil.FindOne[*keyPackageDoc](ctx, m.keyPackages, bson.M{
		"claimed_by_user_id":      c.RequesterUserID,
		"claimed_by_device_id":    c.RequesterDeviceID,
		"claimed_by_operation_id": c.OperationID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil
		}
		return nil, wrapStoreError("find claimed key package", err)
	}
	return doc, nil
}

func (m *Mongo) CountAvailableKeyPackages(ctx context.Context, userID, deviceID string, nowMs int64) (int, error) {
	count, err := mongoutil.Count(ctx, m.keyPackages, bson.M{
		"user_id":                 userID,
		"device_id":               deviceID,
		"claimed_by_operation_id": "",
		"expires_at":              bson.M{"$gt": nowMs},
	})
	if err != nil {
		return 0, wrapStoreError("count available key packages", err)
	}
	return int(count), nil
}

func (m *Mongo) DeleteKeyPackages(ctx context.Context, userID, deviceID string) error {
	if err := mongoutil.DeleteMany(ctx, m.keyPackages, bson.M{
		"user_id":   userID,
		"device_id": deviceID,
	}); err != nil {
		return wrapStoreError("delete key packages", err)
	}
	return nil
}

func capabilityToDoc(r *CapabilityRecord) capabilityDoc {
	doc := capabilityDoc{
		UserID:                r.UserID,
		DeviceID:              r.DeviceID,
		CapabilityVersion:     r.CapabilityVersion,
		SdkVersion:            r.SdkVersion,
		ProtocolVersion:       r.ProtocolVersion,
		MinSecureVersion:      r.MinSecureVersion,
		MaxSecureVersion:      r.MaxSecureVersion,
		CipherSuite:           r.CipherSuite,
		Capabilities:          append([]int32(nil), r.Capabilities...),
		Deprecated:            r.Deprecated,
		IssuedAt:              r.IssuedAt,
		ExpiresAt:             r.ExpiresAt,
		KeyVersion:            r.KeyVersion,
		Signature:             append([]byte(nil), r.Signature...),
		SignatureAlgorithm:    r.SignatureAlgorithm,
		SignatureInputVersion: r.SignatureInputVersion,
		TenantID:              r.TenantID,
		StoredAt:              r.StoredAt,
	}
	for _, o := range r.Options {
		doc.Options = append(doc.Options, capabilityOption{Name: o.Name, Mandatory: o.Mandatory})
	}
	return doc
}

func docToCapability(d *capabilityDoc) *CapabilityRecord {
	r := &CapabilityRecord{
		UserID:                d.UserID,
		DeviceID:              d.DeviceID,
		CapabilityVersion:     d.CapabilityVersion,
		SdkVersion:            d.SdkVersion,
		ProtocolVersion:       d.ProtocolVersion,
		MinSecureVersion:      d.MinSecureVersion,
		MaxSecureVersion:      d.MaxSecureVersion,
		CipherSuite:           d.CipherSuite,
		Capabilities:          append([]int32(nil), d.Capabilities...),
		Deprecated:            d.Deprecated,
		IssuedAt:              d.IssuedAt,
		ExpiresAt:             d.ExpiresAt,
		KeyVersion:            d.KeyVersion,
		Signature:             append([]byte(nil), d.Signature...),
		SignatureAlgorithm:    d.SignatureAlgorithm,
		SignatureInputVersion: d.SignatureInputVersion,
		TenantID:              d.TenantID,
		StoredAt:              d.StoredAt,
	}
	for _, o := range d.Options {
		r.Options = append(r.Options, CapabilityOption{Name: o.Name, Mandatory: o.Mandatory})
	}
	return r
}

// UpsertCapabilities stores the declaration only when it is strictly newer
// than the stored one. The conditional update makes the monotonic rule an
// atomic database operation instead of a read followed by a write, so two
// server instances cannot both accept an older declaration.
func (m *Mongo) UpsertCapabilities(ctx context.Context, r *CapabilityRecord) error {
	filter := bson.M{
		"user_id":   r.UserID,
		"device_id": r.DeviceID,
		"$or": []bson.M{
			{"capability_version": bson.M{"$lt": r.CapabilityVersion}},
			{"capability_version": bson.M{"$exists": false}},
		},
	}
	update := bson.M{"$set": capabilityToDoc(r)}
	for attempt := 0; attempt < 2; attempt++ {
		err := mongoutil.UpdateOne(ctx, m.capabilities, filter, update, false, options.Update().SetUpsert(true))
		if err == nil {
			return nil
		}
		if !isDuplicateKeyError(err) {
			return wrapStoreError("upsert capabilities", err)
		}
		existing, findErr := m.findCapabilityDoc(ctx, r.UserID, r.DeviceID)
		if errors.Is(findErr, ErrNotFound) {
			continue
		}
		if findErr != nil {
			return findErr
		}
		if existing.CapabilityVersion >= r.CapabilityVersion {
			return ErrConflict
		}
	}
	return ErrConflict
}

func (m *Mongo) findCapabilityDoc(ctx context.Context, userID, deviceID string) (*capabilityDoc, error) {
	doc, err := mongoutil.FindOne[*capabilityDoc](ctx, m.capabilities, bson.M{
		"user_id":   userID,
		"device_id": deviceID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("find capabilities", err)
	}
	return doc, nil
}

func (m *Mongo) GetCapabilities(ctx context.Context, userID, deviceID string) (*CapabilityRecord, error) {
	doc, err := m.findCapabilityDoc(ctx, userID, deviceID)
	if err != nil {
		return nil, err
	}
	return docToCapability(doc), nil
}

func (m *Mongo) ListCapabilities(ctx context.Context, userID string) ([]*CapabilityRecord, error) {
	opt := options.Find().SetSort(bson.D{{Key: "device_id", Value: 1}})
	docs, err := mongoutil.Find[*capabilityDoc](ctx, m.capabilities, bson.M{"user_id": userID}, opt)
	if err != nil {
		return nil, wrapStoreError("list capabilities", err)
	}
	if len(docs) == 0 {
		return nil, nil
	}
	out := make([]*CapabilityRecord, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToCapability(doc))
	}
	return out, nil
}

// Close is a no-op: the Mongo store borrows a database handle owned by the
// server process and must not disconnect the shared client.
func (m *Mongo) Close(ctx context.Context) error {
	return nil
}

func isNotFoundError(err error) bool {
	return errors.Is(err, mongo.ErrNoDocuments)
}

func isDuplicateKeyError(err error) bool {
	return mongo.IsDuplicateKeyError(err)
}

func wrapStoreError(op string, err error) error {
	if err == nil {
		return nil
	}
	return errs.WrapMsg(err, "e2eestore: "+op)
}
